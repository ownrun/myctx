//! `search_passwords`: what the person has in their password managers, without any secret. `get_password`: one of the
//! secrets, once, after the person allowed it in the console and on their phone.
use myctx_connector_host::ConnectedAccountSyncEngine;
use myctx_connector_host::sync::PasswordForAssistant;
use myctx_database::access::assistant_action::{AskedSecret, AssistantAction};
use myctx_database::access::requests::{RequestAnswer, request_answer};
use myctx_database::{AuthUser, ErrorCode, ServiceError};
use myctx_types::{AuthScope, MAX_QUERY_CHARS, QuestionUuid};
use rmcp::model::CallToolResult;
use serde_json::json;

use crate::schema::parse_uuid;
use crate::schema::passwords::{
    GetPasswordInput, GetPasswordOutput, PasswordHit, PasswordListStatus, SearchPasswordsInput,
    SearchPasswordsOutput, SecretHit,
};
use crate::tools::connected_accounts::access::may_use;
use crate::tools::connected_accounts::errors::service_error;
use crate::tools::requests::{ask_person, denied, no_request, waits};
use crate::tools::{ToolDeps, approval_url, json_success, reject_if};

const MAX_HITS: usize = 30;
const NEVER_SHOWN: &str = "Bitwarden asks for the master password again before it shows a secret of this item, so you never get one. The person opens it in Bitwarden.";

pub(crate) async fn search_passwords(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: SearchPasswordsInput,
) -> Result<CallToolResult, ServiceError> {
    let (enabled, closed) = may_use(deps, auth, &[AuthScope::ContextRead]).await?;
    let query = input.query.trim();
    let chars = query.chars().count();
    reject_if(
        !(1..=MAX_QUERY_CHARS).contains(&chars),
        format!("`query` must have between 1 and {MAX_QUERY_CHARS} characters, not {chars}."),
    )?;
    let found = enabled
        .sync
        .search_passwords(auth, query)
        .await
        .map_err(service_error)?;
    json_success(&SearchPasswordsOutput {
        found: found.items.len(),
        items: found
            .items
            .into_iter()
            .take(MAX_HITS)
            .map(|(account_id, item)| PasswordHit {
                account_id,
                item_id: item.id,
                kind: item.kind,
                name: item.name,
                username: item.username,
                websites: item.websites,
                folder: item.folder,
                collections: item.collections,
                never_shown: item.reprompt.then_some(NEVER_SHOWN),
                secrets: item
                    .secrets
                    .into_iter()
                    .map(|secret| SecretHit {
                        key: secret.key,
                        label: secret.label,
                    })
                    .collect(),
            })
            .collect(),
        lists: found
            .lists
            .into_iter()
            .map(|list| PasswordListStatus {
                account_id: list.connected_account_id,
                account_name: list.connected_account_name,
                read_at: list.read_at,
            })
            .collect(),
        not_searched: closed.not_searched(|kind| !deps.connections.has_items(kind)),
        update_page: format!("{}/?tab=connected-accounts", deps.options.public_base_url),
    })
}

pub(crate) async fn get_password(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: GetPasswordInput,
) -> Result<CallToolResult, ServiceError> {
    let (enabled, closed) = may_use(deps, auth, &[AuthScope::ContextRead]).await?;
    if let Some(id) = &input.request_id {
        return allowed_password(deps, &enabled.sync, auth, parse_uuid(id, "request_id")?).await;
    }
    let (account_id, item_id) = (
        parse_uuid(&input.account_id, "account_id")?,
        parse_uuid(&input.item_id, "item_id")?,
    );
    closed.check(account_id)?;
    let found = enabled
        .sync
        .listed_secret(auth, account_id, item_id, &input.key)
        .await
        .map_err(service_error)?
        .ok_or_else(|| {
            ServiceError::tool(
                ErrorCode::NotFound,
                "No list has such a secret. Use the `account_id`, `item_id` and `key` that `search_passwords` returns.",
            )
        })?;
    reject_if(found.item.reprompt, NEVER_SHOWN)?;
    let action = AssistantAction::ShowPassword(AskedSecret {
        connected_account_id: account_id,
        item_id,
        key: input.key,
        revision: found.item.revision,
    });
    ask_person(deps, auth, &input.reason, &action).await
}

/// The secret of a request, once, if the person allowed it on the page and on their phone.
async fn allowed_password(
    deps: &ToolDeps,
    sync: &ConnectedAccountSyncEngine,
    auth: &AuthUser,
    id: QuestionUuid,
) -> Result<CallToolResult, ServiceError> {
    let answer = request_answer(&deps.database, &auth.caller, id)
        .await?
        .ok_or_else(no_request)?;
    match answer {
        RequestAnswer::Waits(ends_at) => return Err(waits(deps, id, ends_at)),
        RequestAnswer::Denied(ends_at) => return Err(denied(deps, auth, ends_at)),
        RequestAnswer::Done { .. } => {}
    }
    let message = match sync
        .password_for_assistant(auth, id)
        .await
        .map_err(service_error)?
    {
        PasswordForAssistant::Revealed(revealed) => {
            return json_success(&GetPasswordOutput {
                secret: revealed.secret,
                valid_until: revealed.valid_until,
            });
        }
        PasswordForAssistant::Denied => {
            return Err(ServiceError::tool(
                ErrorCode::RequestDenied,
                "The person said no on their phone. Do not ask about this item again, unless they tell you to.",
            ));
        }
        PasswordForAssistant::Over => return Err(no_request()),
        PasswordForAssistant::LookAgain => {
            return Box::pin(allowed_password(deps, sync, auth, id)).await;
        }
        PasswordForAssistant::ItemChanged => {
            return Err(ServiceError::tool(
                ErrorCode::NotFound,
                "The item changed since you asked, the list does not have it any more, or its connected account is paused. Look with `search_passwords`, and call again without `request_id`.",
            ));
        }
        PasswordForAssistant::TooEarly(seconds) => {
            return Err(ServiceError::tool_with_details(
                ErrorCode::TooManyRequests,
                format!(
                    "The password manager was asked a moment ago, so this did not look if the person approved. Repeat this call with `request_id` in {seconds} seconds."
                ),
                json!({ "request_id": id, "retry_after_seconds": seconds }),
            ));
        }
        PasswordForAssistant::Waiting => {
            "The person allowed it, but has not approved it on their phone yet. Do not poll. After they did, repeat this call with `request_id`."
        }
        PasswordForAssistant::AskPhone => {
            "The person allowed it, but no request waits on their phone. Give them `approval_url`, where they ask the phone again. After they approved there, repeat this call with `request_id`."
        }
    };
    Err(ServiceError::tool_with_details(
        ErrorCode::PersonRequired,
        message,
        json!({ "request_id": id, "approval_url": approval_url(deps, id) }),
    ))
}
