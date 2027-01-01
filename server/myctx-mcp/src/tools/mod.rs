mod access;
mod connected_accounts;
mod passwords;
mod records;
mod search;
#[cfg(test)]
pub(crate) mod tests;
mod transfers;

use std::sync::Arc;

use jiff::Timestamp;
use myctx_connector_host::{ConnectedAccountsHandle, Connections};
use myctx_database::access::assistant_action::AssistantAction;
use myctx_database::access::only_selected;
use myctx_database::access::requests::{RequestAnswer, RequestStatus, request_answer};
use myctx_database::changes::ask_action;
use myctx_database::{AuthUser, Database, ErrorCode, ServiceError};
use myctx_search::Search;
use myctx_transfers::FileTransfers;
use myctx_types::{AgentId, AuditReason, AuthScope, QuestionUuid, RecordKind, RecordUuid};
use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::json;

use crate::options::McpOptions;
use crate::schema::access::sharing::ChangeOutput;
use crate::schema::parse_uuid;
pub(crate) use crate::tools::access::{
    create_approval_link, manage_assistant, manage_circle, manage_record_access,
};
pub(crate) use crate::tools::connected_accounts::{
    get_connected_item, import_connected_items, manage_connected_account, manage_mail,
    save_mail_draft,
};
pub(crate) use crate::tools::passwords::{get_password, search_passwords};
pub(crate) use crate::tools::records::{
    get_record, manage_record, manage_record_links, save_record,
};
pub(crate) use crate::tools::search::{orient, search};
pub(crate) use crate::tools::transfers::{create_upload_link, upload_file};

/// All that the tools can use.
#[derive(Clone)]
pub struct ToolDeps {
    pub options: Arc<McpOptions>,
    pub database: Database,
    pub search: Search,
    pub connections: Connections,
    pub transfers: Arc<FileTransfers>,
    pub connected_accounts: Option<ConnectedAccountsHandle>,
}

/// What to do after a conflict.
const RELOAD: &str = "Call `get_record` to reload before retrying.";

fn json_success<T: serde::Serialize>(val: &T) -> Result<CallToolResult, ServiceError> {
    let text = serde_json::to_string(val).map_err(|e| ServiceError::Internal(e.into()))?;
    Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
}

/// The page of a document or file, for the person.
fn console_url(deps: &ToolDeps, kind: RecordKind, id: RecordUuid) -> String {
    let base = &deps.options.public_base_url;
    format!("{base}/?{kind}={id}")
}

/// The list of assistants, with the open requests above it.
fn assistants_url(deps: &ToolDeps) -> String {
    format!("{}/?tab=agents", deps.options.public_base_url)
}

/// Where the person answers a request.
fn approval_url(deps: &ToolDeps, id: QuestionUuid) -> String {
    format!("{}/a/{id}", deps.options.public_base_url)
}

fn require_scopes(auth: &AuthUser, required: &[AuthScope]) -> Result<(), ServiceError> {
    if required
        .iter()
        .all(|&scope| auth.caller.scopes().has(scope))
    {
        Ok(())
    } else {
        Err(ServiceError::insufficient_scope(required))
    }
}

/// Either scope is enough to find something. PostgreSQL decides what the assistant sees of it.
fn require_read(auth: &AuthUser) -> Result<(), ServiceError> {
    if auth.caller.scopes().has(AuthScope::VaultRead) {
        return Ok(());
    }
    require_scopes(auth, &[AuthScope::ContextRead])
}

/// An assistant limited to a selection has no scope for sharing, whatever its sign-in says. Asking for the scope again
/// would not help.
pub(crate) async fn explain_scope_error(
    deps: &ToolDeps,
    auth: &AuthUser,
    err: ServiceError,
) -> ServiceError {
    let ServiceError::Tool {
        code: ErrorCode::InsufficientScope,
        details: Some(details),
        ..
    } = &err
    else {
        return err;
    };
    let required = details["required_scopes"].as_array();
    if !required.is_some_and(|names| names.contains(&AuthScope::SharingWrite.as_str().into())) {
        return err;
    }
    match only_selected(&deps.database, &auth.caller).await {
        Ok(false) => err,
        Ok(true) => ServiceError::tool(
            ErrorCode::WriteAccessDenied,
            "The person lets this assistant use only some records and circles. So it cannot share, move or change circles, and signing in again does not help. They can change this in the console, on the page of the assistant.",
        ),
        Err(other) => {
            tracing::warn!(error = %other, "could not check the limits of an assistant");
            err
        }
    }
}

/// If only the person may do it, ask them to let the server make the change.
async fn or_ask(
    deps: &ToolDeps,
    auth: &AuthUser,
    reason: &str,
    action: Option<AssistantAction>,
    result: Result<CallToolResult, ServiceError>,
) -> Result<CallToolResult, ServiceError> {
    match (action, result) {
        (Some(action), Err(err)) if err.code() == ErrorCode::PersonRequired => {
            ask_person(deps, auth, reason, &action).await
        }
        (_, result) => result,
    }
}

/// Ask, and say what the assistant does next. That is always an error, so that nobody takes the link for the result.
async fn ask_person(
    deps: &ToolDeps,
    auth: &AuthUser,
    reason: &str,
    action: &AssistantAction,
) -> Result<CallToolResult, ServiceError> {
    let why = AuditReason::try_new(reason)?;
    let caller = auth.caller.with_reason(why.as_str().to_string());
    let asked = ask_action(&deps.database, &caller, action, &why).await?;
    Err(match (asked.status, asked.id, asked.ends_at) {
        (RequestStatus::Pending, Some(id), Some(ends_at)) => waits(deps, id, ends_at),
        (RequestStatus::Denied, _, Some(ends_at)) => denied(deps, auth, ends_at),
        (RequestStatus::RateLimited, ..) => ServiceError::tool_with_details(
            ErrorCode::TooManyRequests,
            "Too many of your requests wait for the person. Give them `console_url` and let them answer those first.",
            json!({ "console_url": assistants_url(deps) }),
        ),
        (RequestStatus::Link, ..) => {
            let url = match action.records().first() {
                // The console opens a file here too. With several records the person starts with the first one.
                Some(id) => console_url(deps, RecordKind::Document, *id),
                None => assistants_url(deps),
            };
            ServiceError::tool_with_details(
                ErrorCode::PersonRequired,
                "Nothing happened, because only the person can do this. Give them `approval_url`, where they do it themselves. Several records have a page each. Do not repeat this call.",
                json!({ "approval_url": url }),
            )
        }
        (status, ..) => ServiceError::Internal(anyhow::anyhow!("a new request cannot be {status}")),
    })
}

/// Not `APPROVAL_REQUIRED`, which asks for `create_approval_link`.
fn waits(deps: &ToolDeps, id: QuestionUuid, ends_at: Timestamp) -> ServiceError {
    ServiceError::tool_with_details(
        ErrorCode::PersonRequired,
        "Nothing happened yet, because only the person can allow this. Give them `approval_url`. When they allow it there, the server does it. Do not poll. After they answer, repeat this call with `request_id` to get the result.",
        json!({ "request_id": id, "approval_url": approval_url(deps, id), "ends_at": ends_at }),
    )
}

fn denied(deps: &ToolDeps, auth: &AuthUser, ends_at: Timestamp) -> ServiceError {
    let agent = auth.caller.scopes().agent_id().map_or("", AgentId::as_str);
    ServiceError::tool_with_details(
        ErrorCode::RequestDenied,
        "The person said no. Do not ask about this again before `ends_at`, unless they say that they let you ask again at `console_url`.",
        json!({ "ends_at": ends_at, "console_url": format!("{}&agent={agent}", assistants_url(deps)) }),
    )
}

/// Without `effects`: the person read them before they allowed it, and they can name what the assistant may not see.
#[derive(serde::Serialize)]
struct RequestDoneOutput {
    allowed: bool,
    #[serde(flatten)]
    change: ChangeOutput,
    /// Until then an owner can restore what is deleted.
    #[serde(skip_serializing_if = "Option::is_none")]
    purge_at: Option<Timestamp>,
}

fn no_request() -> ServiceError {
    ServiceError::tool(
        ErrorCode::NotFound,
        "There is no such request any more. Look at what it was about to see if it was done, or call again without `request_id`.",
    )
}

/// The answer to a call with `request_id`. It changes nothing, so the other arguments do not matter.
async fn request_result(
    deps: &ToolDeps,
    auth: &AuthUser,
    id: &str,
) -> Result<CallToolResult, ServiceError> {
    // PostgreSQL checks which of the two scopes the request needs.
    require_read(auth)?;
    let id = parse_uuid(id, "request_id")?;
    let answer = request_answer(&deps.database, &auth.caller, id)
        .await?
        .ok_or_else(no_request)?;
    match answer {
        RequestAnswer::Waits(ends_at) => Err(waits(deps, id, ends_at)),
        RequestAnswer::Denied(ends_at) => Err(denied(deps, auth, ends_at)),
        RequestAnswer::Done {
            records,
            kept,
            files_left_out,
            purge_at,
        } => json_success(&RequestDoneOutput {
            allowed: true,
            change: ChangeOutput {
                kept,
                ..ChangeOutput::new(records, files_left_out)
            },
            purge_at,
        }),
    }
}

fn invalid_input(msg: impl Into<String>) -> ServiceError {
    ServiceError::tool(ErrorCode::InvalidInput, msg)
}

fn reject_if(cond: bool, msg: impl Into<String>) -> Result<(), ServiceError> {
    if cond {
        Err(invalid_input(msg))
    } else {
        Ok(())
    }
}

fn require_field<T>(opt: Option<T>, msg: impl Into<String>) -> Result<T, ServiceError> {
    opt.ok_or_else(|| invalid_input(msg))
}
