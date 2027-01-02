//! `manage_assistant`: an assistant can ask for other limits of its own, or to use a connected account. For everything else about assistants, logs and
//! sign-ins `orient` and `get_record` have the addresses of the pages.
use std::collections::BTreeSet;

use myctx_database::access::assistant_action::{AssistantAction, NewLimits};
use myctx_database::{AuthUser, ErrorCode, ServiceError};
use myctx_types::{
    AccountAccess, AgentId, AuthScope, CircleName, MAX_BULK_ARCHIVE_IDS, RecordUuid,
};
use rmcp::model::CallToolResult;

use crate::schema::access::assistants::ManageAssistantInput;
use crate::schema::parse_uuid;
use crate::tools::connected_accounts::access::{account_refused, visible_accounts};
use crate::tools::requests::{ask_person, request_result};
use crate::tools::{ToolDeps, invalid_input, reject_if, require_read};

pub(crate) async fn manage_assistant(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageAssistantInput,
) -> Result<CallToolResult, ServiceError> {
    if let Some(id) = &input.request_id {
        return request_result(deps, auth, id).await;
    }
    require_read(auth)?;
    let own = auth
        .caller
        .scopes()
        .agent_id()
        .cloned()
        .ok_or_else(|| ServiceError::Internal(anyhow::anyhow!("an assistant without an ID")))?;
    let no_limits = input.level.is_none()
        && input.selected_only.is_none()
        && input.circles.is_none()
        && input.record_ids.is_none();
    if let Some(account) = &input.use_account {
        reject_if(!no_limits, "`use_account` goes alone, with `reason`.")?;
        return use_account(deps, auth, own, account, &input.reason).await;
    }
    reject_if(
        no_limits,
        "Name one of `level`, `selected_only`, `circles`, `record_ids` and `use_account`.",
    )?;
    reject_if(
        input.selected_only == Some(false)
            && (input.circles.is_some() || input.record_ids.is_some()),
        "`circles` and `record_ids` are the selection, so they do not go with `selected_only: false`.",
    )?;
    let circles = input.circles.as_ref().map_or(0, Vec::len);
    reject_if(
        circles > MAX_BULK_ARCHIVE_IDS,
        format!("`circles` can have up to {MAX_BULK_ARCHIVE_IDS} names, not {circles}."),
    )?;
    let records = input.record_ids.as_ref().map_or(0, Vec::len);
    reject_if(
        records > MAX_BULK_ARCHIVE_IDS,
        format!("`record_ids` can have up to {MAX_BULK_ARCHIVE_IDS} UUIDs, not {records}."),
    )?;
    let circles: Option<BTreeSet<CircleName>> = input
        .circles
        .map(|names| names.iter().map(CircleName::try_new).collect())
        .transpose()?;
    let records: Option<BTreeSet<RecordUuid>> = input
        .record_ids
        .map(|ids| ids.iter().map(|id| parse_uuid(id, "record_ids")).collect())
        .transpose()?;
    let action = AssistantAction::SetAssistantAccess {
        assistant: own,
        limits: NewLimits {
            level: input.level,
            selected: input.selected_only,
            // Sorted, so that another order is the same request.
            circles: circles.map(Vec::from_iter),
            records: records.map(Vec::from_iter),
        },
    };
    ask_person(deps, auth, &input.reason, &action).await
}

/// Ask for one connected account. PostgreSQL checks the setting too.
async fn use_account(
    deps: &ToolDeps,
    auth: &AuthUser,
    assistant: AgentId,
    account: &str,
    reason: &str,
) -> Result<CallToolResult, ServiceError> {
    let accounts = visible_accounts(deps, auth, &[AuthScope::ContextRead]).await?;
    let id = parse_uuid(account, "use_account")?;
    let account = accounts
        .into_iter()
        .find(|account| account.id == id)
        .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "Connected account not found."))?;
    match account.access {
        AccountAccess::Allow => return Err(invalid_input("You can use this account already.")),
        AccountAccess::Deny => return Err(account_refused(&account)),
        AccountAccess::Ask => {}
    }
    let action = AssistantAction::UseAccount {
        assistant,
        connected_account_id: id,
    };
    ask_person(deps, auth, reason, &action).await
}
