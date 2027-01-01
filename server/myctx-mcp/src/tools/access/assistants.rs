//! `manage_assistant`: an assistant can ask for other limits of its own, or to use a connected account. For everything else about assistants, logs and
//! sign-ins `orient` and `get_record` have the addresses of the pages.
use std::collections::BTreeSet;

use myctx_database::{AuthUser, ErrorCode, ServiceError};
use myctx_types::{
    AccountAccess, AgentId, AssistantAction, AuthScope, CircleName, MAX_BULK_ARCHIVE_IDS, NewLimits,
};
use rmcp::model::CallToolResult;

use crate::schema::access::assistants::ManageAssistantInput;
use crate::schema::{parse_ids, parse_uuid};
use crate::tools::connected_accounts::{account_refused, visible_accounts};
use crate::tools::{ToolDeps, ask_person, reject_if, request_result, require_scopes};

pub async fn manage_assistant(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageAssistantInput,
) -> Result<CallToolResult, ServiceError> {
    if let Some(id) = &input.request_id {
        return request_result(deps, auth, id).await;
    }
    if !auth.caller.scopes().has(AuthScope::VaultRead) {
        require_scopes(auth, &[AuthScope::ContextRead])?;
    }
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
        return Err(use_account(deps, auth, own, account, &input.reason).await?);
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
    let action = AssistantAction::SetAssistantAccess {
        assistant: own,
        limits: NewLimits {
            level: input.level,
            selected: input.selected_only,
            // Sorted, so that another order is the same request.
            circles: circles.map(Vec::from_iter),
            records: match input.record_ids {
                Some(ids) if ids.is_empty() => Some(Vec::new()),
                ids => ids.map(|ids| parse_ids(&ids, "record_ids")).transpose()?,
            },
        },
    };
    Err(ask_person(deps, auth, &input.reason, &action).await?)
}

/// Ask for one connected account. PostgreSQL checks the setting too.
async fn use_account(
    deps: &ToolDeps,
    auth: &AuthUser,
    assistant: AgentId,
    account: &str,
    reason: &str,
) -> Result<ServiceError, ServiceError> {
    let accounts = visible_accounts(deps, auth, &[AuthScope::ContextRead]).await?;
    let id = parse_uuid(account, "use_account")?;
    let account = accounts
        .into_iter()
        .find(|account| account.id == id)
        .ok_or_else(|| ServiceError::tool(ErrorCode::NotFound, "Connected account not found."))?;
    match account.access {
        AccountAccess::Allow => reject_if(true, "You can use this account already.")?,
        AccountAccess::Deny => return Err(account_refused(&account)),
        AccountAccess::Ask => {}
    }
    let action = AssistantAction::UseAccount {
        assistant,
        connected_account_id: id,
    };
    ask_person(deps, auth, reason, &action).await
}
