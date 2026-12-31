//! `manage_assistant`: an assistant can ask for other limits of its own. For everything else about assistants, logs and
//! sign-ins `orient` and `get_record` have the addresses of the pages.
use std::collections::BTreeSet;

use myctx_access::{NoConnectedAccounts, Switch, no_connected_accounts};
use myctx_caller::{AuthUser, ServiceError};
use myctx_types::{AssistantAction, AuthScope, CircleName, MAX_BULK_ARCHIVE_IDS, NewLimits};
use rmcp::model::CallToolResult;

use crate::schema::access::assistants::ManageAssistantInput;
use crate::schema::parse_ids;
use crate::tools::connected_accounts::{connected_accounts_refused, require_connected_accounts};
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
    reject_if(
        input.level.is_none()
            && input.selected_only.is_none()
            && input.circles.is_none()
            && input.record_ids.is_none()
            && input.use_connected_accounts.is_none()
            && input.use_passwords.is_none(),
        "Name one of `level`, `selected_only`, `circles`, `record_ids`, `use_connected_accounts` and `use_passwords`.",
    )?;
    reject_if(
        input.selected_only == Some(false)
            && (input.circles.is_some() || input.record_ids.is_some()),
        "`circles` and `record_ids` are the selection, so they do not go with `selected_only: false`.",
    )?;
    reject_if(
        input
            .circles
            .as_ref()
            .is_some_and(|names| names.len() > MAX_BULK_ARCHIVE_IDS),
        format!("Name up to {MAX_BULK_ARCHIVE_IDS} circles."),
    )?;
    let wanted = [
        (input.use_connected_accounts, Switch::ConnectedAccounts),
        (input.use_passwords, Switch::Passwords),
    ];
    for (_, switch) in wanted.into_iter().filter(|(on, _)| *on == Some(true)) {
        require_connected_accounts(deps)?;
        reject_if(
            input.selected_only == Some(true)
                || input.circles.is_some()
                || input.record_ids.is_some(),
            "An assistant that is limited to a selection cannot use connected accounts or passwords.",
        )?;
        match no_connected_accounts(&deps.access, &auth.caller, switch).await? {
            None | Some(NoConnectedAccounts::Off) => {}
            Some(NoConnectedAccounts::Selected) if input.selected_only == Some(false) => {}
            Some(why) => return Err(connected_accounts_refused(why, switch)),
        }
        require_scopes(auth, &[AuthScope::ContextRead])?;
    }
    let own = auth
        .caller
        .scopes()
        .agent_id()
        .cloned()
        .ok_or_else(|| ServiceError::Internal(anyhow::anyhow!("an assistant without an ID")))?;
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
                ids => ids.map(|ids| parse_ids(&ids)).transpose()?,
            },
            use_connected_accounts: input.use_connected_accounts,
            use_passwords: input.use_passwords,
        },
    };
    Err(ask_person(deps, auth, &input.reason, &action).await?)
}
