//! `manage_assistant`: an assistant can ask for other limits of its own. For everything else about assistants, logs and
//! sign-ins it gets a link, and the person sees or does it in the console.
use std::collections::BTreeSet;

use myctx_caller::{AuthUser, ServiceError};
use myctx_types::{
    AgentId, AssistantAction, AuthScope, CircleName, MAX_BULK_ARCHIVE_IDS, NewLimits, RecordUuid,
};
use rmcp::model::CallToolResult;

use crate::schema::access::assistants::{LinkOutput, ManageAssistantAction, ManageAssistantInput};
use crate::schema::{parse_ids, parse_uuid};
use crate::tools::{
    ToolDeps, ask_person, json_success, reject_if, request_result, require_field, require_scopes,
};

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
    let sets = input.level.is_some()
        || input.selected_only.is_some()
        || input.circles.is_some()
        || input.record_ids.is_some();
    reject_if(
        sets != (input.action == ManageAssistantAction::SetAccess),
        "`set_access` needs one of `level`, `selected_only`, `circles` and `record_ids`. No other action takes them.",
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
    reject_if(
        input.record_id.is_some() && input.action != ManageAssistantAction::ListReads,
        "Only `list_reads` takes `record_id`.",
    )?;
    reject_if(
        input.assistant.is_some()
            && !matches!(
                input.action,
                ManageAssistantAction::SetAccess | ManageAssistantAction::EndApprovals
            ),
        "Only `set_access` and `end_approvals` take `assistant`.",
    )?;
    let own = auth
        .caller
        .scopes()
        .agent_id()
        .cloned()
        .ok_or_else(|| ServiceError::Internal(anyhow::anyhow!("an assistant without an ID")))?;
    let named = match &input.assistant {
        // It cannot know the IDs of the others, so it can say a name. That never means itself.
        Some(name) => AgentId::try_new(name.trim()).ok(),
        None => Some(own.clone()),
    };
    let page = match input.action {
        ManageAssistantAction::SetAccess if named.as_ref() == Some(&own) => None,
        ManageAssistantAction::SetAccess | ManageAssistantAction::EndApprovals => {
            Some(named.map_or_else(
                || "tab=agents".into(),
                |id| format!("tab=agents&agent={id}"),
            ))
        }
        ManageAssistantAction::List => Some("tab=agents".into()),
        ManageAssistantAction::ListReads => {
            let id = require_field(input.record_id, "`list_reads` needs `record_id`.")?;
            let id: RecordUuid = parse_uuid(&id, "record_id")?;
            Some(format!("document={id}"))
        }
        ManageAssistantAction::ListSignIns | ManageAssistantAction::SignOut => {
            Some("tab=auth".into())
        }
    };
    if let Some(page) = page {
        // It is the same for what does not exist, so it tells the assistant nothing.
        return json_success(&LinkOutput {
            console_url: format!("{}/?{page}", deps.options.public_base_url),
            next_step: "Give the person this link. They see or do it there themselves.",
        });
    }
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
        },
    };
    Err(ask_person(deps, auth, &input.reason, &action).await?)
}
