//! `manage_assistant`: what the person can also do under Assistants and Account in the console. Changes and data need
//! their click. Another assistant is named only by its ID, so nobody can guess which ones there are.
use std::collections::BTreeSet;

use myctx_access::agents::{AgentDirectoryEntry, calling_assistant};
use myctx_access::approvals::{Approval, Approvals, RecordRead};
use myctx_auth::audit::list_user_sign_ins;
use myctx_caller::{AuthUser, ServiceError};
use myctx_types::{
    AUDIT_ACTOR_UI, AgentId, AssistantAction, AuthScope, CircleName, MAX_BULK_ARCHIVE_IDS,
    NewLimits,
};
use rmcp::model::CallToolResult;

use crate::schema::access::assistants::{
    ApprovalOutput, AssistantOutput, AssistantsOutput, ManageAssistantAction, ManageAssistantInput,
    ReadOutput, ReadsOutput, SignInOutput, SignInsOutput, SignOutOutput,
};
use crate::schema::{parse_ids, parse_uuid};
use crate::tools::{
    ToolDeps, ask_person, invalid_input, json_success, reject_if, request_result, require_scopes,
};

const SHOWN_SIGN_INS: i64 = 50;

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
    if input.action == ManageAssistantAction::SignOut {
        // This ends the session of the person too, and needs a new sign-in. So they do it there.
        let base = &deps.options.public_base_url;
        return json_success(&SignOutOutput {
            console_url: format!("{base}/?tab=auth"),
            next_step: "Give the person this link. They can end single sessions there or sign out everywhere.",
        });
    }
    reject_if(
        input.record_id.is_some()
            && !matches!(
                input.action,
                ManageAssistantAction::ListReads | ManageAssistantAction::EndApprovals
            ),
        "Only `list_reads` and `end_approvals` take `record_id`.",
    )?;
    reject_if(
        input.assistant.is_some()
            && !matches!(
                input.action,
                ManageAssistantAction::SetAccess | ManageAssistantAction::EndApprovals
            ),
        "Only `set_access` and `end_approvals` take `assistant`.",
    )?;
    let (own, selected_only) = calling_assistant(&deps.access, &auth.caller).await?;
    let record = input
        .record_id
        .as_deref()
        .map(|id| parse_uuid(id, "record_id"))
        .transpose()?;
    let target = || match input.assistant.as_deref().map(str::trim) {
        None => Ok(own.clone()),
        Some(name) if name == own.as_str() => Ok(own.clone()),
        // It does not learn which others there are.
        Some(_) if selected_only => Err(invalid_input(
            "The person limited you to a selection, so you can only ask for yourself. Leave out `assistant`.",
        )),
        Some(id) => AgentId::try_new(id).map_err(ServiceError::from),
    };
    let circles: Option<BTreeSet<CircleName>> = input
        .circles
        .map(|names| names.iter().map(CircleName::try_new).collect())
        .transpose()?;
    let action = match input.action {
        ManageAssistantAction::SetAccess => AssistantAction::SetAssistantAccess {
            assistant: target()?,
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
        },
        ManageAssistantAction::EndApprovals => AssistantAction::EndApprovals {
            assistant: target()?,
            record,
        },
        ManageAssistantAction::ListReads => AssistantAction::ListReads {
            ids: [record.ok_or_else(|| invalid_input("`list_reads` needs `record_id`."))?],
        },
        ManageAssistantAction::ListSignIns => AssistantAction::ListSignIns,
        ManageAssistantAction::List | ManageAssistantAction::SignOut => {
            AssistantAction::ListAssistants
        }
    };
    Err(ask_person(deps, auth, &input.reason, None, &action).await?)
}

pub fn list(
    found: Vec<(AgentDirectoryEntry, Approvals)>,
    own: Option<&AgentId>,
) -> Result<CallToolResult, ServiceError> {
    let assistants = found
        .into_iter()
        .map(|(agent, allowed)| AssistantOutput {
            you: Some(&agent.id) == own,
            id: agent.id,
            name: agent.name,
            last_seen: agent.seen,
            level: agent.level,
            selected_only: agent.selected,
            circles: agent.circles,
            record_ids: agent.records,
            approvals: allowed.approvals.into_iter().map(Into::into).collect(),
            approvals_total: allowed.total,
        })
        .collect();
    json_success(&AssistantsOutput { assistants })
}

impl From<Approval> for ApprovalOutput {
    fn from(approval: Approval) -> Self {
        Self {
            id: approval.record_id,
            title: approval.title,
            level: approval.level,
            ends_at: approval.ends_at,
        }
    }
}

pub fn reads(found: Vec<RecordRead>) -> Result<CallToolResult, ServiceError> {
    let reads = found
        .into_iter()
        .map(|read| ReadOutput {
            read_at: read.read_at,
            member: read.person.to_string(),
            version: read.version,
            assistant: reader(read),
        })
        .collect();
    json_success(&ReadsOutput { reads })
}

/// `None` if the person opened it in the console.
fn reader(read: RecordRead) -> Option<String> {
    match (read.agent_name, read.agent_id) {
        (Some(name), _) => Some(name.to_string()),
        (None, Some(_)) => Some("An assistant that was removed".into()),
        (None, None) if read.actor_app.as_deref() == Some(AUDIT_ACTOR_UI) => None,
        (None, None) => Some("An app that could not be identified".into()),
    }
}

pub async fn sign_ins(deps: &ToolDeps, auth: &AuthUser) -> Result<CallToolResult, ServiceError> {
    let sign_ins = list_user_sign_ins(&deps.sign_ins, auth.caller.user_id(), SHOWN_SIGN_INS)
        .await?
        .into_iter()
        .map(|entry| SignInOutput {
            at: entry.occurred_at,
            event: entry.action.to_string(),
            provider: entry.provider_id,
        })
        .collect();
    json_success(&SignInsOutput { sign_ins })
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use myctx_types::{AgentName, Username};

    use super::*;

    #[test]
    fn it_tells_who_opened_a_record_with_what() -> anyhow::Result<()> {
        let id = "a".repeat(64);
        [
            (Some("Laptop"), Some(id.clone()), "bot", Some("Laptop")),
            (None, Some(id), "bot", Some("An assistant that was removed")),
            (
                None,
                None,
                "bot",
                Some("An app that could not be identified"),
            ),
            (None, None, AUDIT_ACTOR_UI, None),
        ]
        .into_iter()
        .try_for_each(|(name, agent, app, expected)| {
            let read = RecordRead {
                read_at: Timestamp::UNIX_EPOCH,
                person: Username::try_new("alice")?,
                version: None,
                actor_app: Some(app.into()),
                agent_id: agent,
                agent_name: name.map(AgentName::try_new).transpose()?,
            };
            assert_eq!(reader(read).as_deref(), expected);
            Ok(())
        })
    }
}
