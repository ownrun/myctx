//! `manage_assistant`: what the person can also do under Assistants and Account in the console. Changes and data need
//! their click. Another assistant is named only by its ID, so nobody can guess which ones there are.
use myctx_access::agents::{AgentDirectoryEntry, calling_assistant};
use myctx_access::approvals::{Approval, Approvals, RecordRead};
use myctx_caller::{AuthUser, ErrorCode, ServiceError};
use myctx_oauth::audit::list_user_sign_ins;
use myctx_requests::{take_assistants, take_reads};
use myctx_types::{AUDIT_ACTOR_UI, AgentId, AssistantAction, AuthScope, CircleName, NewLimits};
use rmcp::model::CallToolResult;

use crate::schema::access::assistants::{
    ApprovalOutput, AssistantOutput, AssistantsOutput, ManageAssistantAction, ManageAssistantInput,
    ReadOutput, ReadsOutput, SignInOutput, SignInsOutput, SignOutOutput,
};
use crate::schema::{parse_ids, parse_uuid};
use crate::tools::{
    ToolDeps, already_done, ask_person, invalid_input, json_success, reject_if, require_scopes,
    taken,
};

/// Per assistant.
const SHOWN_APPROVALS: u32 = 20;
const SHOWN_SIGN_INS: i64 = 50;

pub async fn manage_assistant(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageAssistantInput,
) -> Result<CallToolResult, ServiceError> {
    if !auth.caller.scopes().has(AuthScope::VaultRead) {
        require_scopes(auth, &[AuthScope::ContextRead])?;
    }
    let sets = input.document_level.is_some()
        || input.file_level.is_some()
        || input.selected_only.is_some()
        || input.circles.is_some()
        || input.record_ids.is_some();
    reject_if(
        sets != (input.action == ManageAssistantAction::SetAccess),
        "`set_access` needs one of `document_level`, `file_level`, `selected_only`, `circles` and `record_ids`. No other action takes them.",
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
    let action = match input.action {
        ManageAssistantAction::SetAccess => AssistantAction::SetAssistantAccess {
            assistant: target()?,
            limits: NewLimits {
                documents: input.document_level,
                files: input.file_level,
                selected: input.selected_only,
                circles: input
                    .circles
                    .map(|names| names.iter().map(CircleName::try_new).collect())
                    .transpose()?,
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
    ask_person(deps, auth, &input.reason, None, &action).await?;
    let caller = auth.caller.with_reason(input.reason.clone());
    // `None` if this answer was used already.
    let data = match &action {
        AssistantAction::ListReads { ids: [id] } => take_reads(&deps.requests, &caller, *id)
            .await?
            .map(reads)
            .transpose()?,
        AssistantAction::ListAssistants => {
            let only = selected_only.then_some(&own);
            take_assistants(&deps.requests, &caller, only, SHOWN_APPROVALS)
                .await?
                .map(|found| list(found, &own))
                .transpose()?
        }
        _ => {
            // The data first, so that a failed read does not use up the answer.
            let data = match &action {
                AssistantAction::ListSignIns => sign_ins(deps, auth).await?,
                _ => already_done()?,
            };
            taken(deps, auth, &input.reason, &action)
                .await?
                .then_some(data)
        }
    };
    data.ok_or_else(|| {
        ServiceError::tool(
            ErrorCode::PersonRequired,
            "You got the answer to this already. Repeat the call to ask the person again.",
        )
    })
}

fn list(
    found: Vec<(AgentDirectoryEntry, Approvals)>,
    own: &AgentId,
) -> Result<CallToolResult, ServiceError> {
    let assistants = found
        .into_iter()
        .map(|(agent, allowed)| AssistantOutput {
            you: agent.id == *own,
            id: agent.id,
            name: agent.name,
            last_seen: agent.seen,
            document_level: agent.documents,
            file_level: agent.files,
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

fn reads(found: Vec<RecordRead>) -> Result<CallToolResult, ServiceError> {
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

async fn sign_ins(deps: &ToolDeps, auth: &AuthUser) -> Result<CallToolResult, ServiceError> {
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
