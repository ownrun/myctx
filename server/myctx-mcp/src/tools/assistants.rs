//! `manage_assistant`: what the person can also do under Assistants and Account in the console. Changes and data need
//! their click. Another assistant is named only by its ID, so nobody can guess which ones there are.
use myctx_core::db::TxContext;
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::types::AuthUser;
use myctx_oauth::audit::list_user_sign_ins;
use myctx_store::agents::directory;
use myctx_store::approvals::{Approval, RecordRead, approvals, record_reads};
use myctx_store::requests::{as_person, calling_assistant};
use myctx_types::{
    AUDIT_ACTOR_UI, AgentId, AssistantAction, AuthScope, CircleName, NewLimits, RecordUuid,
};
use rmcp::model::CallToolResult;

use super::{
    ToolDeps, already_done, ask_person, invalid_input, json_success, reject_if, require_scopes,
    ro_ctx, taken,
};
use crate::schema::assistants::{
    ApprovalOutput, AssistantOutput, AssistantsOutput, ManageAssistantAction, ManageAssistantInput,
    ReadOutput, ReadsOutput, SignInOutput, SignInsOutput, SignOutOutput,
};
use crate::schema::{parse_ids, parse_uuid};

/// Per assistant.
const SHOWN_APPROVALS: u32 = 20;
const SHOWN_SIGN_INS: i64 = 50;

pub async fn manage_assistant(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageAssistantInput,
) -> Result<CallToolResult, AppError> {
    if !auth.scopes.has(AuthScope::VaultRead) {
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
        let base = deps.config.server.public_base_url_trimmed();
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
    let (own, selected_only) = calling_assistant(&deps.pools, &ro_ctx(deps, auth)).await?;
    let person = as_person(&deps.pools, &ro_ctx(deps, auth));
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
        Some(id) => AgentId::try_new(id).map_err(AppError::from),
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
    // The data first, so that a failed read does not use up the answer.
    let data = match &action {
        AssistantAction::ListReads { ids: [id] } => reads(deps, &person, *id).await?,
        AssistantAction::ListSignIns => sign_ins(deps, auth).await?,
        AssistantAction::ListAssistants => list(deps, &person, &own, selected_only).await?,
        _ => already_done()?,
    };
    if !taken(deps, auth, &input.reason, &action).await? {
        return Err(AppError::tool(
            ErrorCode::PersonRequired,
            "You got the answer to this already. Repeat the call to ask the person again.",
        ));
    }
    Ok(data)
}

async fn list(
    deps: &ToolDeps,
    person: &TxContext,
    own: &AgentId,
    only_own: bool,
) -> Result<CallToolResult, AppError> {
    let mut agents = directory(&deps.pools, person).await?;
    agents.retain(|agent| !only_own || agent.id == *own);
    let ids: Vec<AgentId> = agents.iter().map(|agent| agent.id.clone()).collect();
    let mut allowed = deps
        .pools
        .with_user_tx(person, move |tx| {
            Box::pin(async move {
                let mut allowed = Vec::with_capacity(ids.len());
                for id in &ids {
                    allowed.push(approvals(tx, id, Some(SHOWN_APPROVALS)).await?);
                }
                Ok(allowed)
            })
        })
        .await?
        .into_iter();
    let assistants = agents
        .into_iter()
        .map(|agent| {
            let allowed = allowed.next().unwrap_or_default();
            AssistantOutput {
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
            }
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

async fn reads(
    deps: &ToolDeps,
    person: &TxContext,
    id: RecordUuid,
) -> Result<CallToolResult, AppError> {
    let reads = deps
        .pools
        .with_user_tx(person, move |tx| Box::pin(record_reads(tx, id)))
        .await?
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

async fn sign_ins(deps: &ToolDeps, auth: &AuthUser) -> Result<CallToolResult, AppError> {
    let sign_ins = list_user_sign_ins(&deps.pools, auth.user_id, SHOWN_SIGN_INS)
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
