use myctx_database::records::documents::links::{delete_document_link, upsert_document_link};
use myctx_database::{AuthUser, ServiceError};
use myctx_types::{AuditReason, AuthScope, LinkRelation, ShortDescription};
use rmcp::model::CallToolResult;

use crate::schema::access::sharing::CannotSeeOutput;
use crate::schema::parse_uuid;
use crate::schema::records::links::{
    ManageRecordLinksAction, ManageRecordLinksInput, ManageRecordLinksOutput,
};
use crate::tools::{ToolDeps, json_success, reject_if, require_scopes};

pub(crate) async fn manage_record_links(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageRecordLinksInput,
) -> Result<CallToolResult, ServiceError> {
    require_scopes(auth, &[AuthScope::ContextRead, AuthScope::ContextWrite])?;
    let from_id = parse_uuid(&input.from_id, "from_id")?;
    let to_id = parse_uuid(&input.to_id, "to_id")?;
    reject_if(from_id == to_id, "`from_id` and `to_id` must be different.")?;
    let relation = LinkRelation::try_new(&input.relation)?;
    let reason = AuditReason::try_new(&input.reason)?.into_inner();
    let action = input.action;
    let caller = auth.caller.with_reason(reason);

    let output = match action {
        ManageRecordLinksAction::Link => {
            let note = ShortDescription::try_new(input.note.unwrap_or_default())?;
            let saved =
                upsert_document_link(&deps.database, &caller, from_id, to_id, relation, note)
                    .await?;
            ManageRecordLinksOutput {
                action: action.as_str(),
                from_id: saved.from_id,
                to_id: saved.to_id,
                relation: saved.relation.into_inner(),
                note: Some(saved.note),
                changed: saved.changed,
                cannot_see: CannotSeeOutput::new(saved.cannot_see),
            }
        }
        ManageRecordLinksAction::Unlink => {
            reject_if(
                input.note.is_some(),
                "`note` is not valid for `action: \"unlink\"`.",
            )?;
            delete_document_link(&deps.database, &caller, from_id, to_id, relation.clone()).await?;
            ManageRecordLinksOutput {
                action: action.as_str(),
                from_id,
                to_id,
                relation: relation.into_inner(),
                note: None,
                changed: true,
                cannot_see: None,
            }
        }
    };

    json_success(&output)
}
