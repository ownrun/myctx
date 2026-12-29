use myctx_caller::{AuthUser, ErrorCode, ServiceError};
use myctx_records::documents::links::{delete_document_link, upsert_document_link};
use myctx_types::{AuditReason, AuthScope, LinkRelation, ShortDescription};
use rmcp::model::CallToolResult;

use crate::schema::access::sharing::CannotSeeOutput;
use crate::schema::parse_uuid;
use crate::schema::records::links::{
    ManageRecordLinksAction, ManageRecordLinksInput, ManageRecordLinksOutput,
};
use crate::tools::{ToolDeps, json_success, require_scopes};

pub async fn manage_record_links(
    deps: &ToolDeps,
    auth: &AuthUser,
    input: ManageRecordLinksInput,
) -> Result<CallToolResult, ServiceError> {
    require_scopes(auth, &[AuthScope::ContextRead, AuthScope::ContextWrite])?;
    let from_id = parse_uuid(&input.from_id, "from_id")?;
    let to_id = parse_uuid(&input.to_id, "to_id")?;
    if from_id == to_id {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "`from_id` and `to_id` must be different.",
        ));
    }
    let relation = LinkRelation::try_new(&input.relation)?.into_inner();
    let reason = AuditReason::try_new(&input.reason)?.into_inner();
    let action = input.action;

    let note = match action {
        ManageRecordLinksAction::Link => {
            ShortDescription::try_new(input.note.unwrap_or_default())?.into_inner()
        }
        ManageRecordLinksAction::Unlink => {
            if input.note.is_some() {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`note` is not valid for `action: \"unlink\"`.",
                ));
            }
            String::new()
        }
    };

    let caller = auth.caller.with_reason(reason);

    let output = match action {
        ManageRecordLinksAction::Link => {
            let saved = upsert_document_link(
                &deps.records,
                &caller,
                from_id,
                to_id,
                relation,
                note,
                false,
            )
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
            delete_document_link(
                &deps.records,
                &caller,
                from_id,
                to_id,
                relation.clone(),
                false,
                true,
            )
            .await?;
            ManageRecordLinksOutput {
                action: action.as_str(),
                from_id,
                to_id,
                relation,
                note: None,
                changed: true,
                cannot_see: None,
            }
        }
    };

    json_success(&output)
}
