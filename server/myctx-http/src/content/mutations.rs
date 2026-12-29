use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{post, put};
use myctx_oauth::WebSessionUser;
use myctx_store::documents::archive::archive_records;
use myctx_store::documents::links::{delete_document_link, upsert_document_link};
use myctx_store::files::restore_version;
use myctx_store::set_sensitive;
use myctx_store::sharing::{ChangedRecords, RecordsToChange};
use myctx_types::{AuditReason, RecordUuid};
use myctx_wire::content::DocumentLinkDirection;

use super::document::reload_first;
use super::dto::{
    ChangeRecordsRequest, ChangedRecordsResponse, ContentDocumentLinkMutationResponse,
    ContentDocumentMutationResponse, CreateDocumentLinkRequest, DeleteDocumentLinkRequest,
    DeleteDocumentLinkResponse, RecordChangeView, SetSensitiveRequest, VersionMutationRequest,
};
use super::sharing::check_count;
use crate::ConsoleState;
use crate::files::views::cannot_see_view;
use crate::http::ConsoleRouter;
use crate::http::{ApiErr, ApiResult, api_json, bad_request, parse_document_id, parse_json};
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .route(
            "/api/content/records/{id}/versions/{version}/restore",
            post(restore_record_version),
        )
        .route("/api/content/records/sensitive", put(put_records_sensitive))
        .route("/api/content/records/archive", post(post_archive_records))
        .route("/api/content/records/restore", post(post_restore_records))
        .route(
            "/api/content/records/{id}/links",
            post(post_api_content_document_link).delete(delete_api_content_document_link),
        )
}

pub(super) fn parse_version(raw: &str) -> Result<i32, ApiErr> {
    raw.parse::<i32>()
        .ok()
        .filter(|&version| version >= 1)
        .ok_or_else(|| bad_request("Invalid version number."))
}

pub(super) fn reason_or_default(reason: Option<&AuditReason>, default: &'static str) -> String {
    reason.map_or_else(|| default.to_string(), |r| r.as_str().to_string())
}

#[derive(Debug, thiserror::Error)]
enum MutationError {
    #[error("Cannot link a document to itself.")]
    SelfLink,
    #[error("Cannot unlink a document from itself.")]
    SelfUnlink,
}

/// The records of a call that changes several, with the revisions that the page showed.
pub(crate) fn records_to_change(
    ids: &[RecordUuid],
    mut shown: BTreeMap<RecordUuid, i32>,
    all_shown: bool,
) -> Result<RecordsToChange, ApiErr> {
    check_count(ids)?;
    // Each once, or the second one would find no revision.
    let ids: BTreeSet<_> = ids.iter().copied().collect();
    let records: RecordsToChange = ids.into_iter().map(|id| (id, shown.remove(&id))).collect();
    if all_shown && records.values().any(Option::is_none) {
        return Err(bad_request(
            "`expected_revisions` must name the revision of each record.",
        ));
    }
    if !shown.is_empty() {
        return Err(bad_request(
            "`expected_revisions` names a record that is not in `ids`.",
        ));
    }
    Ok(records)
}

pub(crate) fn changed_records<F>(done: ChangedRecords<F>) -> axum::response::Response {
    let records = done
        .records
        .into_iter()
        .map(|record| RecordChangeView {
            id: record.id,
            revision: record.revision,
            changed: record.changed,
        })
        .collect();
    api_json(StatusCode::OK, &ChangedRecordsResponse { records })
}

async fn post_archive_records(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<ChangeRecordsRequest>, JsonRejection>,
) -> ApiResult {
    archive_or_restore(&state, &session, parse_json(payload)?, true).await
}

async fn post_restore_records(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<ChangeRecordsRequest>, JsonRejection>,
) -> ApiResult {
    archive_or_restore(&state, &session, parse_json(payload)?, false).await
}

async fn archive_or_restore(
    state: &ConsoleState,
    session: &WebSessionUser,
    req: ChangeRecordsRequest,
    archive: bool,
) -> ApiResult {
    let records = records_to_change(&req.ids, req.expected_revisions, false)?;
    let default_reason = if archive {
        "Archived from web console"
    } else {
        "Restored from web console"
    };
    let reason = reason_or_default(req.reason.as_ref(), default_reason);
    let caller = session.caller().with_reason(reason);
    let done = archive_records(&state.pools, &caller, records, archive)
        .await
        .map_err(reload_first)?;
    Ok(changed_records(done))
}

// =====================================================================// 13. POST /api/content/records/{id}/links
// 14. DELETE /api/content/records/{id}/links
// =====================================================================
#[derive(Debug, PartialEq, Eq)]
struct ValidatedCreateDocumentLink {
    from_id: RecordUuid,
    to_id: RecordUuid,
    relation: String,
    note: String,
    reason: String,
}

fn validate_create_document_link(
    from_id: RecordUuid,
    req: &CreateDocumentLinkRequest,
) -> Result<ValidatedCreateDocumentLink, MutationError> {
    if req.to_id == from_id {
        return Err(MutationError::SelfLink);
    }
    let relation = req.relation.as_str().to_string();
    let note = req
        .note
        .as_ref()
        .map(|n| n.as_str().to_string())
        .unwrap_or_default();
    let reason = reason_or_default(req.reason.as_ref(), "Linked document in web console");
    Ok(ValidatedCreateDocumentLink {
        from_id,
        to_id: req.to_id,
        relation,
        note,
        reason,
    })
}

#[derive(Debug, PartialEq, Eq)]
struct ValidatedDeleteDocumentLink {
    from_id: RecordUuid,
    to_id: RecordUuid,
    direction: DocumentLinkDirection,
    relation: String,
    reason: String,
}

fn validate_delete_document_link(
    document_id: RecordUuid,
    req: &DeleteDocumentLinkRequest,
) -> Result<ValidatedDeleteDocumentLink, MutationError> {
    if req.to_id == document_id {
        return Err(MutationError::SelfUnlink);
    }
    let direction = req.direction.unwrap_or_default();
    let relation = req.relation.as_str().to_string();
    let reason = reason_or_default(req.reason.as_ref(), "Removed document link in web console");
    let (from_id, to_id) = match direction {
        DocumentLinkDirection::Outgoing => (document_id, req.to_id),
        DocumentLinkDirection::Incoming => (req.to_id, document_id),
    };
    Ok(ValidatedDeleteDocumentLink {
        from_id,
        to_id,
        direction,
        relation,
        reason,
    })
}

async fn post_api_content_document_link(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<CreateDocumentLinkRequest>, JsonRejection>,
) -> ApiResult {
    let from_id = parse_document_id(&raw_id)?;
    let req = parse_json(payload)?;
    let validated = validate_create_document_link(from_id, &req).map_err(bad_request)?;
    let caller = session.caller().with_reason(validated.reason);

    let saved = upsert_document_link(
        &state.pools,
        &caller,
        validated.from_id,
        validated.to_id,
        validated.relation,
        validated.note,
        true,
    )
    .await?;
    Ok(api_json(
        StatusCode::OK,
        &ContentDocumentLinkMutationResponse {
            from_id: saved.from_id,
            to_id: saved.to_id,
            relation: saved.relation,
            note: saved.note,
            created_by: saved.created_by,
            created_at: saved.created_at,
            cannot_see: cannot_see_view(saved.cannot_see),
        },
    ))
}

async fn delete_api_content_document_link(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<DeleteDocumentLinkRequest>, JsonRejection>,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let req = parse_json(payload)?;
    let validated = validate_delete_document_link(document_id, &req).map_err(bad_request)?;
    let caller = session.caller().with_reason(validated.reason);

    delete_document_link(
        &state.pools,
        &caller,
        validated.from_id,
        validated.to_id,
        validated.relation,
        validated.direction == DocumentLinkDirection::Incoming,
        false,
    )
    .await?;
    Ok(api_json(
        StatusCode::OK,
        &DeleteDocumentLinkResponse { deleted: true },
    ))
}

/// Make an earlier version the current one, as a new version.
async fn restore_record_version(
    State(state): State<Arc<ConsoleState>>,
    Path((raw_id, raw_version)): Path<(String, String)>,
    Session(session): Session,
    payload: Result<Json<VersionMutationRequest>, JsonRejection>,
) -> ApiResult {
    let id = parse_document_id(&raw_id)?;
    let version = parse_version(&raw_version)?;
    let req = parse_json(payload)?;
    let default_reason = format!("Restored version {version}");
    let caller = session
        .caller()
        .with_reason(req.reason.map_or(default_reason, AuditReason::into_inner));
    let revision = restore_version(&state.pools, &caller, id, req.expected_revision, version)
        .await
        .map_err(reload_first)?;
    Ok(mutation(id, revision, revision != req.expected_revision))
}

async fn put_records_sensitive(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<SetSensitiveRequest>, JsonRejection>,
) -> ApiResult {
    let req = parse_json(payload)?;
    let records = records_to_change(&req.ids, req.expected_revisions, !req.sensitive)?;
    let default_reason = if req.sensitive {
        "Marked as sensitive"
    } else {
        "Marked as not sensitive"
    };
    let caller = session
        .caller()
        .with_reason(reason_or_default(req.reason.as_ref(), default_reason));
    let done = set_sensitive(&state.pools, &caller, &records, req.sensitive)
        .await
        .map_err(reload_first)?;
    Ok(changed_records(done))
}

fn mutation(id: RecordUuid, revision: i32, changed: bool) -> axum::response::Response {
    api_json(
        StatusCode::OK,
        &ContentDocumentMutationResponse {
            id,
            revision,
            archived_at: None,
            changed,
        },
    )
}

#[cfg(test)]
mod tests;
