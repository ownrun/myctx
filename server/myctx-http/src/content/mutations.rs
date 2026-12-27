use std::collections::HashSet;
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{post, put};
use myctx_oauth::WebSessionUser;
use myctx_store::documents::archive::{bulk_archive_documents, set_document_archived};
use myctx_store::documents::links::{delete_document_link, upsert_document_link};
use myctx_store::files::{cannot_see, restore_version};
use myctx_store::set_sensitive;
use myctx_types::{AuditReason, MAX_BULK_ARCHIVE_IDS, RecordUuid};
use myctx_wire::content::DocumentLinkDirection;

use super::document::reload_first;
use super::dto::{
    ContentBulkArchiveRequest, ContentBulkArchiveResponse, ContentDocumentLinkMutationResponse,
    ContentDocumentMutationRequest, ContentDocumentMutationResponse, CreateDocumentLinkRequest,
    DeleteDocumentLinkRequest, DeleteDocumentLinkResponse, SetSensitiveRequest,
    VersionMutationRequest, cannot_see_view,
};
use crate::ConsoleState;
use crate::http::ConsoleRouter;
use crate::http::{ApiErr, ApiResult, api_json, bad_request, parse_document_id, parse_json};
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .route(
            "/api/content/records/{id}/versions/{version}/restore",
            post(restore_record_version),
        )
        .route(
            "/api/content/records/{id}/sensitive",
            put(put_record_sensitive),
        )
        .route(
            "/api/content/records/bulk-archive",
            post(post_api_content_bulk_archive),
        )
        .route(
            "/api/content/records/{id}/archive",
            post(post_api_content_document_archive),
        )
        .route(
            "/api/content/records/{id}/restore",
            post(post_api_content_document_restore),
        )
        .route(
            "/api/content/records/{id}/links",
            post(post_api_content_document_link).delete(delete_api_content_document_link),
        )
}

// =====================================================================// 8. POST /api/content/records/{id}/archive
// 9. POST /api/content/records/{id}/restore
// 10. POST /api/content/records/bulk-archive
// =====================================================================
/// One request that changes a document together with its files is not there yet. Say so instead of leaving them out.
pub fn refuse_files(also: &[RecordUuid]) -> Result<(), ApiErr> {
    if also.is_empty() {
        return Ok(());
    }
    Err(bad_request("Change the attached files one by one."))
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
    #[error("At least one document ID is required.")]
    EmptyIds,
    #[error("At most {MAX_BULK_ARCHIVE_IDS} document IDs may be archived in one request.")]
    TooManyIds,
    #[error("Cannot link a document to itself.")]
    SelfLink,
    #[error("Cannot unlink a document from itself.")]
    SelfUnlink,
}

fn validate_bulk_archive_ids(ids: &[RecordUuid]) -> Result<Vec<RecordUuid>, MutationError> {
    if ids.is_empty() {
        return Err(MutationError::EmptyIds);
    }
    if ids.len() > MAX_BULK_ARCHIVE_IDS {
        return Err(MutationError::TooManyIds);
    }
    let mut seen = HashSet::with_capacity(ids.len());
    Ok(ids.iter().copied().filter(|id| seen.insert(*id)).collect())
}

async fn post_api_content_document_archive(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<ContentDocumentMutationRequest>, JsonRejection>,
) -> ApiResult {
    mutate_document_archive_state(state, raw_id, session, payload, true).await
}

async fn post_api_content_document_restore(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<ContentDocumentMutationRequest>, JsonRejection>,
) -> ApiResult {
    mutate_document_archive_state(state, raw_id, session, payload, false).await
}

async fn mutate_document_archive_state(
    state: Arc<ConsoleState>,
    raw_id: String,
    session: WebSessionUser,
    payload: Result<Json<ContentDocumentMutationRequest>, JsonRejection>,
    archive: bool,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let req = parse_json(payload)?;
    refuse_files(&req.also)?;
    if req.expected_revision < 1 {
        return Err(bad_request("expected_revision must be >= 1."));
    }
    let default_reason = if archive {
        "Archived from web console"
    } else {
        "Restored from web console"
    };
    let reason = reason_or_default(req.reason.as_ref(), default_reason);
    let tx_ctx = state.write_tx(session.user_id, reason);

    let res = set_document_archived(
        &state.pools,
        &tx_ctx,
        document_id,
        req.expected_revision,
        archive,
    )
    .await
    .map_err(|e| e.into_app_error("Reload and try again."))?;
    Ok(api_json(
        StatusCode::OK,
        &ContentDocumentMutationResponse {
            id: res.id,
            revision: res.revision,
            archived_at: res.archived_at,
            changed: res.changed,
        },
    ))
}

async fn post_api_content_bulk_archive(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<ContentBulkArchiveRequest>, JsonRejection>,
) -> ApiResult {
    let req = parse_json(payload)?;
    let dedup_ids = validate_bulk_archive_ids(&req.ids).map_err(bad_request)?;
    let reason = reason_or_default(req.reason.as_ref(), "Bulk archived from web console");
    let tx_ctx = state.write_tx(session.user_id, reason);

    let res = bulk_archive_documents(&state.pools, &tx_ctx, dedup_ids, false).await?;
    Ok(api_json(
        StatusCode::OK,
        &ContentBulkArchiveResponse {
            archived_ids: res.archived_ids,
            already_archived_ids: res.already_archived_ids,
            skipped_ids: res.skipped_ids,
        },
    ))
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
    let tx_ctx = state.write_tx(session.user_id, validated.reason);

    let saved = upsert_document_link(
        &state.pools,
        &tx_ctx,
        validated.from_id,
        validated.to_id,
        validated.relation,
        validated.note,
        true,
    )
    .await?;
    let cannot_see = if saved.relation.as_str() == "attachment" {
        let (document, file) = (saved.from_id, saved.to_id);
        state
            .pools
            .with_user_tx(&state.read_tx(session.user_id), move |tx| {
                Box::pin(cannot_see(tx, document, file))
            })
            .await
            .map(|found| Some(cannot_see_view(found)))?
            .filter(|found| !found.is_empty())
    } else {
        None
    };
    Ok(api_json(
        StatusCode::OK,
        &ContentDocumentLinkMutationResponse {
            from_id: saved.from_id,
            to_id: saved.to_id,
            relation: saved.relation,
            note: saved.note,
            created_by: saved.created_by,
            created_at: saved.created_at,
            cannot_see,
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
    let tx_ctx = state.write_tx(session.user_id, validated.reason);

    delete_document_link(
        &state.pools,
        &tx_ctx,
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
    let ctx = state.write_tx(
        session.user_id,
        req.reason
            .map_or(default_reason, AuditReason::into_inner),
    );
    let revision = state
        .pools
        .with_file_user_tx(&ctx, move |tx| {
            Box::pin(restore_version(tx, id, req.expected_revision, version))
        })
        .await
        .map_err(reload_first)?;
    let restored = revision != req.expected_revision;
    if restored {
        state.pools.wake_file_indexing();
    }
    Ok(mutation(id, revision, restored))
}

async fn put_record_sensitive(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<SetSensitiveRequest>, JsonRejection>,
) -> ApiResult {
    let id = parse_document_id(&raw_id)?;
    let req = parse_json(payload)?;
    refuse_files(&req.also)?;
    let default_reason = if req.sensitive {
        "Marked as sensitive"
    } else {
        "Marked as not sensitive"
    };
    let ctx = state.write_tx(
        session.user_id,
        reason_or_default(req.reason.as_ref(), default_reason),
    );
    let revision = state
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(set_sensitive(tx, id, req.expected_revision, req.sensitive))
        })
        .await?;
    if !req.sensitive {
        state.pools.wake_file_indexing();
    }
    Ok(mutation(id, revision, true))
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
