use std::collections::HashSet;
use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::DefaultBodyLimit;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use myctx_core::error::AppError;
use myctx_oauth::WebSessionUser;
use myctx_store::agents::{self, AgentDocumentsFilter, AgentLimits};
use myctx_store::documents as documents_domain;
use myctx_store::secrets::{
    self as secrets_domain, FieldChange, MAX_SECRET_DATA_BYTES, RevokeScope, SecretRead,
    SingleApprovalAction,
};
use myctx_types::{
    AgentId, AgentName, ApprovalUuid, AuditReason, DocumentUuid, FieldVersionUuid, FileUuid,
    MAX_BULK_ARCHIVE_IDS, SecretFieldKey, UploadFilename,
};
use myctx_wire::OkResponse;
use myctx_wire::agents::{AgentDocumentsQuery, AgentLimitsRequest, NewAgentDefaults};
use myctx_wire::content::{DocumentLinkDirection, SecretReadTarget, SecretReadView, SecretReader};
use serde::Deserialize;

use super::dto::{
    AgentNameRequest, ApprovalAction, ApprovalDecisionRequest, ApprovalFilter,
    ContentBulkArchiveRequest, ContentBulkArchiveResponse, ContentDocumentLinkMutationResponse,
    ContentDocumentMutationRequest, ContentDocumentMutationResponse, CreateDocumentLinkRequest,
    DeleteDocumentLinkRequest, DeleteDocumentLinkResponse, FileProtectionRequest, PutSecretRequest,
    PutSecretResponse, RestoreFileVersionResponse, RevealedFieldView, SecretRevealRequest,
    SecretRevealResponse, SecretVersionState, SecretVersionView, agent_documents_view, agent_view,
    approval_view, inactive_agent_view,
};
use super::parsing::parse_file_id;
use crate::ConsoleState;
use crate::http::ConsoleRouter;
use crate::http::no_cache_json;
use crate::http::{
    ApiErr, ApiResult, api_error_with_code, api_json, bad_request, parse_document_id, parse_json,
    parse_uuid,
};
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .route("/api/secret-agents/{agent}/name", put(put_agent_name))
        .route("/api/secret-agents/inactive", get(get_inactive_agents))
        .route("/api/secret-agents/{agent}/forget", post(forget_agent))
        .route("/api/agents/{agent}/name", put(put_agent_name))
        .route("/api/agents", get(get_agents))
        .route(
            "/api/agent-defaults",
            get(get_agent_defaults).put(put_agent_defaults),
        )
        .route(
            "/api/agents/{agent}",
            get(get_agent_documents).put(put_agent_access),
        )
        .route(
            "/api/content/files/{id}/versions/{source}/restore",
            post(restore_file_version),
        )
        .route(
            "/api/content/files/{id}/protection",
            put(put_file_protection),
        )
        .route("/api/secret-approvals", get(get_approvals))
        .route("/api/secret-approvals/{id}", post(decide_approval))
        .route(
            "/api/content/documents/bulk-archive",
            post(post_api_content_bulk_archive),
        )
        .route(
            "/api/content/documents/{id}/archive",
            post(post_api_content_document_archive),
        )
        .route(
            "/api/content/documents/{id}/restore",
            post(post_api_content_document_restore),
        )
        .route(
            "/api/content/documents/{id}/secret",
            put(put_api_content_document_secret).layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .route(
            "/api/content/documents/{id}/secret/versions",
            get(get_api_content_document_secret_versions),
        )
        .route(
            "/api/content/documents/{id}/secret/reads",
            get(get_api_content_document_secret_reads),
        )
        .route(
            "/api/content/documents/{id}/secret/reveal",
            post(post_api_content_document_secret_reveal),
        )
        .route(
            "/api/content/documents/{id}/links",
            post(post_api_content_document_link).delete(delete_api_content_document_link),
        )
}

/// How many earlier values the history shows. The current ones are always there.
const MAX_SECRET_VERSIONS_LIST_LIMIT: i64 = 200;

// ============================================================================
// 8. POST /api/content/documents/{id}/archive
// 9. POST /api/content/documents/{id}/restore
// 10. POST /api/content/documents/bulk-archive
// ============================================================================

fn reason_or_default(reason: Option<&AuditReason>, default: &'static str) -> String {
    reason.map_or_else(|| default.to_string(), |r| r.as_str().to_string())
}

#[derive(Debug, thiserror::Error)]
enum MutationError {
    #[error("At least one document ID is required.")]
    EmptyIds,
    #[error("At most {MAX_BULK_ARCHIVE_IDS} document IDs may be archived in one request.")]
    TooManyIds,
    #[error("Invalid JSON request body: {0}")]
    Json(#[from] serde_json::Error),
    #[error("`fields` or `remove` must contain at least one field.")]
    NoSecretChange,
    #[error("Each secret field can be listed only once.")]
    DuplicateField,
    #[error("Secret values must not contain NUL bytes.")]
    NullByte,
    #[error("The secret values are larger than {MAX_SECRET_DATA_BYTES} bytes together.")]
    PayloadSize,
    #[error("Cannot link a document to itself.")]
    SelfLink,
    #[error("Cannot unlink a document from itself.")]
    SelfUnlink,
}

fn validate_bulk_archive_ids(ids: &[DocumentUuid]) -> Result<Vec<DocumentUuid>, MutationError> {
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
    if req.expected_version < 1 {
        return Err(bad_request("expected_version must be >= 1."));
    }
    let default_reason = if archive {
        "Archived from web console"
    } else {
        "Restored from web console"
    };
    let reason = reason_or_default(req.reason.as_ref(), default_reason);
    let tx_ctx = state.write_tx(session.user_id, reason);

    let res = documents_domain::set_document_archived(
        &state.pools,
        &tx_ctx,
        document_id,
        req.expected_version,
        archive,
    )
    .await
    .map_err(|e| e.into_app_error("Reload and try again."))?;
    Ok(api_json(
        StatusCode::OK,
        &ContentDocumentMutationResponse {
            id: res.id,
            version: res.version,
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

    let res =
        documents_domain::bulk_archive_documents(&state.pools, &tx_ctx, dedup_ids, false).await?;
    Ok(api_json(
        StatusCode::OK,
        &ContentBulkArchiveResponse {
            archived_ids: res.archived_ids,
            already_archived_ids: res.already_archived_ids,
            skipped_ids: res.skipped_ids,
        },
    ))
}

// ============================================================================
// 11. POST /api/content/documents/{id}/secret/reveal (audited vault read)
// ============================================================================

fn parse_secret_reveal_body(
    body: &Bytes,
) -> Result<(Option<FieldVersionUuid>, String), serde_json::Error> {
    let req = if body.iter().all(u8::is_ascii_whitespace) {
        SecretRevealRequest::default()
    } else {
        serde_json::from_slice::<SecretRevealRequest>(body)?
    };
    let reason = reason_or_default(req.reason.as_ref(), "Revealed secret in web console");
    Ok((req.version_id, reason))
}

async fn post_api_content_document_secret_reveal(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    body: Bytes,
) -> ApiResult {
    let cipher = secret_cipher(&state)?;
    let document_id = parse_document_id(&raw_id)?;
    let (entry, reason) = parse_secret_reveal_body(&body)
        .map_err(MutationError::from)
        .map_err(bad_request)?;
    let ctx = state.write_tx(session.user_id, reason);
    let fields = secrets_domain::reveal_fields(&state.pools, cipher, &ctx, document_id, entry)
        .await?
        .into_iter()
        .map(|field| RevealedFieldView {
            id: field.id,
            name: field.name,
            value: field.value,
            created_by: field.created_by,
            created_at: field.created_at,
        })
        .collect();
    Ok(no_cache_json(&SecretRevealResponse {
        document_id,
        version_id: entry,
        fields,
    }))
}

// ============================================================================
// 12. GET /api/content/documents/{id}/secret/versions (metadata-only version list)
// 13. PUT /api/content/documents/{id}/secret (add, change and remove secret fields)
// ============================================================================

fn json_contains_nul(val: &serde_json::Value) -> bool {
    match val {
        serde_json::Value::String(s) => s.contains('\0'),
        serde_json::Value::Array(values) => values.iter().any(json_contains_nul),
        serde_json::Value::Object(map) => map
            .iter()
            .any(|(k, v)| k.contains('\0') || json_contains_nul(v)),
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            false
        }
    }
}

fn validate_put_secret_payload(
    req: PutSecretRequest,
) -> Result<(Vec<FieldChange>, Vec<FieldVersionUuid>, String), MutationError> {
    let reason = reason_or_default(req.reason.as_ref(), "Updated secret in web console");
    if req.fields.is_empty() && req.remove.is_empty() {
        return Err(MutationError::NoSecretChange);
    }
    let mut names = HashSet::new();
    let mut ids = HashSet::new();
    if !req.fields.iter().all(|field| {
        names.insert(field.name.as_str()) && field.replaces.is_none_or(|id| ids.insert(id))
    }) || !req.remove.iter().all(|id| ids.insert(*id))
    {
        return Err(MutationError::DuplicateField);
    }
    if req
        .fields
        .iter()
        .any(|field| json_contains_nul(&field.value))
    {
        return Err(MutationError::NullByte);
    }
    let bytes: usize = req
        .fields
        .iter()
        .map(|field| field.name.as_str().len() + field.value.to_string().len())
        .sum();
    if bytes > MAX_SECRET_DATA_BYTES {
        return Err(MutationError::PayloadSize);
    }
    let changes = req
        .fields
        .into_iter()
        .map(|field| FieldChange {
            name: field.name,
            value: field.value,
            replaces: field.replaces,
        })
        .collect();
    Ok((changes, req.remove, reason))
}

async fn get_api_content_document_secret_versions(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let ctx = state.read_tx(session.user_id);
    let versions: Vec<_> = secrets_domain::field_versions(
        &state.pools,
        &ctx,
        document_id,
        MAX_SECRET_VERSIONS_LIST_LIMIT,
    )
    .await?
    .into_iter()
    .map(|version| SecretVersionView {
        id: version.id,
        name: version.name,
        state: match (version.archived, version.replaced) {
            (false, _) => SecretVersionState::Current,
            (true, true) => SecretVersionState::Replaced,
            (true, false) => SecretVersionState::Removed,
        },
        created_by: version.created_by,
        created_at: version.created_at,
    })
    .collect();
    Ok(no_cache_json(&versions))
}

async fn get_api_content_document_secret_reads(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let ctx = state.read_tx(session.user_id);
    let reads = secrets_domain::secret_reads(&state.pools, &ctx, document_id)
        .await?
        .into_iter()
        .map(secret_read_view)
        .collect::<Result<Vec<_>, AppError>>()?;
    Ok(no_cache_json(&reads))
}

fn secret_read_view(read: SecretRead) -> Result<SecretReadView, AppError> {
    let target = match read.keys {
        // A name from before validation must not hide the other reads.
        Some(keys) => SecretReadTarget::Fields(
            keys.into_iter()
                .filter_map(|key| {
                    SecretFieldKey::try_new(key)
                        .inspect_err(|error| {
                            tracing::warn!(%error, "secret read has an invalid field name");
                        })
                        .ok()
                })
                .collect(),
        ),
        None => SecretReadTarget::File(
            read.filename
                .as_deref()
                .and_then(UploadFilename::sanitize_truncated)
                .map(UploadFilename::try_new)
                .transpose()
                .map_err(|error| AppError::Internal(error.into()))?,
        ),
    };
    let reader = match (read.in_console, read.agent_name, read.agent_id) {
        (true, ..) => SecretReader::Console,
        (false, Some(name), _) => SecretReader::Agent(
            AgentName::try_new(name).map_err(|error| AppError::Internal(error.into()))?,
        ),
        (false, None, Some(_)) => SecretReader::RemovedAgent,
        (false, None, None) => SecretReader::UnidentifiedApp,
    };
    Ok(SecretReadView {
        read_at: read.read_at,
        person: read.person,
        target,
        reader,
    })
}

async fn put_api_content_document_secret(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<PutSecretRequest>, JsonRejection>,
) -> ApiResult {
    let cipher = secret_cipher(&state)?;
    let document_id = parse_document_id(&raw_id)?;
    let (changes, remove, reason) =
        validate_put_secret_payload(parse_json(payload)?).map_err(bad_request)?;
    let ctx = state.write_tx(session.user_id, reason);
    let outcome =
        secrets_domain::save_fields(&state.pools, cipher, &ctx, document_id, changes, remove)
            .await?;
    Ok(no_cache_json(&PutSecretResponse { outcome }))
}

// ============================================================================
// 13. POST /api/content/documents/{id}/links
// 14. DELETE /api/content/documents/{id}/links
// ============================================================================

#[derive(Debug, PartialEq, Eq)]
struct ValidatedCreateDocumentLink {
    from_id: DocumentUuid,
    to_id: DocumentUuid,
    relation: String,
    note: String,
    reason: String,
}

fn validate_create_document_link(
    from_id: DocumentUuid,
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
    from_id: DocumentUuid,
    to_id: DocumentUuid,
    direction: DocumentLinkDirection,
    relation: String,
    reason: String,
}

fn validate_delete_document_link(
    document_id: DocumentUuid,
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

    let saved = documents_domain::upsert_document_link(
        &state.pools,
        &tx_ctx,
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

    documents_domain::delete_document_link(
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

async fn get_agents(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
) -> ApiResult {
    let ctx = state.read_tx(session.user_id);
    let agents: Vec<_> = agents::directory(&state.pools, &ctx)
        .await?
        .into_iter()
        .map(agent_view)
        .collect();
    Ok(no_cache_json(&agents))
}

async fn get_agent_defaults(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
) -> ApiResult {
    let ctx = state.read_tx(session.user_id);
    let limited = agents::new_agents_limited(&state.pools, &ctx).await?;
    Ok(no_cache_json(&NewAgentDefaults { limited }))
}

async fn put_agent_defaults(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
    payload: Result<Json<NewAgentDefaults>, JsonRejection>,
) -> ApiResult {
    let limited = parse_json(payload)?.limited;
    let ctx = state.write_tx(session.user_id, "Update access for new agents".into());
    agents::limit_new_agents(&state.pools, &ctx, limited).await?;
    Ok(no_cache_json(&NewAgentDefaults { limited }))
}

fn parse_agent_id(raw: String) -> Result<AgentId, ApiErr> {
    let Ok(id) = AgentId::try_new(raw) else {
        return Err(bad_request("Unknown agent."));
    };
    Ok(id)
}

async fn get_agent_documents(
    State(state): State<Arc<ConsoleState>>,
    Path(agent): Path<String>,
    Query(page): Query<AgentDocumentsQuery>,
    Session(session): Session,
) -> ApiResult {
    let agent = parse_agent_id(agent)?;
    let ctx = state.read_tx(session.user_id);
    let filter = AgentDocumentsFilter {
        q: page.q,
        offset: page.offset,
        edit: page.edit,
    };
    let page = agents::documents(&state.pools, &ctx, agent, filter).await?;
    Ok(no_cache_json(&agent_documents_view(page)))
}

async fn put_agent_access(
    State(state): State<Arc<ConsoleState>>,
    Path(agent): Path<String>,
    Session(session): Session,
    payload: Result<Json<AgentLimitsRequest>, JsonRejection>,
) -> ApiResult {
    let agent = parse_agent_id(agent)?;
    let req = parse_json(payload)?;
    let ctx = state.write_tx(session.user_id, "Update agent access".into());
    let limits = AgentLimits {
        revision: req.revision,
        selected: req.selected,
        files: req.files,
        documents: req.documents,
        circles: req.circles,
    };
    agents::save(&state.pools, &ctx, agent, limits).await?;
    Ok(no_cache_json(&OkResponse::OK))
}

async fn restore_file_version(
    State(state): State<Arc<ConsoleState>>,
    Path((current, source)): Path<(FileUuid, FileUuid)>,
    Session(session): Session,
) -> ApiResult {
    let ctx = state.write_tx(session.user_id, format!("Restore file version {source}"));
    let id = state
        .pools
        .with_file_user_tx(&ctx, move |tx| {
            Box::pin(myctx_store::restore_file_revision(tx, current, source))
        })
        .await?;
    state.pools.wake_file_indexing();
    Ok(no_cache_json(&RestoreFileVersionResponse { file_id: id }))
}

async fn put_file_protection(
    State(state): State<Arc<ConsoleState>>,
    Path(raw): Path<String>,
    Session(session): Session,
    payload: Result<Json<FileProtectionRequest>, JsonRejection>,
) -> ApiResult {
    let id = parse_file_id(&raw)?;
    let secret = parse_json(payload)?.is_secret;
    let ctx = state.write_tx(
        session.user_id,
        if secret {
            "Protect attachment"
        } else {
            "Remove attachment protection"
        }
        .into(),
    );
    secrets_domain::protect_file(&state.pools, &ctx, id, secret).await?;
    Ok(no_cache_json(&OkResponse::OK))
}

async fn get_approvals(
    Query(filter): Query<ApprovalFilter>,
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
) -> ApiResult {
    let tx = state.read_tx(session.user_id);
    let approvals: Vec<_> = secrets_domain::approvals(
        &state.pools,
        secrets_domain::SecretCipher::from_config(&state.config).map_err(AppError::Internal)?,
        &tx,
        filter.document_id,
    )
    .await?
    .into_iter()
    .map(approval_view)
    .collect();
    Ok(no_cache_json(&approvals))
}

async fn get_inactive_agents(
    State(state): State<Arc<ConsoleState>>,
    Session(session): Session,
) -> ApiResult {
    let tx = state.read_tx(session.user_id);
    let agents: Vec<_> = secrets_domain::inactive_agents(&state.pools, &tx)
        .await?
        .into_iter()
        .map(inactive_agent_view)
        .collect();
    Ok(no_cache_json(&agents))
}

async fn forget_agent(
    State(state): State<Arc<ConsoleState>>,
    Path(agent): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let agent = parse_agent_id(agent)?;
    let tx = state.write_tx(session.user_id, "Forget inactive agent".into());
    secrets_domain::forget_agent(&state.pools, &tx, agent).await?;
    Ok(no_cache_json(&OkResponse::OK))
}

async fn put_agent_name(
    State(state): State<Arc<ConsoleState>>,
    Path(agent): Path<String>,
    Session(session): Session,
    payload: Result<Json<AgentNameRequest>, JsonRejection>,
) -> ApiResult {
    let agent = parse_agent_id(agent)?;
    let payload = parse_json(payload)?;
    let tx = state.write_tx(session.user_id, "Rename agent".into());
    secrets_domain::name_agent(&state.pools, &tx, agent, payload.name).await?;
    Ok(no_cache_json(&OkResponse::OK))
}

/// Raw HTTP input for `POST /api/content/approvals/{id}` so only string `action` values
/// are accepted (rejecting Serde's externally tagged enum object form `{"action":{"always":null}}`)
/// and unsupported strings preserve the original error message.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawApprovalDecisionInput {
    action: String,
    #[serde(default)]
    expected_ids: Option<Vec<ApprovalUuid>>,
}

fn parse_approval_decision(
    raw: RawApprovalDecisionInput,
) -> Result<ApprovalDecisionRequest, ApiErr> {
    let action = ApprovalAction::parse_exact(&raw.action).ok_or_else(|| {
        bad_request("This request is unavailable or the decision is not allowed.")
    })?;
    Ok(ApprovalDecisionRequest {
        action,
        expected_ids: raw.expected_ids,
    })
}

async fn decide_approval(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
    payload: Result<Json<RawApprovalDecisionInput>, JsonRejection>,
) -> ApiResult {
    let id: ApprovalUuid = parse_uuid(&raw_id, "approval")?;
    let decision = parse_approval_decision(parse_json(payload)?)?;
    let tx = state.write_tx(session.user_id, "Review secret access".to_string());
    enum DecisionTarget {
        Revoke(RevokeScope),
        Single(SingleApprovalAction),
    }

    let target = match decision.action {
        ApprovalAction::RevokeAgent => DecisionTarget::Revoke(RevokeScope::Agent),
        ApprovalAction::RevokeConnection => DecisionTarget::Revoke(RevokeScope::Connection),
        ApprovalAction::RevokeField => DecisionTarget::Revoke(RevokeScope::Field),
        ApprovalAction::Once => DecisionTarget::Single(SingleApprovalAction::Once),
        ApprovalAction::Always => DecisionTarget::Single(SingleApprovalAction::Always),
        ApprovalAction::Deny => DecisionTarget::Single(SingleApprovalAction::Deny),
        ApprovalAction::Revoke => DecisionTarget::Single(SingleApprovalAction::Revoke),
    };
    match target {
        DecisionTarget::Revoke(scope) => {
            let ids = decision
                .expected_ids
                .ok_or_else(|| bad_request("Missing approval IDs."))?;
            secrets_domain::revoke_approvals(&state.pools, &tx, id, scope, ids).await?;
        }
        DecisionTarget::Single(action) => {
            if decision.expected_ids.is_some()
                || !secrets_domain::decide_approval(&state.pools, &tx, id, action).await?
            {
                return Err(bad_request(
                    "This request is unavailable or the decision is not allowed.",
                ));
            }
        }
    }
    Ok(no_cache_json(&OkResponse::OK))
}

fn secret_cipher(state: &ConsoleState) -> Result<secrets_domain::SecretCipher, ApiErr> {
    secrets_domain::SecretCipher::from_config(&state.config)
        .map_err(AppError::Internal)?
        .ok_or_else(|| {
            ApiErr::from(api_error_with_code(
                StatusCode::FORBIDDEN,
                "secrets_disabled",
                "This server has no key for secret fields.",
            ))
        })
}

#[cfg(test)]
mod tests;
