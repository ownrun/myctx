use std::collections::HashSet;
use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use myctx_core::validated::{AuditReason, LinkRelation, SecretFieldKey, ShortDescription};
use myctx_store::agents;
use myctx_store::documents as documents_domain;
use myctx_store::secrets::{
    self as secrets_domain, MAX_SECRET_DATA_BYTES, MAX_SECRET_KEYS, RevokeScope, SecretLookup,
    UpsertSecretParams,
};
use myctx_store::{format_opt_ts, format_ts};
use uuid::Uuid;

use super::dto::{
    ContentBulkArchiveRequest, ContentBulkArchiveResponse, ContentDocumentLinkMutationResponse,
    ContentDocumentMutationRequest, ContentDocumentMutationResponse, CreateDocumentLinkRequest,
    DeleteDocumentLinkRequest, DeleteDocumentLinkResponse, PutSecretRequest, PutSecretResponse,
    SecretRevealRequest, SecretRevealResponse, SecretVersionSummary, SecretVersionsResponse,
};
use super::parsing::{no_cache_json, require_secrets_enabled};
use crate::circles::{
    ApiResult, bad_request, parse_document_id, parse_json, require_session, require_write_session,
    ui_ro_tx, ui_rw_tx,
};
use crate::routes::{SourcesState, api_json};

const MAX_BULK_ARCHIVE_IDS: usize = 100;
const MAX_SECRET_VERSIONS_LIST_LIMIT: i64 = 50;

// ============================================================================
// 8. POST /api/content/documents/{id}/archive
// 9. POST /api/content/documents/{id}/restore
// 10. POST /api/content/documents/bulk-archive
// ============================================================================

pub fn validate_mutation_reason(
    raw: Option<&str>,
    default: &'static str,
) -> Result<String, String> {
    AuditReason::parse_or_default(raw, default)
        .map(AuditReason::into_inner)
        .map_err(|e| e.to_string())
}

pub fn validate_bulk_archive_ids(ids: &[Uuid]) -> Result<Vec<Uuid>, String> {
    if ids.is_empty() {
        return Err("At least one document ID is required.".to_string());
    }
    if ids.len() > MAX_BULK_ARCHIVE_IDS {
        return Err(format!(
            "At most {MAX_BULK_ARCHIVE_IDS} document IDs may be archived in one request."
        ));
    }
    let mut seen = HashSet::with_capacity(ids.len());
    let mut out = Vec::with_capacity(ids.len());
    for &id in ids {
        if seen.insert(id) {
            out.push(id);
        }
    }
    Ok(out)
}

pub async fn post_api_content_document_archive(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ContentDocumentMutationRequest>, JsonRejection>,
) -> ApiResult {
    mutate_document_archive_state(state, raw_id, headers, payload, true).await
}

pub async fn post_api_content_document_restore(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ContentDocumentMutationRequest>, JsonRejection>,
) -> ApiResult {
    mutate_document_archive_state(state, raw_id, headers, payload, false).await
}

pub async fn mutate_document_archive_state(
    state: Arc<SourcesState>,
    raw_id: String,
    headers: HeaderMap,
    payload: Result<Json<ContentDocumentMutationRequest>, JsonRejection>,
    archive: bool,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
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
    let reason =
        validate_mutation_reason(req.reason.as_deref(), default_reason).map_err(bad_request)?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);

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
            archived_at: format_opt_ts(res.archived_at),
            changed: res.changed,
        },
    ))
}

pub async fn post_api_content_bulk_archive(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
    payload: Result<Json<ContentBulkArchiveRequest>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let req = parse_json(payload)?;
    let dedup_ids = validate_bulk_archive_ids(&req.ids).map_err(bad_request)?;
    let reason = validate_mutation_reason(req.reason.as_deref(), "Bulk archived from web console")
        .map_err(bad_request)?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);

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

pub fn parse_secret_reveal_body(body: &Bytes) -> Result<(Option<i32>, String), String> {
    let req = if body.iter().all(u8::is_ascii_whitespace) {
        SecretRevealRequest::default()
    } else {
        serde_json::from_slice::<SecretRevealRequest>(body)
            .map_err(|e| format!("Invalid JSON request body: {e}"))?
    };
    if let Some(v) = req.version
        && v < 1
    {
        return Err("version must be >= 1.".to_string());
    }
    let reason = validate_mutation_reason(req.reason.as_deref(), "Revealed secret in web console")?;
    Ok((req.version, reason))
}

pub async fn post_api_content_document_secret_reveal(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    require_secrets_enabled(&state, "Vault secret reveal is disabled on this server.")?;
    let document_id = parse_document_id(&raw_id)?;
    let (requested_version, reason) = parse_secret_reveal_body(&body).map_err(bad_request)?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);

    let revealed = secrets_domain::reveal_secret(
        &state.pools,
        &tx_ctx,
        SecretLookup::ById(document_id),
        requested_version,
        false,
    )
    .await?;
    Ok(no_cache_json(&SecretRevealResponse {
        document_id: revealed.document_id,
        space: revealed.space,
        version: revealed.version,
        latest_version: revealed.latest_version,
        is_historical: revealed.is_historical,
        updated_by: revealed.updated_by,
        updated_at: format_ts(revealed.updated_at),
        data: revealed.data,
    }))
}

// ============================================================================
// 12. GET /api/content/documents/{id}/secret/versions (metadata-only version list)
// 13. PUT /api/content/documents/{id}/secret (create/update secret)
// ============================================================================

pub fn compute_secret_capabilities(
    allow_secrets: bool,
    can_access_vault: bool,
    can_select_secrets: bool,
    can_write_secrets: bool,
    has_secret: bool,
    my_access: i16,
    is_archived: bool,
) -> (bool, bool) {
    let can_reveal_secret = allow_secrets && can_access_vault && can_select_secrets && has_secret;
    let can_manage_secret = allow_secrets
        && can_access_vault
        && can_select_secrets
        && can_write_secrets
        && my_access >= 2
        && !is_archived;
    (can_reveal_secret, can_manage_secret)
}

pub fn json_contains_nul(val: &serde_json::Value) -> bool {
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

pub fn validate_put_secret_payload(
    req: &PutSecretRequest,
) -> Result<(serde_json::Value, Option<i32>, String), String> {
    if let Some(exp) = req.expected_version
        && exp < 0
    {
        return Err("expected_version must be >= 0.".to_string());
    }
    let reason = validate_mutation_reason(req.reason.as_deref(), "Updated secret in web console")?;

    let Some(map) = req.data.as_object() else {
        return Err("`data` must be a JSON object.".to_string());
    };
    if map.is_empty() {
        return Err("`data` must contain at least one field.".to_string());
    }
    if map.len() > MAX_SECRET_KEYS {
        return Err(format!(
            "`data` cannot contain more than {MAX_SECRET_KEYS} fields."
        ));
    }

    let mut normalized = serde_json::Map::with_capacity(map.len());
    for (raw_key, val) in map {
        let key = SecretFieldKey::try_new(raw_key.trim()).map_err(|e| e.to_string())?;
        if normalized.contains_key(key.as_str()) {
            return Err("Duplicate secret field key after trimming.".to_string());
        }
        if json_contains_nul(val) {
            return Err("Secret values must not contain NUL bytes.".to_string());
        }
        normalized.insert(key.into_inner(), val.clone());
    }

    let normalized_value = serde_json::Value::Object(normalized);
    let serialized_len = serde_json::to_vec(&normalized_value)
        .map_err(|_| "Secret payload could not be serialized.".to_string())?
        .len();
    if serialized_len > MAX_SECRET_DATA_BYTES {
        return Err(format!(
            "`data` exceeds maximum serialized size of {MAX_SECRET_DATA_BYTES} bytes."
        ));
    }

    Ok((normalized_value, req.expected_version, reason))
}

pub async fn get_api_content_document_secret_versions(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    require_secrets_enabled(&state, "Vault secrets are disabled on this server.")?;
    let document_id = parse_document_id(&raw_id)?;
    let tx_ctx = ui_ro_tx(&state, session.user_id);

    let list = secrets_domain::list_secret_versions(
        &state.pools,
        &tx_ctx,
        document_id,
        MAX_SECRET_VERSIONS_LIST_LIMIT,
    )
    .await?;
    Ok(no_cache_json(&SecretVersionsResponse {
        document_id: list.document_id,
        latest_version: list.latest_version,
        versions: list
            .versions
            .into_iter()
            .map(|v| SecretVersionSummary {
                version: v.version,
                changed_by: v.changed_by,
                changed_at: format_ts(v.changed_at),
            })
            .collect(),
    }))
}

pub async fn put_api_content_document_secret(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<PutSecretRequest>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    require_secrets_enabled(&state, "Vault secrets are disabled on this server.")?;
    let document_id = parse_document_id(&raw_id)?;
    let req = parse_json(payload)?;
    let (secret_value, expected_version, reason) =
        validate_put_secret_payload(&req).map_err(bad_request)?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);

    let saved = secrets_domain::upsert_secret(
        &state.pools,
        &tx_ctx,
        UpsertSecretParams {
            document_id,
            secret_value,
            merge: false,
            expected_version,
        },
    )
    .await?;
    Ok(no_cache_json(&PutSecretResponse {
        document_id: saved.document_id,
        version: saved.version,
        updated_by: saved.updated_by,
        updated_at: format_ts(saved.updated_at),
    }))
}

// ============================================================================
// 13. POST /api/content/documents/{id}/links
// 14. DELETE /api/content/documents/{id}/links
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentLinkDirection {
    Outgoing,
    Incoming,
}

pub fn normalize_document_link_relation(raw: &str) -> Result<String, String> {
    LinkRelation::try_new(raw)
        .map(LinkRelation::into_inner)
        .map_err(|e| e.to_string())
}

pub fn validate_document_link_note(raw: Option<&str>) -> Result<String, String> {
    match raw {
        None => Ok(String::new()),
        Some(s) => ShortDescription::try_new(s)
            .map(ShortDescription::into_inner)
            .map_err(|e| e.to_string()),
    }
}

pub fn parse_document_link_direction(raw: Option<&str>) -> Result<DocumentLinkDirection, String> {
    let Some(s) = raw else {
        return Ok(DocumentLinkDirection::Outgoing);
    };
    match s.trim().to_ascii_lowercase().as_str() {
        "outgoing" => Ok(DocumentLinkDirection::Outgoing),
        "incoming" => Ok(DocumentLinkDirection::Incoming),
        _ => Err("Invalid `direction`: expected \"outgoing\" or \"incoming\".".to_string()),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ValidatedCreateDocumentLink {
    pub from_id: Uuid,
    pub to_id: Uuid,
    pub relation: String,
    pub note: String,
    pub reason: String,
}

pub fn validate_create_document_link(
    from_id: Uuid,
    req: &CreateDocumentLinkRequest,
) -> Result<ValidatedCreateDocumentLink, String> {
    if req.to_id == from_id {
        return Err("Cannot link a document to itself.".to_string());
    }
    let relation = normalize_document_link_relation(&req.relation)?;
    let note = validate_document_link_note(req.note.as_deref())?;
    let reason = validate_mutation_reason(req.reason.as_deref(), "Linked document in web console")?;
    Ok(ValidatedCreateDocumentLink {
        from_id,
        to_id: req.to_id,
        relation,
        note,
        reason,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub struct ValidatedDeleteDocumentLink {
    pub from_id: Uuid,
    pub to_id: Uuid,
    pub direction: DocumentLinkDirection,
    pub relation: String,
    pub reason: String,
}

pub fn validate_delete_document_link(
    document_id: Uuid,
    req: &DeleteDocumentLinkRequest,
) -> Result<ValidatedDeleteDocumentLink, String> {
    if req.to_id == document_id {
        return Err("Cannot unlink a document from itself.".to_string());
    }
    let direction = parse_document_link_direction(req.direction.as_deref())?;
    let relation = normalize_document_link_relation(&req.relation)?;
    let reason = validate_mutation_reason(
        req.reason.as_deref(),
        "Removed document link in web console",
    )?;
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

pub async fn post_api_content_document_link(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CreateDocumentLinkRequest>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let from_id = parse_document_id(&raw_id)?;
    let req = parse_json(payload)?;
    let validated = validate_create_document_link(from_id, &req).map_err(bad_request)?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, validated.reason);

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
            created_at: format_ts(saved.created_at),
        },
    ))
}

pub async fn delete_api_content_document_link(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<DeleteDocumentLinkRequest>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let document_id = parse_document_id(&raw_id)?;
    let req = parse_json(payload)?;
    let validated = validate_delete_document_link(document_id, &req).map_err(bad_request)?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, validated.reason);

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

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalFilter {
    document_id: Option<Uuid>,
}

pub async fn get_agents(State(state): State<Arc<SourcesState>>, headers: HeaderMap) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    let ctx = ui_ro_tx(&state, session.user_id);
    Ok(no_cache_json(&agents::directory(&state.pools, &ctx).await?))
}

pub async fn get_agent_documents(
    State(state): State<Arc<SourcesState>>,
    Path(agent): Path<String>,
    Query(page): Query<agents::Browse>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    let ctx = ui_ro_tx(&state, session.user_id);
    Ok(no_cache_json(
        &agents::documents(&state.pools, &ctx, agent, page).await?,
    ))
}

pub async fn put_agent_access(
    State(state): State<Arc<SourcesState>>,
    Path(agent): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<agents::Limits>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let ctx = ui_rw_tx(&state, session.user_id, "Update agent access".into());
    agents::save(&state.pools, &ctx, agent, parse_json(payload)?).await?;
    Ok(no_cache_json(&serde_json::json!({"ok":true})))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileProtection {
    is_secret: bool,
}

pub async fn restore_file_version(
    State(state): State<Arc<SourcesState>>,
    Path((current, source)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let ctx = ui_rw_tx(
        &state,
        session.user_id,
        format!("Restore file version {source}"),
    );
    let id = state
        .pools
        .with_file_user_tx(&ctx, move |tx| {
            Box::pin(myctx_store::restore_file_revision(tx, current, source))
        })
        .await?;
    state.pools.wake_file_indexing();
    Ok(no_cache_json(&serde_json::json!({"file_id":id})))
}

pub async fn put_file_protection(
    State(state): State<Arc<SourcesState>>,
    Path(raw): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<FileProtection>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let id = parse_document_id(&raw)?;
    let secret = parse_json(payload)?.is_secret;
    let ctx = ui_rw_tx(
        &state,
        session.user_id,
        if secret {
            "Protect attachment"
        } else {
            "Remove attachment protection"
        }
        .into(),
    );
    secrets_domain::protect_file(&state.pools, &ctx, id, secret).await?;
    Ok(no_cache_json(&serde_json::json!({"ok":true})))
}

pub async fn get_approvals(
    Query(filter): Query<ApprovalFilter>,
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    require_secrets_enabled(&state, "Secrets are disabled.")?;
    let tx = ui_ro_tx(&state, session.user_id);
    let rows = secrets_domain::approvals(&state.pools, &tx, filter.document_id).await?;
    Ok(no_cache_json(&rows))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentName {
    name: String,
}

pub async fn get_inactive_agents(
    State(state): State<Arc<SourcesState>>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    require_secrets_enabled(&state, "Secrets are disabled.")?;
    let tx = ui_ro_tx(&state, session.user_id);
    Ok(no_cache_json(
        &secrets_domain::inactive_agents(&state.pools, &tx).await?,
    ))
}

pub async fn forget_agent(
    State(state): State<Arc<SourcesState>>,
    Path(agent): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    require_secrets_enabled(&state, "Secrets are disabled.")?;
    let tx = ui_rw_tx(&state, session.user_id, "Forget inactive agent".into());
    secrets_domain::forget_agent(&state.pools, &tx, agent).await?;
    Ok(no_cache_json(&serde_json::json!({"ok":true})))
}

pub async fn put_agent_name(
    State(state): State<Arc<SourcesState>>,
    Path(agent): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AgentName>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let payload = parse_json(payload)?;
    let name = payload.name.trim();
    if name.is_empty() || name.chars().count() > 80 || name.chars().any(char::is_control) {
        return Err(bad_request("Use 1 to 80 characters on one line."));
    }
    let tx = ui_rw_tx(&state, session.user_id, "Rename agent".into());
    secrets_domain::name_agent(&state.pools, &tx, agent, name.to_owned()).await?;
    Ok(no_cache_json(&serde_json::json!({"ok":true})))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalDecision {
    action: String,
    expected_ids: Option<Vec<Uuid>>,
}

pub async fn decide_approval(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ApprovalDecision>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    require_secrets_enabled(&state, "Secrets are disabled.")?;
    let id = parse_document_id(&raw_id)?;
    let decision = parse_json(payload)?;
    let tx = ui_rw_tx(&state, session.user_id, "Review secret access".to_string());
    let scope = match decision.action.as_str() {
        "revoke_agent" => Some(RevokeScope::Agent),
        "revoke_connection" => Some(RevokeScope::Connection),
        "revoke_field" => Some(RevokeScope::Field),
        _ => None,
    };
    if let Some(scope) = scope {
        let ids = decision
            .expected_ids
            .ok_or_else(|| bad_request("Missing approval IDs."))?;
        secrets_domain::revoke_approvals(&state.pools, &tx, id, scope, ids).await?;
    } else if decision.expected_ids.is_some()
        || !secrets_domain::decide_approval(&state.pools, &tx, id, decision.action).await?
    {
        return Err(bad_request(
            "This request is unavailable or the decision is not allowed.",
        ));
    }
    Ok(no_cache_json(&serde_json::json!({"ok":true})))
}
