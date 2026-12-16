use std::collections::HashSet;
use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use lifecontext_core::validated::{AuditReason, LinkRelation, ShortDescription};
use lifecontext_store::items as items_domain;
use lifecontext_store::secrets::{self as secrets_domain, SecretLookup, UpsertSecretParams};
use lifecontext_store::{format_opt_ts, format_ts};
use uuid::Uuid;

use super::dto::{
    ContentBulkArchiveRequest, ContentBulkArchiveResponse, ContentItemLinkMutationResponse,
    ContentItemMutationRequest, ContentItemMutationResponse, CreateItemLinkRequest,
    DeleteItemLinkRequest, DeleteItemLinkResponse, MAX_BULK_ARCHIVE_IDS, MAX_SECRET_DATA_BYTES,
    MAX_SECRET_KEY_CHARS, MAX_SECRET_KEYS, MAX_SECRET_VERSIONS_LIST_LIMIT, PutSecretRequest,
    PutSecretResponse, SecretRevealRequest, SecretRevealResponse, SecretVersionSummary,
    SecretVersionsResponse,
};
use super::parsing::{no_cache_json, require_secrets_enabled};
use crate::circles::{
    ApiResult, bad_request, parse_item_id, parse_json, require_session, require_write_session,
    ui_ro_tx, ui_rw_tx,
};
use crate::routes::{SourcesState, api_json};

// ============================================================================
// 8. POST /api/content/items/{id}/archive
// 9. POST /api/content/items/{id}/restore
// 10. POST /api/content/items/bulk-archive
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
        return Err("At least one item ID is required.".to_string());
    }
    if ids.len() > MAX_BULK_ARCHIVE_IDS {
        return Err(format!(
            "At most {MAX_BULK_ARCHIVE_IDS} item IDs may be archived in one request."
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

pub async fn post_api_content_item_archive(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ContentItemMutationRequest>, JsonRejection>,
) -> ApiResult {
    mutate_item_archive_state(state, raw_id, headers, payload, true).await
}

pub async fn post_api_content_item_restore(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ContentItemMutationRequest>, JsonRejection>,
) -> ApiResult {
    mutate_item_archive_state(state, raw_id, headers, payload, false).await
}

pub async fn mutate_item_archive_state(
    state: Arc<SourcesState>,
    raw_id: String,
    headers: HeaderMap,
    payload: Result<Json<ContentItemMutationRequest>, JsonRejection>,
    archive: bool,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let item_id = parse_item_id(&raw_id)?;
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

    let res = items_domain::set_item_archived(
        &state.pools,
        &tx_ctx,
        item_id,
        req.expected_version,
        archive,
    )
    .await
    .map_err(|e| e.into_app_error("Reload and try again."))?;
    Ok(api_json(
        StatusCode::OK,
        &ContentItemMutationResponse {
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

    let res = items_domain::bulk_archive_items(&state.pools, &tx_ctx, dedup_ids, false).await?;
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
// 11. POST /api/content/items/{id}/secret/reveal (audited vault read)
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

pub async fn post_api_content_item_secret_reveal(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    require_secrets_enabled(&state, "Vault secret reveal is disabled on this server.")?;
    let item_id = parse_item_id(&raw_id)?;
    let (requested_version, reason) = parse_secret_reveal_body(&body).map_err(bad_request)?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);

    let revealed = secrets_domain::reveal_secret(
        &state.pools,
        &tx_ctx,
        SecretLookup::ById(item_id),
        requested_version,
        false,
    )
    .await?;
    Ok(no_cache_json(&SecretRevealResponse {
        item_id: revealed.item_id,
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
// 12. GET /api/content/items/{id}/secret/versions (metadata-only version list)
// 13. PUT /api/content/items/{id}/secret (create/update secret)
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
        serde_json::Value::Array(items) => items.iter().any(json_contains_nul),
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
        let key = raw_key.trim();
        if key.is_empty() {
            return Err("Secret field keys must not be empty.".to_string());
        }
        if key.chars().count() > MAX_SECRET_KEY_CHARS {
            return Err(format!(
                "Secret field key exceeds maximum length of {MAX_SECRET_KEY_CHARS} characters."
            ));
        }
        if key.chars().any(char::is_control) {
            return Err("Secret field keys must not contain control characters.".to_string());
        }
        if normalized.contains_key(key) {
            return Err("Duplicate secret field key after trimming.".to_string());
        }
        if json_contains_nul(val) {
            return Err("Secret values must not contain NUL bytes.".to_string());
        }
        normalized.insert(key.to_string(), val.clone());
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

pub async fn get_api_content_item_secret_versions(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    require_secrets_enabled(&state, "Vault secrets are disabled on this server.")?;
    let item_id = parse_item_id(&raw_id)?;
    let tx_ctx = ui_ro_tx(&state, session.user_id);

    let list = secrets_domain::list_secret_versions(
        &state.pools,
        &tx_ctx,
        item_id,
        MAX_SECRET_VERSIONS_LIST_LIMIT,
    )
    .await?;
    Ok(no_cache_json(&SecretVersionsResponse {
        item_id: list.item_id,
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

pub async fn put_api_content_item_secret(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<PutSecretRequest>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    require_secrets_enabled(&state, "Vault secrets are disabled on this server.")?;
    let item_id = parse_item_id(&raw_id)?;
    let req = parse_json(payload)?;
    let (secret_value, expected_version, reason) =
        validate_put_secret_payload(&req).map_err(bad_request)?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, reason);

    let saved = secrets_domain::upsert_secret(
        &state.pools,
        &tx_ctx,
        UpsertSecretParams {
            item_id,
            secret_value,
            merge: false,
            expected_version,
        },
    )
    .await?;
    Ok(no_cache_json(&PutSecretResponse {
        item_id: saved.item_id,
        version: saved.version,
        updated_by: saved.updated_by,
        updated_at: format_ts(saved.updated_at),
    }))
}

// ============================================================================
// 13. POST /api/content/items/{id}/links
// 14. DELETE /api/content/items/{id}/links
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemLinkDirection {
    Outgoing,
    Incoming,
}

pub fn normalize_item_link_relation(raw: &str) -> Result<String, String> {
    LinkRelation::try_new(raw)
        .map(LinkRelation::into_inner)
        .map_err(|e| e.to_string())
}

pub fn validate_item_link_note(raw: Option<&str>) -> Result<String, String> {
    match raw {
        None => Ok(String::new()),
        Some(s) => ShortDescription::try_new(s)
            .map(ShortDescription::into_inner)
            .map_err(|e| e.to_string()),
    }
}

pub fn parse_item_link_direction(raw: Option<&str>) -> Result<ItemLinkDirection, String> {
    let Some(s) = raw else {
        return Ok(ItemLinkDirection::Outgoing);
    };
    match s.trim().to_ascii_lowercase().as_str() {
        "outgoing" => Ok(ItemLinkDirection::Outgoing),
        "incoming" => Ok(ItemLinkDirection::Incoming),
        _ => Err("Invalid `direction`: expected \"outgoing\" or \"incoming\".".to_string()),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ValidatedCreateItemLink {
    pub from_id: Uuid,
    pub to_id: Uuid,
    pub relation: String,
    pub note: String,
    pub reason: String,
}

pub fn validate_create_item_link(
    from_id: Uuid,
    req: &CreateItemLinkRequest,
) -> Result<ValidatedCreateItemLink, String> {
    if req.to_id == from_id {
        return Err("Cannot link a document to itself.".to_string());
    }
    let relation = normalize_item_link_relation(&req.relation)?;
    let note = validate_item_link_note(req.note.as_deref())?;
    let reason = validate_mutation_reason(req.reason.as_deref(), "Linked document in web console")?;
    Ok(ValidatedCreateItemLink {
        from_id,
        to_id: req.to_id,
        relation,
        note,
        reason,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub struct ValidatedDeleteItemLink {
    pub from_id: Uuid,
    pub to_id: Uuid,
    pub direction: ItemLinkDirection,
    pub relation: String,
    pub reason: String,
}

pub fn validate_delete_item_link(
    item_id: Uuid,
    req: &DeleteItemLinkRequest,
) -> Result<ValidatedDeleteItemLink, String> {
    if req.to_id == item_id {
        return Err("Cannot unlink a document from itself.".to_string());
    }
    let direction = parse_item_link_direction(req.direction.as_deref())?;
    let relation = normalize_item_link_relation(&req.relation)?;
    let reason = validate_mutation_reason(
        req.reason.as_deref(),
        "Removed document link in web console",
    )?;
    let (from_id, to_id) = match direction {
        ItemLinkDirection::Outgoing => (item_id, req.to_id),
        ItemLinkDirection::Incoming => (req.to_id, item_id),
    };
    Ok(ValidatedDeleteItemLink {
        from_id,
        to_id,
        direction,
        relation,
        reason,
    })
}

pub async fn post_api_content_item_link(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CreateItemLinkRequest>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let from_id = parse_item_id(&raw_id)?;
    let req = parse_json(payload)?;
    let validated = validate_create_item_link(from_id, &req).map_err(bad_request)?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, validated.reason);

    let saved = items_domain::upsert_item_link(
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
        &ContentItemLinkMutationResponse {
            from_id: saved.from_id,
            to_id: saved.to_id,
            relation: saved.relation,
            note: saved.note,
            created_by: saved.created_by,
            created_at: format_ts(saved.created_at),
        },
    ))
}

pub async fn delete_api_content_item_link(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<DeleteItemLinkRequest>, JsonRejection>,
) -> ApiResult {
    let session = require_write_session(&state, &headers).await?;
    let item_id = parse_item_id(&raw_id)?;
    let req = parse_json(payload)?;
    let validated = validate_delete_item_link(item_id, &req).map_err(bad_request)?;
    let tx_ctx = ui_rw_tx(&state, session.user_id, validated.reason);

    items_domain::delete_item_link(
        &state.pools,
        &tx_ctx,
        validated.from_id,
        validated.to_id,
        validated.relation,
        validated.direction == ItemLinkDirection::Incoming,
        false,
    )
    .await?;
    Ok(api_json(
        StatusCode::OK,
        &DeleteItemLinkResponse { deleted: true },
    ))
}
