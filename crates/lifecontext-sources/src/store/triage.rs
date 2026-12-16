use std::collections::HashSet;

use lifecontext_core::audit::{SourceAuditAction, SourceAuditMeta};
use lifecontext_core::error::AppError;
use lifecontext_core::validated::UserId;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use super::crud::insert_source_audit_in_tx;
use super::types::MAX_PAPERLESS_DOC_ID;

/// Exact ASCII byte length of a valid email `external_key`:
/// `"email:"` (6) + 32 lowercase hex source UUID + `":"` (1) + 24 lowercase hex SHA-256 prefix = 63 bytes.
pub const EMAIL_EXTERNAL_KEY_LEN: usize = 63;

const INVALID_EMAIL_KEY_MSG: &str =
    "Invalid `external_key`: expected source-bound `email:<source32>:<hash24>` key.";
const INVALID_PAPERLESS_KEY_MSG: &str =
    "Invalid `external_key`: expected source-bound `paperless:<source32>:<doc_id>` key.";

/// Validate that `external_key` strictly matches `email:<source32>:<hash24>` (exact 63 ASCII bytes,
/// lowercase hex, bound to `source_id`). Rejects raw subjects, cross-source keys, uppercase hex,
/// whitespace, or control characters before any SQL touches `ingest.email_triage`.
pub fn validate_email_external_key(source_id: Uuid, external_key: &str) -> Result<(), AppError> {
    let expected_prefix = format!("email:{}:", source_id.simple());
    let Some(suffix) = external_key.strip_prefix(&expected_prefix) else {
        return Err(AppError::BadRequest(INVALID_EMAIL_KEY_MSG.to_string()));
    };
    if external_key.len() != EMAIL_EXTERNAL_KEY_LEN
        || suffix.len() != 24
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(AppError::BadRequest(INVALID_EMAIL_KEY_MSG.to_string()));
    }
    Ok(())
}

/// Validate a Paperless-ngx document ID (`1..=999_999_999_999`, matching SQL `[0-9]{1,12}`).
pub fn validate_paperless_doc_id(doc_id: u64) -> Result<(), AppError> {
    if doc_id == 0 || doc_id > MAX_PAPERLESS_DOC_ID {
        return Err(AppError::BadRequest(
            "Invalid `doc_id`: must be between 1 and 999999999999.".to_string(),
        ));
    }
    Ok(())
}

/// Format the canonical source-bound Paperless `external_key`: `paperless:<source32>:<doc_id>`.
pub fn format_paperless_external_key(source_id: Uuid, doc_id: u64) -> String {
    format!("paperless:{}:{doc_id}", source_id.simple())
}

/// Format the canonical Paperless `vault.files.external_uri`: `paperless:doc/<doc_id>`.
pub fn format_paperless_external_uri(doc_id: u64) -> String {
    format!("paperless:doc/{doc_id}")
}

/// Validate that `external_key` strictly matches `paperless:<source32>:<doc_id>` (`1..=12` ASCII digits,
/// bound to `source_id`, no leading zeros or control characters).
pub fn validate_paperless_external_key(
    source_id: Uuid,
    external_key: &str,
) -> Result<u64, AppError> {
    let expected_prefix = format!("paperless:{}:", source_id.simple());
    let Some(suffix) = external_key.strip_prefix(&expected_prefix) else {
        return Err(AppError::BadRequest(INVALID_PAPERLESS_KEY_MSG.to_string()));
    };
    if suffix.is_empty()
        || suffix.len() > 12
        || suffix.starts_with('0')
        || !suffix.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(AppError::BadRequest(INVALID_PAPERLESS_KEY_MSG.to_string()));
    }
    let doc_id: u64 = suffix
        .parse()
        .map_err(|_| AppError::BadRequest(INVALID_PAPERLESS_KEY_MSG.to_string()))?;
    validate_paperless_doc_id(doc_id)?;
    Ok(doc_id)
}

/// Validate that `external_key` matches EITHER `email:<source32>:<hash24>` OR `paperless:<source32>:<doc_id>`.
pub fn validate_triage_external_key(source_id: Uuid, external_key: &str) -> Result<(), AppError> {
    if external_key.starts_with("paperless:") {
        validate_paperless_external_key(source_id, external_key)?;
        Ok(())
    } else {
        validate_email_external_key(source_id, external_key)
    }
}

const DISMISS_TRIAGE_SQL: &str =
    "INSERT INTO ingest.email_triage (owner_user_id, source_id, external_key, status)
         VALUES ($1, $2, $3, 'dismissed')
         ON CONFLICT (source_id, external_key) DO NOTHING";

const UNDISMISS_TRIAGE_SQL: &str = "DELETE FROM ingest.email_triage
         WHERE owner_user_id = $1 AND source_id = $2 AND external_key = $3";

/// Idempotently mark any supported feed item (`email:` or `paperless:`) as `dismissed` in `ingest.email_triage`.
pub async fn dismiss_triage_key(
    pool: &PgPool,
    owner_user_id: UserId,
    source_id: Uuid,
    external_key: &str,
) -> Result<(), AppError> {
    validate_triage_external_key(source_id, external_key)?;
    sqlx::query(DISMISS_TRIAGE_SQL)
        .bind(owner_user_id.as_uuid())
        .bind(source_id)
        .bind(external_key)
        .execute(pool)
        .await
        .map_err(AppError::from_sqlx)?;
    Ok(())
}

/// Atomically dismiss an email in `ingest.email_triage` and record `email.dismissed` in
/// `ingest.audit_log` with `{ "external_key": ... }` ONLY (zero subject/sender/body).
pub async fn dismiss_email_with_audit(
    pool: &PgPool,
    owner_user_id: UserId,
    owner_username: &str,
    source_id: Uuid,
    external_key: &str,
    audit_meta: SourceAuditMeta<'_>,
) -> Result<(), AppError> {
    validate_email_external_key(source_id, external_key)?;
    dismiss_triage_key_with_audit(
        pool,
        owner_user_id,
        owner_username,
        source_id,
        external_key,
        audit_meta,
    )
    .await
}

/// Atomically dismiss a supported feed item (`email:` or `paperless:`) in `ingest.email_triage`
/// and append an audit event with `{ "external_key": ... }` ONLY.
pub async fn dismiss_triage_key_with_audit(
    pool: &PgPool,
    owner_user_id: UserId,
    owner_username: &str,
    source_id: Uuid,
    external_key: &str,
    audit_meta: SourceAuditMeta<'_>,
) -> Result<(), AppError> {
    validate_triage_external_key(source_id, external_key)?;
    let mut tx = pool.begin().await.map_err(AppError::from_sqlx)?;
    sqlx::query(DISMISS_TRIAGE_SQL)
        .bind(owner_user_id.as_uuid())
        .bind(source_id)
        .bind(external_key)
        .execute(&mut *tx)
        .await
        .map_err(AppError::from_sqlx)?;

    insert_source_audit_in_tx(
        &mut tx,
        owner_user_id,
        owner_username,
        source_id,
        SourceAuditAction::EmailDismissed,
        audit_meta,
        false,
        serde_json::json!({ "external_key": external_key }),
    )
    .await?;

    tx.commit().await.map_err(AppError::from_sqlx)?;
    Ok(())
}

/// Remove any supported dismissed triage entry (`email:` or `paperless:`) from `ingest.email_triage`.
pub async fn undismiss_triage_key(
    pool: &PgPool,
    owner_user_id: UserId,
    source_id: Uuid,
    external_key: &str,
) -> Result<bool, AppError> {
    validate_triage_external_key(source_id, external_key)?;
    let res = sqlx::query(UNDISMISS_TRIAGE_SQL)
        .bind(owner_user_id.as_uuid())
        .bind(source_id)
        .bind(external_key)
        .execute(pool)
        .await
        .map_err(AppError::from_sqlx)?;
    Ok(res.rows_affected() > 0)
}

/// Atomically remove a dismissed email triage entry and record `email.undismissed` in `ingest.audit_log`
/// with `{ "external_key": ... }` ONLY (zero subject/sender/body).
pub async fn undismiss_email_with_audit(
    pool: &PgPool,
    owner_user_id: UserId,
    owner_username: &str,
    source_id: Uuid,
    external_key: &str,
    audit_meta: SourceAuditMeta<'_>,
) -> Result<bool, AppError> {
    validate_email_external_key(source_id, external_key)?;
    undismiss_triage_key_with_audit(
        pool,
        owner_user_id,
        owner_username,
        source_id,
        external_key,
        audit_meta,
    )
    .await
}

/// Atomically remove a supported dismissed triage entry (`email:` or `paperless:`) and record audit.
pub async fn undismiss_triage_key_with_audit(
    pool: &PgPool,
    owner_user_id: UserId,
    owner_username: &str,
    source_id: Uuid,
    external_key: &str,
    audit_meta: SourceAuditMeta<'_>,
) -> Result<bool, AppError> {
    validate_triage_external_key(source_id, external_key)?;
    let mut tx = pool.begin().await.map_err(AppError::from_sqlx)?;
    let res = sqlx::query(UNDISMISS_TRIAGE_SQL)
        .bind(owner_user_id.as_uuid())
        .bind(source_id)
        .bind(external_key)
        .execute(&mut *tx)
        .await
        .map_err(AppError::from_sqlx)?;

    insert_source_audit_in_tx(
        &mut tx,
        owner_user_id,
        owner_username,
        source_id,
        SourceAuditAction::EmailUndismissed,
        audit_meta,
        false,
        serde_json::json!({ "external_key": external_key }),
    )
    .await?;

    tx.commit().await.map_err(AppError::from_sqlx)?;
    Ok(res.rows_affected() > 0)
}

/// Batch-lookup dismissed `external_key` values for one `owner_user_id` in a single indexed query.
pub async fn list_dismissed_keys(
    pool: &PgPool,
    owner_user_id: UserId,
    keys: &[String],
) -> Result<HashSet<String>, AppError> {
    if keys.is_empty() {
        return Ok(HashSet::new());
    }
    let rows = sqlx::query(
        "SELECT external_key
         FROM ingest.email_triage
         WHERE owner_user_id = $1
           AND external_key = ANY($2)
           AND status = 'dismissed'",
    )
    .bind(owner_user_id.as_uuid())
    .bind(keys)
    .fetch_all(pool)
    .await
    .map_err(AppError::from_sqlx)?;

    let mut dismissed = HashSet::with_capacity(rows.len());
    for row in rows {
        dismissed.insert(row.get::<String, _>("external_key"));
    }
    Ok(dismissed)
}
