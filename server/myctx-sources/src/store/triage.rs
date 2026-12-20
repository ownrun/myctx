use std::collections::HashSet;

use myctx_core::audit::{SourceAuditAction, SourceAuditMeta};
use myctx_core::error::{AppError, McpErrorCode};
use myctx_core::validated::UserId;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use super::crud::insert_source_audit_in_tx;
use super::types::{MAX_PAPERLESS_DOC_ID, SourceKind};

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

/// Console routes constrain the connector. MCP accepts either source-bound key.
pub enum TriageTarget {
    Email(String),
    Paperless(u64),
    ExternalKey(String),
}

impl TriageTarget {
    fn into_key(self, source_id: Uuid, kind: SourceKind) -> Result<String, AppError> {
        Ok(match (kind, self) {
            (SourceKind::Imap, Self::Paperless(_)) => {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "Source is not a Paperless-ngx connector.",
                ));
            }
            (SourceKind::Paperless, Self::Email(_)) => {
                return Err(AppError::tool(
                    McpErrorCode::InvalidInput,
                    "Source is not an IMAP email connector.",
                ));
            }
            (SourceKind::Paperless, Self::Paperless(doc_id)) => {
                validate_paperless_doc_id(doc_id)?;
                format_paperless_external_key(source_id, doc_id)
            }
            (SourceKind::Imap, Self::Email(key) | Self::ExternalKey(key)) => {
                validate_email_external_key(source_id, &key)?;
                key
            }
            (SourceKind::Paperless, Self::ExternalKey(key)) => {
                validate_paperless_external_key(source_id, &key)?;
                key
            }
        })
    }
}

/// Resolve ownership before checking the key and commit the change with its audit event.
pub async fn set_triage_with_audit(
    pool: &PgPool,
    owner_user_id: UserId,
    owner_username: &str,
    source_id: Uuid,
    target: TriageTarget,
    dismiss: bool,
    audit_meta: SourceAuditMeta<'_>,
) -> Result<String, AppError> {
    let mut tx = pool.begin().await.map_err(AppError::from_sqlx)?;
    let kind: String =
        sqlx::query_scalar("SELECT kind FROM ingest.sources WHERE id = $1 AND owner_user_id = $2")
            .bind(source_id)
            .bind(owner_user_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await
            .map_err(AppError::from_sqlx)?
            .ok_or_else(|| {
                AppError::tool(McpErrorCode::NotFound, "Source not found in your account.")
            })?;
    let external_key = target.into_key(source_id, SourceKind::parse(&kind)?)?;
    let (sql, action) = if dismiss {
        (DISMISS_TRIAGE_SQL, SourceAuditAction::EmailDismissed)
    } else {
        (UNDISMISS_TRIAGE_SQL, SourceAuditAction::EmailUndismissed)
    };
    sqlx::query(sql)
        .bind(owner_user_id.as_uuid())
        .bind(source_id)
        .bind(&external_key)
        .execute(&mut *tx)
        .await
        .map_err(AppError::from_sqlx)?;

    insert_source_audit_in_tx(
        &mut tx,
        owner_user_id,
        owner_username,
        source_id,
        action,
        audit_meta,
        false,
        serde_json::json!({ "external_key": external_key }),
    )
    .await?;
    tx.commit().await.map_err(AppError::from_sqlx)?;
    Ok(external_key)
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
