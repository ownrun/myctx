use std::collections::HashSet;

use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_core::RowValidated as _;
use myctx_core::db::DbPools;
use myctx_core::from_sqlx;
use myctx_types::{ExternalKey, PaperlessDocId, SourceUuid};
use sqlx::Row;

use super::audit::{SourceAuditAction, SourceAuditMeta};
use super::crud::insert_source_audit_in_tx;
use super::types::{SourceKind, SourceOwner};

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
pub fn validate_email_external_key(
    source_id: SourceUuid,
    external_key: &str,
) -> Result<(), ServiceError> {
    let expected_prefix = format!("email:{}:", source_id.as_uuid().simple());
    let Some(suffix) = external_key.strip_prefix(&expected_prefix) else {
        return Err(ServiceError::BadRequest(INVALID_EMAIL_KEY_MSG.to_string()));
    };
    if external_key.len() != EMAIL_EXTERNAL_KEY_LEN
        || suffix.len() != 24
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(ServiceError::BadRequest(INVALID_EMAIL_KEY_MSG.to_string()));
    }
    Ok(())
}

/// Validate a Paperless-ngx document ID (`1..=999_999_999_999`, matching SQL `[0-9]{1,12}`).
pub fn validate_paperless_doc_id(doc_id: u64) -> Result<PaperlessDocId, ServiceError> {
    PaperlessDocId::try_new(doc_id).map_err(|_out_of_range| {
        ServiceError::BadRequest(
            "Invalid `doc_id`: must be between 1 and 999999999999.".to_string(),
        )
    })
}

/// Format the canonical source-bound Paperless `external_key`: `paperless:<source32>:<doc_id>`.
pub fn format_paperless_external_key(source_id: SourceUuid, doc_id: PaperlessDocId) -> String {
    format!("paperless:{}:{doc_id}", source_id.as_uuid().simple())
}

/// Format the canonical Paperless `context.record_versions.external_uri`: `paperless:doc/<doc_id>`.
pub fn format_paperless_external_uri(doc_id: PaperlessDocId) -> String {
    format!("paperless:doc/{doc_id}")
}

/// Validate that `external_key` strictly matches `paperless:<source32>:<doc_id>` (`1..=12` ASCII digits,
/// bound to `source_id`, no leading zeros or control characters).
pub fn validate_paperless_external_key(
    source_id: SourceUuid,
    external_key: &str,
) -> Result<PaperlessDocId, ServiceError> {
    let expected_prefix = format!("paperless:{}:", source_id.as_uuid().simple());
    let Some(suffix) = external_key.strip_prefix(&expected_prefix) else {
        return Err(ServiceError::BadRequest(
            INVALID_PAPERLESS_KEY_MSG.to_string(),
        ));
    };
    if suffix.is_empty()
        || suffix.len() > 12
        || suffix.starts_with('0')
        || !suffix.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ServiceError::BadRequest(
            INVALID_PAPERLESS_KEY_MSG.to_string(),
        ));
    }
    let raw: u64 = suffix
        .parse()
        .map_err(|_not_a_number| ServiceError::BadRequest(INVALID_PAPERLESS_KEY_MSG.to_string()))?;
    validate_paperless_doc_id(raw)
}

/// Validate that `external_key` matches EITHER `email:<source32>:<hash24>` OR `paperless:<source32>:<doc_id>`.
pub fn validate_triage_external_key(
    source_id: SourceUuid,
    external_key: &str,
) -> Result<(), ServiceError> {
    if external_key.starts_with("paperless:") {
        validate_paperless_external_key(source_id, external_key)?;
        Ok(())
    } else {
        validate_email_external_key(source_id, external_key)
    }
}

const DISMISS_TRIAGE_SQL: &str =
    "INSERT INTO ingest.email_triage (source_id, external_key, owner_user_id)
         VALUES ($1, $2, context.acting_user_id())
         ON CONFLICT (source_id, external_key) DO NOTHING";

const UNDISMISS_TRIAGE_SQL: &str = "DELETE FROM ingest.email_triage
         WHERE source_id = $1 AND external_key = $2";

/// Console routes constrain the connector. MCP accepts either source-bound key.
pub enum TriageTarget {
    Email(ExternalKey),
    Paperless(PaperlessDocId),
    ExternalKey(String),
}

impl TriageTarget {
    fn into_key(
        self,
        source_id: SourceUuid,
        kind: SourceKind,
    ) -> Result<ExternalKey, ServiceError> {
        Ok(match (kind, self) {
            (SourceKind::Imap, Self::Paperless(_)) => {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "Source is not a Paperless-ngx connector.",
                ));
            }
            (SourceKind::Paperless, Self::Email(_)) => {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "Source is not an IMAP email connector.",
                ));
            }
            (SourceKind::Paperless, Self::Paperless(doc_id)) => {
                ExternalKey::try_new(format_paperless_external_key(source_id, doc_id))
                    .map_err(|err| ServiceError::Internal(err.into()))?
            }
            (SourceKind::Imap, Self::Email(key)) => {
                validate_email_external_key(source_id, key.as_str())?;
                key
            }
            (SourceKind::Imap, Self::ExternalKey(key)) => {
                validate_email_external_key(source_id, &key)?;
                ExternalKey::try_new(key).map_err(|err| ServiceError::Internal(err.into()))?
            }
            (SourceKind::Paperless, Self::ExternalKey(key)) => {
                validate_paperless_external_key(source_id, &key)?;
                ExternalKey::try_new(key).map_err(|err| ServiceError::Internal(err.into()))?
            }
        })
    }
}

/// Resolve ownership before checking the key and commit the change with its audit event.
pub async fn set_triage_with_audit(
    pools: &DbPools,
    caller: &Caller,
    owner: SourceOwner<'_>,
    source_id: SourceUuid,
    target: TriageTarget,
    dismiss: bool,
    audit_meta: SourceAuditMeta<'_>,
) -> Result<ExternalKey, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let row = sqlx::query("SELECT kind FROM ingest.sources WHERE id = $1")
        .bind(source_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(from_sqlx)?
        .ok_or_else(|| {
            ServiceError::tool(ErrorCode::NotFound, "Source not found in your account.")
        })?;
    let kind: SourceKind = row.validated("kind")?;
    let external_key = target.into_key(source_id, kind)?;
    let (sql, action) = if dismiss {
        (DISMISS_TRIAGE_SQL, SourceAuditAction::EmailDismissed)
    } else {
        (UNDISMISS_TRIAGE_SQL, SourceAuditAction::EmailUndismissed)
    };
    sqlx::query(sql)
        .bind(source_id.as_uuid())
        .bind(external_key.as_str())
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;

    insert_source_audit_in_tx(
        &mut tx,
        owner,
        source_id,
        action,
        audit_meta,
        serde_json::json!({ "external_key": external_key }),
    )
    .await?;
    tx.commit().await.map_err(from_sqlx)?;
    Ok(external_key)
}

/// Remove any supported dismissed triage entry (`email:` or `paperless:`) from `ingest.email_triage`.
pub async fn undismiss_triage_key(
    pools: &DbPools,
    caller: &Caller,
    source_id: SourceUuid,
    external_key: &str,
) -> Result<bool, ServiceError> {
    validate_triage_external_key(source_id, external_key)?;
    let mut tx = pools.begin_write_tx(caller).await?;
    let res = sqlx::query(UNDISMISS_TRIAGE_SQL)
        .bind(source_id.as_uuid())
        .bind(external_key)
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    tx.commit().await.map_err(from_sqlx)?;
    Ok(res.rows_affected() > 0)
}

/// Batch-lookup the caller's dismissed `external_key` values in a single query.
pub async fn list_dismissed_keys(
    pools: &DbPools,
    caller: &Caller,
    keys: &[String],
) -> Result<HashSet<String>, ServiceError> {
    if keys.is_empty() {
        return Ok(HashSet::new());
    }
    let mut tx = pools.begin_read_tx(caller).await?;
    let rows = sqlx::query(
        "SELECT external_key
         FROM ingest.email_triage
         WHERE external_key = ANY($1)",
    )
    .bind(keys)
    .fetch_all(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await.map_err(from_sqlx)?;

    let mut dismissed = HashSet::with_capacity(rows.len());
    rows.into_iter().for_each(|row| {
        dismissed.insert(row.get::<String, _>("external_key"));
    });
    Ok(dismissed)
}
