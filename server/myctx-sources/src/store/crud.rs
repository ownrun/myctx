use myctx_core::audit::{AuditEvent, SourceAuditAction, SourceAuditMeta, insert_audit_event_in_tx};
use myctx_core::error::AppError;
use myctx_core::validated::UserId;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use super::types::{CredentialUpdate, ImapCursor, SourceConfig, SourceKind, SourceRecord};
use crate::crypto::{
    CredentialKeyVersion, EncryptedCredentials, EndpointBinding, PaperlessEndpointBinding,
    SourceCipher,
};

pub const MAX_ERROR_BACKOFF_SECS: u64 = 21_600;
/// Advisory xact lock namespace salt for per-user source quota serialization (`"lcsq"`).
const SOURCE_QUOTA_LOCK_SALT: i64 = 0x6c63_7371;

fn parse_source_row(row: sqlx::postgres::PgRow) -> Result<SourceRecord, AppError> {
    let raw_owner_id: Uuid = row.get("owner_user_id");
    let owner_user_id =
        UserId::from_non_nil(raw_owner_id).map_err(|e| AppError::Internal(e.into()))?;
    let aad_owner: String = row.get("aad_owner");
    let raw_kind: String = row.get("kind");
    let kind = SourceKind::parse(&raw_kind)?;
    let raw_key_version: i16 = row.get("key_version");
    let key_version =
        CredentialKeyVersion::try_from(raw_key_version).map_err(AppError::Internal)?;
    let config_val: serde_json::Value = row.get("config");
    let config = SourceConfig::from_kind_and_json(kind, config_val)?;

    Ok(SourceRecord {
        id: row.get("id"),
        owner_user_id,
        aad_owner,
        name: row.get("name"),
        kind,
        config,
        credentials_enc: row.get("credentials_enc"),
        credentials_nonce: row.get("credentials_nonce"),
        key_version,
        enabled: row.get("enabled"),
        last_sync_at: row.get("last_sync_at"),
        last_success_at: row.get("last_success_at"),
        next_sync_at: row.get("next_sync_at"),
        last_sync_count: row.get("last_sync_count"),
        consecutive_errors: row.get("consecutive_errors"),
        last_error: row.get("last_error"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    })
}

macro_rules! source_select_sql {
    ($rest:expr) => {
        concat!(
            "SELECT s.id, s.owner_user_id, s.aad_owner, s.name, s.kind, s.config, \
             s.credentials_enc, s.credentials_nonce, s.key_version, \
             s.enabled, s.last_sync_at, s.last_success_at, s.next_sync_at, \
             s.last_sync_count, s.consecutive_errors, s.last_error, s.created_at, s.updated_at\n",
            $rest
        )
    };
}

pub async fn list_user_sources(
    pool: &PgPool,
    owner_user_id: UserId,
) -> Result<Vec<SourceRecord>, AppError> {
    let rows = sqlx::query(source_select_sql!(
        "FROM ingest.sources s
         WHERE s.owner_user_id = $1
         ORDER BY s.created_at ASC"
    ))
    .bind(owner_user_id.as_uuid())
    .fetch_all(pool)
    .await
    .map_err(AppError::from_sqlx)?;
    rows.into_iter().map(parse_source_row).collect()
}

pub async fn get_user_source(
    pool: &PgPool,
    owner_user_id: UserId,
    source_id: Uuid,
) -> Result<Option<SourceRecord>, AppError> {
    let row = sqlx::query(source_select_sql!(
        "FROM ingest.sources s
         WHERE s.id = $1 AND s.owner_user_id = $2"
    ))
    .bind(source_id)
    .bind(owner_user_id.as_uuid())
    .fetch_optional(pool)
    .await
    .map_err(AppError::from_sqlx)?;
    row.map(parse_source_row).transpose()
}

/// Fetch a single enabled source for syncing, verifying that both the source and its owner are enabled.
pub async fn get_enabled_source_for_sync(
    pool: &PgPool,
    source_id: Uuid,
) -> Result<Option<SourceRecord>, AppError> {
    let row = sqlx::query(source_select_sql!(
        "FROM ingest.sources s
         JOIN mcp.users_ro u ON u.user_id = s.owner_user_id AND u.enabled = TRUE
         WHERE s.id = $1 AND s.enabled = TRUE"
    ))
    .bind(source_id)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from_sqlx)?;
    row.map(parse_source_row).transpose()
}

fn collect_valid_source_rows(rows: Vec<sqlx::postgres::PgRow>) -> Vec<SourceRecord> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let row_id: Option<Uuid> = row.try_get("id").ok();
        match parse_source_row(row) {
            Ok(src) => out.push(src),
            Err(err) => {
                tracing::error!(
                    source_id = ?row_id,
                    error = %err,
                    "skipping malformed ingest.sources row during sweep"
                );
            }
        }
    }
    out
}

/// List all enabled `auto` IMAP sources owned by enabled users in `mcp.users_ro` that are due for background sync.
/// Sources with `config->>'sync_mode' = 'manual'` and non-IMAP sources are excluded from background polling.
pub async fn list_due_sources(pool: &PgPool) -> Result<Vec<SourceRecord>, AppError> {
    let rows = sqlx::query(source_select_sql!(
        "FROM ingest.sources s
         JOIN mcp.users_ro u ON u.user_id = s.owner_user_id AND u.enabled = TRUE
         WHERE s.enabled = TRUE
           AND s.kind = 'imap'
           AND COALESCE(s.config->>'sync_mode', 'auto') <> 'manual'
           AND (s.next_sync_at IS NULL OR s.next_sync_at <= now())
         ORDER BY s.next_sync_at ASC NULLS FIRST, s.created_at ASC"
    ))
    .fetch_all(pool)
    .await
    .map_err(AppError::from_sqlx)?;
    Ok(collect_valid_source_rows(rows))
}

/// List all enabled sources for CLI `sync-sources` (optionally filtered to a single `owner_user_id`).
pub async fn list_all_enabled_sources(
    pool: &PgPool,
    owner_user_id: Option<UserId>,
) -> Result<Vec<SourceRecord>, AppError> {
    let rows = sqlx::query(source_select_sql!(
        "FROM ingest.sources s
         JOIN mcp.users_ro u ON u.user_id = s.owner_user_id AND u.enabled = TRUE
         WHERE s.enabled = TRUE
           AND ($1::uuid IS NULL OR s.owner_user_id = $1)
         ORDER BY u.username ASC, s.created_at ASC"
    ))
    .bind(owner_user_id.map(UserId::into_uuid))
    .fetch_all(pool)
    .await
    .map_err(AppError::from_sqlx)?;
    Ok(collect_valid_source_rows(rows))
}

macro_rules! source_returning_cols {
    () => {
        "id, owner_user_id, aad_owner, name, kind, config, \
         credentials_enc, credentials_nonce, key_version, \
         enabled, last_sync_at, last_success_at, next_sync_at, \
         last_sync_count, consecutive_errors, last_error, created_at, updated_at"
    };
}

fn map_source_name_conflict(name: &str, err: sqlx::Error) -> AppError {
    if let sqlx::Error::Database(ref db_err) = err
        && db_err.constraint() == Some("uq_ingest_sources_owner_name")
    {
        return AppError::Conflict(format!(
            "A source named {name:?} already exists for your account."
        ));
    }
    AppError::from_sqlx(err)
}

fn source_audit_details(
    source: &SourceRecord,
    update_flags: Option<(bool, bool)>,
) -> serde_json::Value {
    let mut details = match &source.config {
        SourceConfig::Imap(cfg) => serde_json::json!({
            "name": source.name,
            "kind": source.kind.as_str(),
            "host": cfg.host,
            "port": cfg.port,
            "tls_mode": cfg.tls_mode.as_str(),
            "sync_mode": cfg.sync_mode.as_str(),
            "enabled": source.enabled,
        }),
        SourceConfig::Paperless(cfg) => serde_json::json!({
            "name": source.name,
            "kind": source.kind.as_str(),
            "base_url": cfg.base_url,
            "save_pdf": cfg.save_pdf,
            "sync_mode": cfg.sync_mode.as_str(),
            "enabled": source.enabled,
        }),
    };
    if let (Some((secret_rotated, endpoint_changed)), Some(obj)) =
        (update_flags, details.as_object_mut())
    {
        let rotated_key = match source.config {
            SourceConfig::Imap(_) => "password_rotated",
            SourceConfig::Paperless(_) => "token_rotated",
        };
        obj.insert(rotated_key.to_string(), serde_json::json!(secret_rotated));
        obj.insert(
            "endpoint_changed".to_string(),
            serde_json::json!(endpoint_changed),
        );
    }
    details
}

#[expect(
    clippy::too_many_arguments,
    reason = "The caller supplies the actor, source and event fields for the same transaction"
)]
pub async fn insert_source_audit_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    owner_user_id: UserId,
    owner_username: &str,
    source_id: Uuid,
    action: SourceAuditAction,
    audit_meta: SourceAuditMeta<'_>,
    include_enc_key_id: bool,
    details: serde_json::Value,
) -> Result<(), AppError> {
    insert_audit_event_in_tx(
        tx,
        &AuditEvent {
            owner_user_id: Some(owner_user_id),
            owner_role: owner_username,
            source_id: Some(source_id),
            action,
            actor: audit_meta.actor,
            auth_key_id: audit_meta.auth_key_id,
            session_jti: audit_meta.session_jti,
            enc_key_id: if include_enc_key_id {
                audit_meta.enc_key_id
            } else {
                None
            },
            details,
        },
    )
    .await
}

/// Atomically enforce `max_sources_per_user`, insert a new connector source (setting
/// `aad_owner = owner_user_id.to_string()`), and append `source.created` to `ingest.audit_log`
/// inside one transaction serialized per `owner_user_id` via advisory xact lock.
#[expect(
    clippy::too_many_arguments,
    reason = "Check the owner quota and audit the new source in one transaction"
)]
pub async fn create_source_with_limit(
    pool: &PgPool,
    id: Uuid,
    owner_user_id: UserId,
    owner_username: &str,
    max_sources_per_user: usize,
    name: &str,
    config: &SourceConfig,
    creds: &EncryptedCredentials,
    enabled: bool,
    audit_meta: SourceAuditMeta<'_>,
) -> Result<SourceRecord, AppError> {
    let config_json = config.to_json_value()?;
    let aad_owner = owner_user_id.to_string();
    let mut tx = pool.begin().await.map_err(AppError::from_sqlx)?;

    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, $2::bigint))")
        .bind(owner_user_id.as_uuid())
        .bind(SOURCE_QUOTA_LOCK_SALT)
        .execute(&mut *tx)
        .await
        .map_err(AppError::from_sqlx)?;

    let current_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM ingest.sources WHERE owner_user_id = $1")
            .bind(owner_user_id.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .map_err(AppError::from_sqlx)?;

    if current_count as usize >= max_sources_per_user {
        return Err(AppError::BadRequest(format!(
            "Source limit reached (max {max_sources_per_user} sources per user)."
        )));
    }

    let sql = concat!(
        "INSERT INTO ingest.sources (
           id, owner_user_id, aad_owner, name, kind, config,
           credentials_enc, credentials_nonce, key_version, enabled
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING ",
        source_returning_cols!()
    );
    let row = sqlx::query(sql)
        .bind(id)
        .bind(owner_user_id.as_uuid())
        .bind(&aad_owner)
        .bind(name)
        .bind(config.kind().as_str())
        .bind(config_json)
        .bind(&creds.ciphertext)
        .bind(creds.nonce.as_slice())
        .bind(creds.key_version.as_i16())
        .bind(enabled)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_source_name_conflict(name, e))?;
    let created = parse_source_row(row)?;

    insert_source_audit_in_tx(
        &mut tx,
        owner_user_id,
        owner_username,
        created.id,
        SourceAuditAction::SourceCreated,
        audit_meta,
        true,
        source_audit_details(&created, None),
    )
    .await?;

    tx.commit().await.map_err(AppError::from_sqlx)?;
    Ok(created)
}

/// Atomically lock the source row (`FOR UPDATE`), verify endpoint-swap credential rules against the
/// locked state, re-encrypt credentials when needed (preserving `aad_owner` verbatim), update the
/// row, reset cursors if IMAP endpoint or credentials changed, and record `source.updated` in
/// `ingest.audit_log`.
#[expect(
    clippy::too_many_arguments,
    reason = "Keep credential changes separate from the source settings and audit metadata"
)]
pub async fn update_source_tx(
    pool: &PgPool,
    cipher: &SourceCipher,
    owner_user_id: UserId,
    owner_username: &str,
    source_id: Uuid,
    name: &str,
    config: &SourceConfig,
    cred_update: CredentialUpdate,
    enabled: bool,
    audit_meta: SourceAuditMeta<'_>,
) -> Result<Option<(SourceRecord, String)>, AppError> {
    update_source_tx_with_options(
        pool,
        cipher,
        owner_user_id,
        owner_username,
        source_id,
        name,
        config,
        cred_update,
        enabled,
        audit_meta,
        false,
    )
    .await
}

/// Atomically updates an existing source under `FOR UPDATE`. When `preserve_existing_sync_mode`
/// is true (e.g. a `PUT /api/sources/{id}` payload that omitted `sync_mode`), the locked row's
/// existing `sync_mode` is preserved so callers cannot accidentally flip `manual` -> `auto`.
#[expect(
    clippy::too_many_arguments,
    reason = "Apply the write options to the same source and audit fields as update_source_tx"
)]
pub async fn update_source_tx_with_options(
    pool: &PgPool,
    cipher: &SourceCipher,
    owner_user_id: UserId,
    owner_username: &str,
    source_id: Uuid,
    name: &str,
    config: &SourceConfig,
    cred_update: CredentialUpdate,
    enabled: bool,
    audit_meta: SourceAuditMeta<'_>,
    preserve_existing_sync_mode: bool,
) -> Result<Option<(SourceRecord, String)>, AppError> {
    let mut tx = pool.begin().await.map_err(AppError::from_sqlx)?;

    let existing = sqlx::query(
        "SELECT aad_owner, kind, config, credentials_enc, credentials_nonce, key_version
         FROM ingest.sources
         WHERE id = $1 AND owner_user_id = $2
         FOR UPDATE",
    )
    .bind(source_id)
    .bind(owner_user_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let Some(existing_row) = existing else {
        return Ok(None);
    };

    let existing_aad_owner: String = existing_row.get("aad_owner");
    let existing_kind_raw: String = existing_row.get("kind");
    let existing_kind = SourceKind::parse(&existing_kind_raw)?;
    if existing_kind != config.kind() {
        return Err(AppError::BadRequest(
            "Cannot change a source's connector kind.".to_string(),
        ));
    }

    let existing_config_val: serde_json::Value = existing_row.get("config");
    let existing_creds_enc: Vec<u8> = existing_row.get("credentials_enc");
    let existing_creds_nonce: Vec<u8> = existing_row.get("credentials_nonce");
    let existing_key_version_raw: i16 = existing_row.get("key_version");
    let existing_key_version =
        CredentialKeyVersion::try_from(existing_key_version_raw).map_err(AppError::Internal)?;
    let prev_config = SourceConfig::from_kind_and_json(existing_kind, existing_config_val).ok();

    let mut effective_config = config.clone();
    if preserve_existing_sync_mode && let Some(prev) = &prev_config {
        effective_config.set_sync_mode(prev.sync_mode());
    }
    let config_json = effective_config.to_json_value()?;

    let endpoint_changed = match &prev_config {
        Some(prev) => prev.endpoint_changed(&effective_config),
        None => true,
    };

    let (new_creds, final_username, secret_rotated) = match (&effective_config, cred_update) {
        (SourceConfig::Imap(imap_cfg), CredentialUpdate::Replace(creds)) => {
            let new_binding = EndpointBinding {
                owner_role: existing_aad_owner.as_str(),
                source_id,
                host: &imap_cfg.host,
                port: imap_cfg.port,
                tls_mode: imap_cfg.tls_mode,
            };
            let username = creds.username.clone();
            let enc = cipher
                .encrypt_for_endpoint(&new_binding, &creds)
                .map_err(|e| {
                    tracing::error!(error = %e, "failed encrypting updated credentials");
                    AppError::Internal(anyhow::anyhow!("Failed encrypting updated credentials."))
                })?;
            (Some(enc), username, true)
        }
        (SourceConfig::Imap(imap_cfg), CredentialUpdate::KeepExisting { username }) => {
            // Prevent write-only password exfiltration via host/port/TLS swap against locked row.
            if endpoint_changed {
                return Err(AppError::BadRequest(
                    "Password must be re-entered when changing IMAP host, port, or TLS mode."
                        .to_string(),
                ));
            }
            let trimmed_user = username.trim();
            if trimmed_user.is_empty() {
                return Err(AppError::BadRequest(
                    "Username must not be empty.".to_string(),
                ));
            }
            let prev_cfg = prev_config
                .as_ref()
                .and_then(SourceConfig::as_imap)
                .ok_or_else(|| {
                    AppError::BadRequest(
                        "Unable to read existing source configuration; please enter a new password."
                            .to_string(),
                    )
                })?;
            let prev_binding = EndpointBinding {
                owner_role: existing_aad_owner.as_str(),
                source_id,
                host: &prev_cfg.host,
                port: prev_cfg.port,
                tls_mode: prev_cfg.tls_mode,
            };
            let mut prev_creds = cipher
                .decrypt_for_endpoint(
                    &prev_binding,
                    existing_key_version,
                    &existing_creds_enc,
                    &existing_creds_nonce,
                )
                .map_err(|_| {
                    AppError::BadRequest(
                        "Unable to decrypt existing credentials; please enter a new password."
                            .to_string(),
                    )
                })?;

            // Re-encrypt if username changed OR opportunistically upgrade legacy v1 ciphertext to v2.
            if prev_creds.username != trimmed_user
                || existing_key_version == CredentialKeyVersion::V1Legacy
            {
                let new_binding = EndpointBinding {
                    owner_role: existing_aad_owner.as_str(),
                    source_id,
                    host: &imap_cfg.host,
                    port: imap_cfg.port,
                    tls_mode: imap_cfg.tls_mode,
                };
                prev_creds.username = trimmed_user.to_string();
                prev_creds
                    .validate()
                    .map_err(|e| AppError::BadRequest(e.to_string()))?;
                let enc = cipher
                    .encrypt_for_endpoint(&new_binding, &prev_creds)
                    .map_err(|_| {
                        AppError::Internal(anyhow::anyhow!("Failed encrypting updated username."))
                    })?;
                (Some(enc), trimmed_user.to_string(), false)
            } else {
                (None, trimmed_user.to_string(), false)
            }
        }
        (SourceConfig::Paperless(pl_cfg), CredentialUpdate::ReplacePaperless(creds)) => {
            let new_binding = PaperlessEndpointBinding {
                owner_role: existing_aad_owner.as_str(),
                source_id,
                base_url: &pl_cfg.base_url,
            };
            let enc = cipher
                .encrypt_paperless_for_endpoint(&new_binding, &creds)
                .map_err(|e| {
                    tracing::error!(error = %e, "failed encrypting updated Paperless credentials");
                    AppError::Internal(anyhow::anyhow!("Failed encrypting updated credentials."))
                })?;
            (Some(enc), String::new(), true)
        }
        (SourceConfig::Paperless(_), CredentialUpdate::KeepExistingPaperless) => {
            // Prevent write-only API token exfiltration via server URL swap against locked row.
            if endpoint_changed {
                return Err(AppError::BadRequest(
                    "API token must be re-entered when changing Paperless server URL.".to_string(),
                ));
            }
            let prev_cfg = prev_config
                .as_ref()
                .and_then(SourceConfig::as_paperless)
                .ok_or_else(|| {
                    AppError::BadRequest(
                        "Unable to read existing Paperless configuration; please enter a new API token."
                            .to_string(),
                    )
                })?;
            let prev_binding = PaperlessEndpointBinding {
                owner_role: existing_aad_owner.as_str(),
                source_id,
                base_url: &prev_cfg.base_url,
            };
            let _ = cipher
                .decrypt_paperless_for_endpoint(
                    &prev_binding,
                    existing_key_version,
                    &existing_creds_enc,
                    &existing_creds_nonce,
                )
                .map_err(|_| {
                    AppError::BadRequest(
                        "Unable to decrypt existing Paperless credentials; please enter a new API token."
                            .to_string(),
                    )
                })?;
            (None, String::new(), false)
        }
        _ => {
            return Err(AppError::BadRequest(
                "Credential update does not match source connector kind.".to_string(),
            ));
        }
    };

    let creds_changed = new_creds
        .as_ref()
        .is_some_and(|c| c.ciphertext != existing_creds_enc);
    let reset_cursors = existing_kind == SourceKind::Imap && (endpoint_changed || creds_changed);

    let row = sqlx::query(concat!(
        "UPDATE ingest.sources
         SET name = $3, config = $4,
             credentials_enc = COALESCE($5, credentials_enc),
             credentials_nonce = COALESCE($6, credentials_nonce),
             key_version = COALESCE($7, key_version),
             enabled = $8, last_error = NULL, consecutive_errors = 0,
             next_sync_at = NULL, updated_at = now()
         WHERE id = $1 AND owner_user_id = $2
         RETURNING ",
        source_returning_cols!()
    ))
    .bind(source_id)
    .bind(owner_user_id.as_uuid())
    .bind(name)
    .bind(config_json)
    .bind(new_creds.as_ref().map(|c| c.ciphertext.as_slice()))
    .bind(new_creds.as_ref().map(|c| c.nonce.as_slice()))
    .bind(new_creds.as_ref().map(|c| c.key_version.as_i16()))
    .bind(enabled)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| map_source_name_conflict(name, e))?;

    let Some(updated_row) = row else {
        return Ok(None);
    };
    let updated = parse_source_row(updated_row)?;

    if reset_cursors {
        sqlx::query("DELETE FROM ingest.imap_cursors WHERE source_id = $1")
            .bind(source_id)
            .execute(&mut *tx)
            .await
            .map_err(AppError::from_sqlx)?;
    }

    insert_source_audit_in_tx(
        &mut tx,
        owner_user_id,
        owner_username,
        updated.id,
        SourceAuditAction::SourceUpdated,
        audit_meta,
        true,
        source_audit_details(&updated, Some((secret_rotated, endpoint_changed))),
    )
    .await?;

    tx.commit().await.map_err(AppError::from_sqlx)?;
    Ok(Some((updated, final_username)))
}

pub async fn toggle_source_enabled_with_audit(
    pool: &PgPool,
    owner_user_id: UserId,
    owner_username: &str,
    source_id: Uuid,
    audit_meta: SourceAuditMeta<'_>,
) -> Result<Option<bool>, AppError> {
    let mut tx = pool.begin().await.map_err(AppError::from_sqlx)?;
    let enabled: Option<bool> = sqlx::query_scalar(
        "UPDATE ingest.sources
         SET enabled = NOT enabled,
             next_sync_at = CASE WHEN NOT enabled THEN NULL ELSE next_sync_at END,
             updated_at = now()
         WHERE id = $1 AND owner_user_id = $2
         RETURNING enabled",
    )
    .bind(source_id)
    .bind(owner_user_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let Some(new_enabled) = enabled else {
        return Ok(None);
    };

    insert_source_audit_in_tx(
        &mut tx,
        owner_user_id,
        owner_username,
        source_id,
        SourceAuditAction::SourceToggled,
        audit_meta,
        false,
        serde_json::json!({ "enabled": new_enabled }),
    )
    .await?;

    tx.commit().await.map_err(AppError::from_sqlx)?;
    Ok(Some(new_enabled))
}

pub async fn delete_source_with_audit(
    pool: &PgPool,
    owner_user_id: UserId,
    owner_username: &str,
    source_id: Uuid,
    audit_meta: SourceAuditMeta<'_>,
) -> Result<bool, AppError> {
    let mut tx = pool.begin().await.map_err(AppError::from_sqlx)?;
    let res = sqlx::query("DELETE FROM ingest.sources WHERE id = $1 AND owner_user_id = $2")
        .bind(source_id)
        .bind(owner_user_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(AppError::from_sqlx)?;

    if res.rows_affected() == 0 {
        return Ok(false);
    }

    insert_source_audit_in_tx(
        &mut tx,
        owner_user_id,
        owner_username,
        source_id,
        SourceAuditAction::SourceDeleted,
        audit_meta,
        false,
        serde_json::json!({}),
    )
    .await?;

    tx.commit().await.map_err(AppError::from_sqlx)?;
    Ok(true)
}

/// Compute exponential retry backoff (in seconds) after a failed sync attempt:
/// `base_poll_secs * 2^(min(consecutive_errors, 6))`, capped at 6 hours (`21_600` seconds).
pub fn compute_error_backoff_secs(base_poll_secs: u64, consecutive_errors: i16) -> u64 {
    let base = base_poll_secs.clamp(60, 86_400);
    let shift = u32::try_from(consecutive_errors.max(0)).unwrap_or(0).min(6);
    base.saturating_mul(1u64 << shift)
        .min(MAX_ERROR_BACKOFF_SECS)
}

pub async fn record_sync_success(
    pool: &PgPool,
    source: &SourceRecord,
    imported_count: u32,
) -> Result<(), AppError> {
    let interval_secs = source.config.poll_interval_secs().clamp(60, 86_400) as f64;
    let updated = sqlx::query(
        "UPDATE ingest.sources
         SET last_sync_at = now(),
             last_success_at = now(),
             next_sync_at = now() + make_interval(secs => $3),
             last_sync_count = $2,
             consecutive_errors = 0,
             last_error = NULL,
             updated_at = now()
         WHERE id = $1 AND enabled AND updated_at=$4",
    )
    .bind(source.id)
    .bind(i32::try_from(imported_count).unwrap_or(i32::MAX))
    .bind(interval_secs)
    .bind(source.updated_at)
    .execute(pool)
    .await
    .map_err(AppError::from_sqlx)?;
    require_current_source(updated.rows_affected() == 1)
}

pub async fn record_sync_error(
    pool: &PgPool,
    source: &SourceRecord,
    error_message: &str,
) -> Result<(), AppError> {
    let bounded: String = error_message.chars().take(500).collect();
    let backoff_secs = compute_error_backoff_secs(
        source.config.poll_interval_secs(),
        source.consecutive_errors,
    ) as f64;
    let updated = sqlx::query(
        "UPDATE ingest.sources
         SET last_sync_at = now(),
             next_sync_at = now() + make_interval(secs => $3),
             consecutive_errors = LEAST(32767, consecutive_errors + 1)::smallint,
             last_error = $2,
             updated_at = now()
         WHERE id = $1 AND enabled AND updated_at=$4",
    )
    .bind(source.id)
    .bind(bounded)
    .bind(backoff_secs)
    .bind(source.updated_at)
    .execute(pool)
    .await
    .map_err(AppError::from_sqlx)?;
    require_current_source(updated.rows_affected() == 1)
}

pub async fn get_imap_cursor(
    pool: &PgPool,
    source_id: Uuid,
    folder: &str,
) -> Result<Option<ImapCursor>, AppError> {
    let row = sqlx::query(
        "SELECT source_id, folder, uidvalidity, last_uid
         FROM ingest.imap_cursors
         WHERE source_id = $1 AND folder = $2",
    )
    .bind(source_id)
    .bind(folder)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from_sqlx)?;

    row.map(|r| {
        let watermark = |column| -> Result<u32, AppError> {
            let value: i64 = r.try_get(column)?;
            u32::try_from(value).map_err(|e| AppError::Internal(e.into()))
        };
        Ok(ImapCursor {
            source_id: r.try_get("source_id")?,
            folder: r.try_get("folder")?,
            uidvalidity: watermark("uidvalidity")?,
            last_uid: watermark("last_uid")?,
        })
    })
    .transpose()
}

fn require_current_source(current: bool) -> Result<(), AppError> {
    if current {
        Ok(())
    } else {
        Err(AppError::Conflict(
            "Mailbox changed during sync. Reload the source.".into(),
        ))
    }
}

/// Serialize against source edits, including resets that delete all cursors.
/// A worker with a lost advisory lock must still match the previous watermark.
pub async fn advance_imap_cursor(
    pool: &PgPool,
    source: &SourceRecord,
    folder: &str,
    previous: Option<&ImapCursor>,
    uidvalidity: u32,
    last_uid: u32,
) -> Result<ImapCursor, AppError> {
    let mut tx = pool.begin().await?;
    let current = sqlx::query(
        "SELECT 1 FROM ingest.sources WHERE id=$1 AND enabled AND updated_at=$2 FOR UPDATE",
    )
    .bind(source.id)
    .bind(source.updated_at)
    .fetch_optional(&mut *tx)
    .await?;
    require_current_source(current.is_some())?;
    let result = if let Some(cursor) = previous {
        sqlx::query(
            "UPDATE ingest.imap_cursors SET uidvalidity=$3,last_uid=$4,updated_at=now()
            WHERE source_id=$1 AND folder=$2 AND uidvalidity=$5 AND last_uid=$6
              AND (uidvalidity<>$3 OR last_uid<=$4)",
        )
        .bind(source.id)
        .bind(folder)
        .bind(i64::from(uidvalidity))
        .bind(i64::from(last_uid))
        .bind(i64::from(cursor.uidvalidity))
        .bind(i64::from(cursor.last_uid))
        .execute(&mut *tx)
        .await?
    } else {
        sqlx::query(
            "INSERT INTO ingest.imap_cursors (source_id,folder,uidvalidity,last_uid)
            VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING",
        )
        .bind(source.id)
        .bind(folder)
        .bind(i64::from(uidvalidity))
        .bind(i64::from(last_uid))
        .execute(&mut *tx)
        .await?
    };
    require_current_source(result.rows_affected() == 1)?;
    tx.commit().await?;
    Ok(ImapCursor {
        source_id: source.id,
        folder: folder.to_owned(),
        uidvalidity,
        last_uid,
    })
}
