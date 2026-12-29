use std::time::Duration;

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_caller::{Caller, ServiceError};
use myctx_db::db::DbPools;
use myctx_db::tx::UserTx;
use myctx_db::{Keys, RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};
use myctx_plugin_imap::ImapCredentials;
use myctx_plugin_paperless::PaperlessCredentials;
use myctx_types::{
    ImapFolder, ImapUid, ImapUidValidity, SealedValue, SourceName, SourceUuid, UserId,
};
use sqlx::Row;

use super::audit::{AuditEvent, SourceAuditAction, SourceAuditMeta, insert_audit_event_in_tx};
use super::types::{
    CredentialUpdate, ImapCursor, SourceChange, SourceConfig, SourceKind, SourceOwner, SourceRecord,
};
use crate::Connections;
use crate::crypto::LoginBinding;
use crate::error::service_error;

pub const MAX_ERROR_BACKOFF: Duration = Duration::from_secs(21_600);
/// Advisory xact lock namespace salt for per-user source quota serialization (`"lcsq"`).
const SOURCE_QUOTA_LOCK_SALT: i64 = 0x6c63_7371;

fn login(row: &sqlx::postgres::PgRow) -> Result<SealedValue, ServiceError> {
    SealedValue::try_new(row.try_get::<Vec<u8>, _>("login").map_err(from_sqlx)?)
        .map_err(|e| ServiceError::Internal(e.into()))
}

/// Parse a row with every column of `ingest.sources`.
pub fn parse_source_row(row: &sqlx::postgres::PgRow) -> Result<SourceRecord, ServiceError> {
    let owner_user_id: UserId = row.entity_uuid("owner_user_id")?;
    let kind: SourceKind = row.validated("kind")?;
    let config_val: serde_json::Value = row.get("config");
    let config = SourceConfig::from_kind_and_json(kind, config_val)?;

    Ok(SourceRecord {
        id: row.entity_uuid("id")?,
        owner_user_id,
        name: row.validated("name")?,
        kind,
        config,
        login: login(row)?,
        enabled: row.get("enabled"),
        last_sync_at: row.opt_timestamp("last_sync_at"),
        last_success_at: row.opt_timestamp("last_success_at"),
        next_sync_at: row.opt_timestamp("next_sync_at"),
        last_sync_count: row.get("last_sync_count"),
        consecutive_errors: row.get("consecutive_errors"),
        last_error: row.get("last_error"),
        created_at: row.timestamp("created_at"),
        updated_at: row.timestamp("updated_at"),
    })
}

macro_rules! source_select_sql {
    ($rest:expr) => {
        concat!(
            "SELECT s.id, s.owner_user_id, s.name, s.kind, s.config, \
             s.login, \
             s.enabled, s.last_sync_at, s.last_success_at, s.next_sync_at, \
             s.last_sync_count, s.consecutive_errors, s.last_error, s.created_at, s.updated_at\n",
            $rest
        )
    };
}

/// Row rules limit every query here to the sources of the caller.
pub async fn list_user_sources(
    Connections { pools }: &Connections,
    caller: &Caller,
) -> Result<Vec<SourceRecord>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let rows = sqlx::query(source_select_sql!(
        "FROM ingest.sources s ORDER BY s.created_at ASC"
    ))
    .fetch_all(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await.map_err(from_sqlx)?;
    rows.iter().map(parse_source_row).collect()
}

pub async fn get_user_source(
    Connections { pools }: &Connections,
    caller: &Caller,
    source_id: SourceUuid,
) -> Result<Option<SourceRecord>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let row = sqlx::query(source_select_sql!("FROM ingest.sources s WHERE s.id = $1"))
        .bind(source_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    tx.commit().await.map_err(from_sqlx)?;
    row.as_ref().map(parse_source_row).transpose()
}

/// An enabled source of an enabled person. `due` is false for sources that only sync on request.
#[derive(Debug, Clone, Copy)]
pub struct SyncTarget {
    pub source_id: SourceUuid,
    pub owner_user_id: UserId,
    pub revision: Timestamp,
    pub due: bool,
}

impl SyncTarget {
    /// Whether `source`, loaded later, is still the revision that was listed.
    pub fn is_current(&self, source: &SourceRecord) -> bool {
        source.enabled && source.updated_at == self.revision
    }
}

/// Sources of all people, the longest overdue first.
#[expect(
    clippy::disallowed_methods,
    reason = "the scheduler looks for work before it knows the person"
)]
pub async fn list_sources_to_sync(pools: &DbPools) -> Result<Vec<SyncTarget>, ServiceError> {
    let rows =
        sqlx::query("SELECT source_id, owner_user_id, revision, due FROM ingest.sources_to_sync()")
            .fetch_all(pools.main_pool())
            .await
            .map_err(from_sqlx)?;
    rows.into_iter()
        .map(|row| {
            Ok(SyncTarget {
                source_id: row.entity_uuid("source_id")?,
                owner_user_id: row.entity_uuid("owner_user_id")?,
                revision: row.timestamp("revision"),
                due: row.get("due"),
            })
        })
        .collect()
}

macro_rules! source_returning_cols {
    () => {
        "id, owner_user_id, name, kind, config, \
         login, \
         enabled, last_sync_at, last_success_at, next_sync_at, \
         last_sync_count, consecutive_errors, last_error, created_at, updated_at"
    };
}

fn map_source_name_conflict(name: &SourceName, err: sqlx::Error) -> ServiceError {
    if let sqlx::Error::Database(ref db_err) = err
        && db_err.constraint() == Some("uq_ingest_sources_owner_name")
    {
        return ServiceError::Conflict(format!(
            "A source named {:?} already exists for your account.",
            name.as_str()
        ));
    }
    from_sqlx(err)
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

pub async fn insert_source_audit_in_tx(
    tx: &mut UserTx,
    owner: SourceOwner<'_>,
    source_id: SourceUuid,
    action: SourceAuditAction,
    audit_meta: SourceAuditMeta<'_>,
    details: serde_json::Value,
) -> Result<(), ServiceError> {
    insert_audit_event_in_tx(
        tx,
        &AuditEvent {
            owner_user_id: Some(owner.id),
            owner_role: owner.username.as_str(),
            source_id: Some(source_id),
            action,
            actor: audit_meta.actor,
            auth_key_id: audit_meta.auth_key_id,
            session_jti: audit_meta.session_jti,
            enc_key_id: if matches!(
                action,
                SourceAuditAction::SourceCreated | SourceAuditAction::SourceUpdated
            ) {
                audit_meta.enc_key_id
            } else {
                None
            },
            details,
        },
    )
    .await
}

/// Encrypt the login for its server and save a new source, unless its owner already has
/// `max_sources_per_user`. One transaction checks the limit, inserts the source
/// and records `source.created` in `ingest.audit_log`. An advisory
/// lock per owner keeps two new sources from passing the limit together.
/// Returns the source and its username, which is empty for Paperless-ngx.
pub async fn create_source_with_limit(
    pools: &DbPools,
    caller: &Caller,
    owner: SourceOwner<'_>,
    max_sources_per_user: usize,
    change: SourceChange,
    audit_meta: SourceAuditMeta<'_>,
) -> Result<(SourceRecord, String), ServiceError> {
    let SourceChange {
        name,
        config,
        credentials,
        enabled,
    } = change;
    let id = SourceUuid::now_v7();
    let config_json = config.to_json_value()?;
    let binding = LoginBinding::new(id, owner.id, &config);
    let (login, username) = match (&config, credentials) {
        (SourceConfig::Imap(_), CredentialUpdate::Replace(creds)) => {
            (binding.seal(pools.keys(), &creds)?, creds.username.clone())
        }
        (SourceConfig::Paperless(_), CredentialUpdate::ReplacePaperless(creds)) => {
            (binding.seal(pools.keys(), &creds)?, String::new())
        }
        _ => {
            return Err(ServiceError::BadRequest(
                "New sources require credentials matching the connector kind.".into(),
            ));
        }
    };
    let mut tx = pools.begin_write_tx(caller).await?;

    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, $2::bigint))")
        .bind(owner.id.as_uuid())
        .bind(SOURCE_QUOTA_LOCK_SALT)
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;

    let current_count: i64 = sqlx::query_scalar("SELECT count(*) FROM ingest.sources")
        .fetch_one(&mut *tx)
        .await
        .map_err(from_sqlx)?;

    if current_count as usize >= max_sources_per_user {
        return Err(ServiceError::BadRequest(format!(
            "Source limit reached (max {max_sources_per_user} sources per user)."
        )));
    }

    let sql = concat!(
        "INSERT INTO ingest.sources (
           id, owner_user_id, name, kind, config, login, enabled
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING ",
        source_returning_cols!()
    );
    let row = sqlx::query(sql)
        .bind(id.as_uuid())
        .bind(owner.id.as_uuid())
        .bind(name.as_str())
        .bind(config.kind().as_str())
        .bind(config_json)
        .bind(login.as_bytes())
        .bind(enabled)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_source_name_conflict(&name, e))?;
    let created = parse_source_row(&row)?;

    insert_source_audit_in_tx(
        &mut tx,
        owner,
        created.id,
        SourceAuditAction::SourceCreated,
        audit_meta,
        source_audit_details(&created, None),
    )
    .await?;

    tx.commit().await.map_err(from_sqlx)?;
    Ok((created, username))
}

/// Atomically lock the source row (`FOR UPDATE`), verify endpoint-swap credential rules against the
/// locked state, encrypt a new login, update the
/// row, reset cursors if IMAP endpoint or credentials changed, and record `source.updated` in
/// `ingest.audit_log`.
/// Preserve the locked row's sync mode when the caller omitted it.
/// `tx` is committed here.
pub async fn update_source_tx(
    mut tx: UserTx,
    keys: &Keys,
    owner: SourceOwner<'_>,
    source_id: SourceUuid,
    change: SourceChange,
    audit_meta: SourceAuditMeta<'_>,
    preserve_existing_sync_mode: bool,
) -> Result<Option<(SourceRecord, String)>, ServiceError> {
    let SourceChange {
        name,
        config: mut effective_config,
        credentials: cred_update,
        enabled,
    } = change;
    let existing = sqlx::query(
        "SELECT owner_user_id, kind, config, login
         FROM ingest.sources
         WHERE id = $1
         FOR UPDATE",
    )
    .bind(source_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;

    let Some(existing_row) = existing else {
        return Ok(None);
    };

    let owner_user_id: UserId = existing_row.entity_uuid("owner_user_id")?;
    let existing_kind: SourceKind = existing_row.validated("kind")?;
    if existing_kind != effective_config.kind() {
        return Err(ServiceError::BadRequest(
            "Cannot change a source's connector kind.".to_string(),
        ));
    }

    let existing_config_val: serde_json::Value = existing_row.get("config");
    let existing_login = login(&existing_row)?;
    let prev_config = SourceConfig::from_kind_and_json(existing_kind, existing_config_val).ok();

    if preserve_existing_sync_mode && let Some(prev) = &prev_config {
        effective_config.set_sync_mode(prev.sync_mode());
    }
    let config_json = effective_config.to_json_value()?;

    let endpoint_changed = match &prev_config {
        Some(prev) => prev.endpoint_changed(&effective_config),
        None => true,
    };

    let binding = LoginBinding::new(source_id, owner_user_id, &effective_config);
    let (new_login, final_username, secret_rotated) = match (&effective_config, cred_update) {
        (SourceConfig::Imap(_), CredentialUpdate::Replace(creds)) => (
            Some(binding.seal(keys, &creds)?),
            creds.username.clone(),
            true,
        ),
        (SourceConfig::Imap(_), CredentialUpdate::KeepExisting { username }) => {
            // Prevent write-only password exfiltration via host/port/TLS swap against locked row.
            if endpoint_changed {
                return Err(ServiceError::BadRequest(
                    "Password must be re-entered when changing IMAP host, port, or TLS mode."
                        .to_string(),
                ));
            }
            let trimmed_user = username.trim();
            if trimmed_user.is_empty() {
                return Err(ServiceError::BadRequest(
                    "Username must not be empty.".to_string(),
                ));
            }
            let mut creds: ImapCredentials = binding.open(keys, &existing_login).map_err(|e| {
                tracing::warn!(%source_id, error = ?e, "failed to open the saved login");
                ServiceError::BadRequest(
                    "Unable to decrypt existing credentials; please enter a new password."
                        .to_string(),
                )
            })?;
            creds.username = trimmed_user.to_string();
            creds.validate().map_err(service_error)?;
            (
                Some(binding.seal(keys, &creds)?),
                trimmed_user.to_string(),
                false,
            )
        }
        (SourceConfig::Paperless(_), CredentialUpdate::ReplacePaperless(creds)) => {
            (Some(binding.seal(keys, &creds)?), String::new(), true)
        }
        (SourceConfig::Paperless(_), CredentialUpdate::KeepExistingPaperless) => {
            // Prevent write-only API token exfiltration via server URL swap against locked row.
            if endpoint_changed {
                return Err(ServiceError::BadRequest(
                    "API token must be re-entered when changing Paperless server URL.".to_string(),
                ));
            }
            let _token: PaperlessCredentials =
                binding.open(keys, &existing_login).map_err(|e| {
                    tracing::warn!(%source_id, error = ?e, "failed to open the saved token");
                    ServiceError::BadRequest(
                        "Unable to decrypt existing Paperless credentials; please enter a new API token."
                            .to_string(),
                    )
                })?;
            (None, String::new(), false)
        }
        _ => {
            return Err(ServiceError::BadRequest(
                "Credential update does not match source connector kind.".to_string(),
            ));
        }
    };

    // The same login always encrypts to the same value.
    let creds_changed = new_login.as_ref().is_some_and(|new| *new != existing_login);
    let reset_cursors = existing_kind == SourceKind::Imap && (endpoint_changed || creds_changed);

    let row = sqlx::query(concat!(
        "UPDATE ingest.sources
         SET name = $2, config = $3,
             login = COALESCE($4, login),
             enabled = $5, last_error = NULL, consecutive_errors = 0,
             next_sync_at = NULL, updated_at = now()
         WHERE id = $1
         RETURNING ",
        source_returning_cols!()
    ))
    .bind(source_id.as_uuid())
    .bind(name.as_str())
    .bind(config_json)
    .bind(new_login.as_ref().map(SealedValue::as_bytes))
    .bind(enabled)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| map_source_name_conflict(&name, e))?;

    let Some(updated_row) = row else {
        return Ok(None);
    };
    let updated = parse_source_row(&updated_row)?;

    if reset_cursors {
        sqlx::query("DELETE FROM ingest.imap_cursors WHERE source_id = $1")
            .bind(source_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(from_sqlx)?;
    }

    insert_source_audit_in_tx(
        &mut tx,
        owner,
        updated.id,
        SourceAuditAction::SourceUpdated,
        audit_meta,
        source_audit_details(&updated, Some((secret_rotated, endpoint_changed))),
    )
    .await?;

    tx.commit().await.map_err(from_sqlx)?;
    Ok(Some((updated, final_username)))
}

pub async fn toggle_source_enabled_with_audit(
    Connections { pools }: &Connections,
    caller: &Caller,
    owner: SourceOwner<'_>,
    source_id: SourceUuid,
    audit_meta: SourceAuditMeta<'_>,
) -> Result<Option<bool>, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let enabled: Option<bool> = sqlx::query_scalar(
        "UPDATE ingest.sources
         SET enabled = NOT enabled,
             next_sync_at = CASE WHEN NOT enabled THEN NULL ELSE next_sync_at END,
             updated_at = now()
         WHERE id = $1
         RETURNING enabled",
    )
    .bind(source_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;

    let Some(new_enabled) = enabled else {
        return Ok(None);
    };

    insert_source_audit_in_tx(
        &mut tx,
        owner,
        source_id,
        SourceAuditAction::SourceToggled,
        audit_meta,
        serde_json::json!({ "enabled": new_enabled }),
    )
    .await?;

    tx.commit().await.map_err(from_sqlx)?;
    Ok(Some(new_enabled))
}

pub async fn delete_source_with_audit(
    Connections { pools }: &Connections,
    caller: &Caller,
    owner: SourceOwner<'_>,
    source_id: SourceUuid,
    audit_meta: SourceAuditMeta<'_>,
) -> Result<bool, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let res = sqlx::query("DELETE FROM ingest.sources WHERE id = $1")
        .bind(source_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;

    if res.rows_affected() == 0 {
        return Ok(false);
    }

    insert_source_audit_in_tx(
        &mut tx,
        owner,
        source_id,
        SourceAuditAction::SourceDeleted,
        audit_meta,
        serde_json::json!({}),
    )
    .await?;

    tx.commit().await.map_err(from_sqlx)?;
    Ok(true)
}

/// Compute exponential retry backoff after a failed sync attempt:
/// `base_poll * 2^(min(consecutive_errors, 6))`, capped at 6 hours (`21_600` seconds).
pub fn compute_error_backoff(base_poll: Duration, consecutive_errors: i16) -> Duration {
    let base = base_poll.clamp(Duration::from_secs(60), Duration::from_secs(86_400));
    let shift = u32::try_from(consecutive_errors.max(0)).unwrap_or(0).min(6);
    base.saturating_mul(1u32 << shift).min(MAX_ERROR_BACKOFF)
}

pub async fn record_sync_success(
    pools: &DbPools,
    caller: &Caller,
    source: &SourceRecord,
    imported_count: u32,
) -> Result<(), ServiceError> {
    let interval_secs = source
        .config
        .poll_interval()
        .clamp(Duration::from_secs(60), Duration::from_secs(86_400))
        .as_secs() as f64;
    let mut tx = pools.begin_write_tx(caller).await?;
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
    .bind(source.id.as_uuid())
    .bind(i32::try_from(imported_count).unwrap_or(i32::MAX))
    .bind(interval_secs)
    .bind(source.updated_at.to_sqlx())
    .execute(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await.map_err(from_sqlx)?;
    require_current_source(updated.rows_affected() == 1)
}

pub async fn record_sync_error(
    pools: &DbPools,
    caller: &Caller,
    source: &SourceRecord,
    error_message: &str,
) -> Result<(), ServiceError> {
    let bounded: String = error_message.chars().take(500).collect();
    let backoff_secs =
        compute_error_backoff(source.config.poll_interval(), source.consecutive_errors).as_secs()
            as f64;
    let mut tx = pools.begin_write_tx(caller).await?;
    let updated = sqlx::query(
        "UPDATE ingest.sources
         SET last_sync_at = now(),
             next_sync_at = now() + make_interval(secs => $3),
             consecutive_errors = LEAST(32767, consecutive_errors + 1)::smallint,
             last_error = $2,
             updated_at = now()
         WHERE id = $1 AND enabled AND updated_at=$4",
    )
    .bind(source.id.as_uuid())
    .bind(bounded)
    .bind(backoff_secs)
    .bind(source.updated_at.to_sqlx())
    .execute(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await.map_err(from_sqlx)?;
    require_current_source(updated.rows_affected() == 1)
}

pub async fn get_imap_cursor(
    pools: &DbPools,
    caller: &Caller,
    source_id: SourceUuid,
    folder: &ImapFolder,
) -> Result<Option<ImapCursor>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let row = sqlx::query(
        "SELECT source_id, folder, uidvalidity, last_uid
         FROM ingest.imap_cursors
         WHERE source_id = $1 AND folder = $2",
    )
    .bind(source_id.as_uuid())
    .bind(folder.as_str())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await.map_err(from_sqlx)?;

    row.map(|r| {
        Ok(ImapCursor {
            source_id: r.entity_uuid("source_id")?,
            folder: r.validated("folder")?,
            uidvalidity: r
                .try_get::<Option<i64>, _>("uidvalidity")
                .map_err(from_sqlx)?
                .map(ImapUidValidity::try_from)
                .transpose()
                .map_err(|e| ServiceError::Internal(e.into()))?,
            last_uid: r
                .try_get::<Option<i64>, _>("last_uid")
                .map_err(from_sqlx)?
                .map(ImapUid::try_from)
                .transpose()
                .map_err(|e| ServiceError::Internal(e.into()))?,
        })
    })
    .transpose()
}

fn require_current_source(current: bool) -> Result<(), ServiceError> {
    if current {
        Ok(())
    } else {
        Err(ServiceError::Conflict(
            "Mailbox changed during sync. Reload the source.".into(),
        ))
    }
}

/// Serialize against source edits, including resets that delete all cursors.
/// A worker with a lost advisory lock must still match the previous watermark.
pub async fn advance_imap_cursor(
    pools: &DbPools,
    caller: &Caller,
    source: &SourceRecord,
    folder: &ImapFolder,
    previous: Option<&ImapCursor>,
    uidvalidity: Option<ImapUidValidity>,
    last_uid: Option<ImapUid>,
) -> Result<ImapCursor, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let current = sqlx::query(
        "SELECT 1 FROM ingest.sources WHERE id=$1 AND enabled AND updated_at=$2 FOR UPDATE",
    )
    .bind(source.id.as_uuid())
    .bind(source.updated_at.to_sqlx())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    require_current_source(current.is_some())?;
    let result = if let Some(cursor) = previous {
        sqlx::query(
            "UPDATE ingest.imap_cursors SET uidvalidity=$3,last_uid=$4,updated_at=now()
            WHERE source_id=$1 AND folder=$2
              AND uidvalidity IS NOT DISTINCT FROM $5 AND last_uid IS NOT DISTINCT FROM $6
              AND (uidvalidity IS DISTINCT FROM $3 OR last_uid IS NULL OR last_uid<=$4)",
        )
        .bind(source.id.as_uuid())
        .bind(folder.as_str())
        .bind(uidvalidity.map(i64::from))
        .bind(last_uid.map(i64::from))
        .bind(cursor.uidvalidity.map(i64::from))
        .bind(cursor.last_uid.map(i64::from))
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?
    } else {
        sqlx::query(
            "INSERT INTO ingest.imap_cursors (source_id,folder,uidvalidity,last_uid)
            VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING",
        )
        .bind(source.id.as_uuid())
        .bind(folder.as_str())
        .bind(uidvalidity.map(i64::from))
        .bind(last_uid.map(i64::from))
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?
    };
    require_current_source(result.rows_affected() == 1)?;
    tx.commit().await.map_err(from_sqlx)?;
    Ok(ImapCursor {
        source_id: source.id,
        folder: folder.clone(),
        uidvalidity,
        last_uid,
    })
}
