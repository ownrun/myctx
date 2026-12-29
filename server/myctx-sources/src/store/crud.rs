use std::time::Duration;

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_caller::{Caller, ServiceError};
use myctx_db::db::DbPools;
use myctx_db::tx::UserTx;
use myctx_db::{Keys, RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};
use myctx_plugin_api::{Login, Plugin};
use myctx_types::{SealedValue, SourceKind, SourceName, SourceUuid, UserId};
use serde_json::{Map, Value};
use sqlx::Row;

use super::audit::{AuditEvent, SourceAuditAction, SourceAuditMeta, insert_audit_event_in_tx};
use super::types::{LoginChange, SourceChange, SourceOwner, SourceRecord};
use crate::crypto::LoginBinding;
use crate::error::service_error;
use crate::{Connections, Plugins};

pub const MAX_ERROR_BACKOFF: Duration = Duration::from_secs(21_600);
/// Advisory xact lock namespace salt for per-user source quota serialization (`"lcsq"`).
const SOURCE_QUOTA_LOCK_SALT: i64 = 0x6c63_7371;

fn login(row: &sqlx::postgres::PgRow) -> Result<SealedValue, ServiceError> {
    SealedValue::try_new(row.try_get::<Vec<u8>, _>("login").map_err(from_sqlx)?)
        .map_err(|e| ServiceError::Internal(e.into()))
}

/// Parse a row with every column of `ingest.sources`.
pub fn parse_source_row(
    plugins: &Plugins,
    row: &sqlx::postgres::PgRow,
) -> Result<SourceRecord, ServiceError> {
    let owner_user_id: UserId = row.entity_uuid("owner_user_id")?;
    let kind: SourceKind = row.validated("kind")?;
    let settings = plugins.read_settings(kind, row.get("config"))?;

    Ok(SourceRecord {
        id: row.entity_uuid("id")?,
        owner_user_id,
        name: row.validated("name")?,
        kind,
        settings,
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
    Connections { pools, plugins }: &Connections,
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
    rows.iter()
        .map(|row| parse_source_row(plugins, row))
        .collect()
}

pub async fn get_user_source(
    Connections { pools, plugins }: &Connections,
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
    row.as_ref()
        .map(|row| parse_source_row(plugins, row))
        .transpose()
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

fn source_audit_details(source: &SourceRecord) -> Map<String, Value> {
    let mut details = source.settings.noted.clone();
    details.extend([
        ("name".to_owned(), source.name.as_str().into()),
        ("kind".to_owned(), source.kind.as_str().into()),
        (
            "sync_mode".to_owned(),
            source.settings.sync_mode.as_str().into(),
        ),
        ("enabled".to_owned(), source.enabled.into()),
    ]);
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
/// Returns the source and the name of its account, if its login has one.
pub async fn create_source_with_limit(
    Connections { pools, plugins }: &Connections,
    caller: &Caller,
    owner: SourceOwner<'_>,
    max_sources_per_user: usize,
    change: SourceChange,
    audit_meta: SourceAuditMeta<'_>,
) -> Result<(SourceRecord, Option<String>), ServiceError> {
    let SourceChange {
        name,
        kind,
        settings,
        login,
        enabled,
    } = change;
    let LoginChange::New(login) = login else {
        return Err(ServiceError::BadRequest(
            "New sources require credentials matching the connector kind.".into(),
        ));
    };
    let id = SourceUuid::now_v7();
    let plugin = plugins.get(kind)?;
    let login = plugin.check_login(&login).map_err(service_error)?;
    let account = account_name(plugin, &login)?;
    let login = LoginBinding::new(id, owner.id, &settings.endpoint).seal(pools.keys(), &login)?;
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
        .bind(kind.as_str())
        .bind(&settings.saved)
        .bind(login.as_bytes())
        .bind(enabled)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_source_name_conflict(&name, e))?;
    let created = parse_source_row(plugins, &row)?;

    insert_source_audit_in_tx(
        &mut tx,
        owner,
        created.id,
        SourceAuditAction::SourceCreated,
        audit_meta,
        source_audit_details(&created).into(),
    )
    .await?;

    tx.commit().await.map_err(from_sqlx)?;
    Ok((created, account))
}

pub(crate) fn account_name(
    plugin: &dyn Plugin,
    login: &Login,
) -> Result<Option<String>, ServiceError> {
    plugin
        .accounts()
        .map(|accounts| accounts.name(login))
        .transpose()
        .map_err(service_error)
}

/// The saved login for the account that somebody entered. A plugin without accounts keeps it as it is.
fn kept_login(
    plugin: &dyn Plugin,
    binding: &LoginBinding,
    keys: &Keys,
    saved: &SealedValue,
    account: Option<&str>,
) -> Result<Login, ServiceError> {
    let account = plugin
        .accounts()
        .map(|accounts| (accounts, account.unwrap_or_default().trim()));
    if account.as_ref().is_some_and(|(_, name)| name.is_empty()) {
        return Err(ServiceError::BadRequest(
            "Username must not be empty.".to_string(),
        ));
    }
    let login = binding
        .open(keys, saved)
        .and_then(|login| plugin.check_login(&login).map_err(service_error))
        .map_err(|err| {
            tracing::warn!(source_id = %binding.place().source, error = ?err, "failed to open the saved login");
            ServiceError::BadRequest(plugin.wording().login_lost.to_string())
        })?;
    match account {
        Some((accounts, name)) => accounts.rename(&login, name).map_err(service_error),
        None => Ok(login),
    }
}

/// Atomically lock the source row (`FOR UPDATE`), verify endpoint-swap credential rules against the
/// locked state, encrypt a new login, update the
/// row, forget the places of the sync if the server or the login changed, and record `source.updated` in
/// `ingest.audit_log`.
/// Preserve the locked row's sync mode when the caller omitted it.
pub async fn update_source_tx(
    Connections { pools, plugins }: &Connections,
    caller: &Caller,
    owner: SourceOwner<'_>,
    source_id: SourceUuid,
    change: SourceChange,
    audit_meta: SourceAuditMeta<'_>,
    preserve_existing_sync_mode: bool,
) -> Result<Option<(SourceRecord, Option<String>)>, ServiceError> {
    let SourceChange {
        name,
        kind,
        mut settings,
        login: login_change,
        enabled,
    } = change;
    let mut tx = pools.begin_write_tx(caller).await?;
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
    if existing_kind != kind {
        return Err(ServiceError::BadRequest(
            "Cannot change a source's connector kind.".to_string(),
        ));
    }

    let plugin = plugins.get(kind)?;
    let existing_login = login(&existing_row)?;
    let previous = match plugin.read_settings(existing_row.get("config")) {
        Ok(previous) => Some(previous),
        Err(error) => {
            tracing::warn!(%source_id, %error, "replacing settings that cannot be read");
            None
        }
    };
    if preserve_existing_sync_mode && let Some(previous) = &previous {
        settings.set_sync_mode(previous.sync_mode);
    }
    let endpoint_changed = previous.is_none_or(|previous| previous.endpoint != settings.endpoint);

    let binding = LoginBinding::new(source_id, owner_user_id, &settings.endpoint);
    let login_changed = matches!(login_change, LoginChange::New(_));
    let new_login = match login_change {
        LoginChange::New(login) => plugin.check_login(&login).map_err(service_error)?,
        // Otherwise a new address could send the saved login to somebody else.
        LoginChange::Keep { .. } if endpoint_changed => {
            return Err(ServiceError::BadRequest(
                plugin.wording().login_for_other_server.to_string(),
            ));
        }
        LoginChange::Keep { account } => kept_login(
            plugin,
            &binding,
            pools.keys(),
            &existing_login,
            account.as_deref(),
        )?,
    };
    let account = account_name(plugin, &new_login)?;
    // The same login always encrypts to the same value.
    let sealed_login = binding.seal(pools.keys(), &new_login)?;
    let forget_places =
        plugin.finds_new().is_some() && (endpoint_changed || sealed_login != existing_login);

    let row = sqlx::query(concat!(
        "UPDATE ingest.sources
         SET name = $2, config = $3,
             login = $4,
             enabled = $5, last_error = NULL, consecutive_errors = 0,
             next_sync_at = NULL, updated_at = now()
         WHERE id = $1
         RETURNING ",
        source_returning_cols!()
    ))
    .bind(source_id.as_uuid())
    .bind(name.as_str())
    .bind(&settings.saved)
    .bind(sealed_login.as_bytes())
    .bind(enabled)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| map_source_name_conflict(&name, e))?;

    let Some(updated_row) = row else {
        return Ok(None);
    };
    let updated = parse_source_row(plugins, &updated_row)?;

    if forget_places {
        sqlx::query("DELETE FROM ingest.sync_places WHERE source_id = $1")
            .bind(source_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(from_sqlx)?;
    }

    let mut details = source_audit_details(&updated);
    details.extend([
        (
            plugin.wording().login_changed_field.to_owned(),
            login_changed.into(),
        ),
        ("endpoint_changed".to_owned(), endpoint_changed.into()),
    ]);
    insert_source_audit_in_tx(
        &mut tx,
        owner,
        updated.id,
        SourceAuditAction::SourceUpdated,
        audit_meta,
        details.into(),
    )
    .await?;

    tx.commit().await.map_err(from_sqlx)?;
    Ok(Some((updated, account)))
}

pub async fn toggle_source_enabled_with_audit(
    Connections { pools, .. }: &Connections,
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
    Connections { pools, .. }: &Connections,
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
        .settings
        .sync_every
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
    let backoff_secs = compute_error_backoff(source.settings.sync_every, source.consecutive_errors)
        .as_secs() as f64;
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

pub(super) fn require_current_source(current: bool) -> Result<(), ServiceError> {
    if current {
        Ok(())
    } else {
        Err(ServiceError::Conflict(
            "Mailbox changed during sync. Reload the source.".into(),
        ))
    }
}
