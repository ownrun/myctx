use std::time::Duration;

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_caller::{Caller, ServiceError};
use myctx_db::db::DbPools;
use myctx_db::tx::UserTx;
use myctx_db::{Keys, RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};
use myctx_plugin_api::{Login, Plugin};
use myctx_types::{PluginKind, PluginName, PluginUuid, SealedValue, UserId};
use serde_json::{Map, Value};
use sqlx::Row;

use super::audit::{AuditEvent, PluginAuditAction, PluginAuditMeta, insert_audit_event_in_tx};
use super::types::{LoginChange, PluginChange, PluginOwner, PluginRecord};
use crate::crypto::LoginBinding;
use crate::error::service_error;
use crate::{Connections, Plugins};

pub const MAX_ERROR_BACKOFF: Duration = Duration::from_secs(21_600);
/// Advisory xact lock namespace salt for per-user plugin quota serialization (`"lcsq"`).
const PLUGIN_QUOTA_LOCK_SALT: i64 = 0x6c63_7371;

fn login(row: &sqlx::postgres::PgRow) -> Result<SealedValue, ServiceError> {
    SealedValue::try_new(row.try_get::<Vec<u8>, _>("login").map_err(from_sqlx)?)
        .map_err(|e| ServiceError::Internal(e.into()))
}

/// Parse a row with every column of `ingest.plugins`.
pub fn parse_plugin_row(
    systems: &Plugins,
    row: &sqlx::postgres::PgRow,
) -> Result<PluginRecord, ServiceError> {
    let owner_user_id: UserId = row.entity_uuid("owner_user_id")?;
    let kind: PluginKind = row.validated("kind")?;
    let settings = systems.read_settings(kind, row.get("config"))?;

    Ok(PluginRecord {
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

macro_rules! plugin_select_sql {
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

/// Row rules limit every query here to the plugins of the caller.
pub async fn list_user_plugins(
    Connections { pools, systems }: &Connections,
    caller: &Caller,
) -> Result<Vec<PluginRecord>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let rows = sqlx::query(plugin_select_sql!(
        "FROM ingest.plugins s ORDER BY s.created_at ASC"
    ))
    .fetch_all(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await.map_err(from_sqlx)?;
    rows.iter()
        .map(|row| parse_plugin_row(systems, row))
        .collect()
}

pub async fn get_user_plugin(
    Connections { pools, systems }: &Connections,
    caller: &Caller,
    plugin_id: PluginUuid,
) -> Result<Option<PluginRecord>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let row = sqlx::query(plugin_select_sql!("FROM ingest.plugins s WHERE s.id = $1"))
        .bind(plugin_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    tx.commit().await.map_err(from_sqlx)?;
    row.as_ref()
        .map(|row| parse_plugin_row(systems, row))
        .transpose()
}

/// An enabled plugin of an enabled person. `due` is false for plugins that only sync on request.
#[derive(Debug, Clone, Copy)]
pub struct SyncTarget {
    pub plugin_id: PluginUuid,
    pub owner_user_id: UserId,
    pub revision: Timestamp,
    pub due: bool,
}

impl SyncTarget {
    /// Whether `plugin`, loaded later, is still the revision that was listed.
    pub fn is_current(&self, plugin: &PluginRecord) -> bool {
        plugin.enabled && plugin.updated_at == self.revision
    }
}

/// Plugins of all people, the longest overdue first.
#[expect(
    clippy::disallowed_methods,
    reason = "the scheduler looks for work before it knows the person"
)]
pub async fn list_plugins_to_sync(pools: &DbPools) -> Result<Vec<SyncTarget>, ServiceError> {
    let rows =
        sqlx::query("SELECT plugin_id, owner_user_id, revision, due FROM ingest.plugins_to_sync()")
            .fetch_all(pools.main_pool())
            .await
            .map_err(from_sqlx)?;
    rows.into_iter()
        .map(|row| {
            Ok(SyncTarget {
                plugin_id: row.entity_uuid("plugin_id")?,
                owner_user_id: row.entity_uuid("owner_user_id")?,
                revision: row.timestamp("revision"),
                due: row.get("due"),
            })
        })
        .collect()
}

macro_rules! plugin_returning_cols {
    () => {
        "id, owner_user_id, name, kind, config, \
         login, \
         enabled, last_sync_at, last_success_at, next_sync_at, \
         last_sync_count, consecutive_errors, last_error, created_at, updated_at"
    };
}

fn map_plugin_name_conflict(name: &PluginName, err: sqlx::Error) -> ServiceError {
    if let sqlx::Error::Database(ref db_err) = err
        && db_err.constraint() == Some("uq_ingest_plugins_owner_name")
    {
        return ServiceError::Conflict(format!(
            "A plugin named {:?} already exists for your account.",
            name.as_str()
        ));
    }
    from_sqlx(err)
}

fn plugin_audit_details(plugin: &PluginRecord) -> Map<String, Value> {
    let mut details = plugin.settings.noted.clone();
    details.extend([
        ("name".to_owned(), plugin.name.as_str().into()),
        ("kind".to_owned(), plugin.kind.as_str().into()),
        (
            "sync_mode".to_owned(),
            plugin.settings.sync_mode.as_str().into(),
        ),
        ("enabled".to_owned(), plugin.enabled.into()),
    ]);
    details
}

pub async fn insert_plugin_audit_in_tx(
    tx: &mut UserTx,
    owner: PluginOwner<'_>,
    plugin_id: PluginUuid,
    action: PluginAuditAction,
    audit_meta: PluginAuditMeta<'_>,
    details: serde_json::Value,
) -> Result<(), ServiceError> {
    insert_audit_event_in_tx(
        tx,
        &AuditEvent {
            owner_user_id: Some(owner.id),
            owner_role: owner.username.as_str(),
            plugin_id: Some(plugin_id),
            action,
            actor: audit_meta.actor,
            auth_key_id: audit_meta.auth_key_id,
            session_jti: audit_meta.session_jti,
            enc_key_id: if matches!(
                action,
                PluginAuditAction::PluginCreated | PluginAuditAction::PluginUpdated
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

/// Encrypt the login for its server and save a new plugin, unless its owner already has
/// `max_plugins_per_user`. One transaction checks the limit, inserts the plugin
/// and records `plugin.created` in `ingest.audit_log`. An advisory
/// lock per owner keeps two new plugins from passing the limit together.
/// Returns the plugin and the name of its account, if its login has one.
pub async fn create_plugin_with_limit(
    Connections { pools, systems }: &Connections,
    caller: &Caller,
    owner: PluginOwner<'_>,
    max_plugins_per_user: usize,
    change: PluginChange,
    audit_meta: PluginAuditMeta<'_>,
) -> Result<(PluginRecord, Option<String>), ServiceError> {
    let PluginChange {
        name,
        kind,
        settings,
        login,
        enabled,
    } = change;
    let LoginChange::New(login) = login else {
        return Err(ServiceError::BadRequest(
            "New plugins require credentials matching the kind of plugin.".into(),
        ));
    };
    let id = PluginUuid::now_v7();
    let system = systems.get(kind)?;
    let login = system.check_login(&login).map_err(service_error)?;
    let account = account_name(system, &login)?;
    let login = LoginBinding::new(id, owner.id, &settings.endpoint).seal(pools.keys(), &login)?;
    let mut tx = pools.begin_write_tx(caller).await?;

    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, $2::bigint))")
        .bind(owner.id.as_uuid())
        .bind(PLUGIN_QUOTA_LOCK_SALT)
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;

    let current_count: i64 = sqlx::query_scalar("SELECT count(*) FROM ingest.plugins")
        .fetch_one(&mut *tx)
        .await
        .map_err(from_sqlx)?;

    if current_count as usize >= max_plugins_per_user {
        return Err(ServiceError::BadRequest(format!(
            "Plugin limit reached (max {max_plugins_per_user} plugins per user)."
        )));
    }

    let sql = concat!(
        "INSERT INTO ingest.plugins (
           id, owner_user_id, name, kind, config, login, enabled
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING ",
        plugin_returning_cols!()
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
        .map_err(|e| map_plugin_name_conflict(&name, e))?;
    let created = parse_plugin_row(systems, &row)?;

    insert_plugin_audit_in_tx(
        &mut tx,
        owner,
        created.id,
        PluginAuditAction::PluginCreated,
        audit_meta,
        plugin_audit_details(&created).into(),
    )
    .await?;

    tx.commit().await.map_err(from_sqlx)?;
    Ok((created, account))
}

pub(crate) fn account_name(
    system: &dyn Plugin,
    login: &Login,
) -> Result<Option<String>, ServiceError> {
    system
        .accounts()
        .map(|accounts| accounts.name(login))
        .transpose()
        .map_err(service_error)
}

/// The saved login for the account that somebody entered. A plugin without accounts keeps it as it is.
fn kept_login(
    system: &dyn Plugin,
    binding: &LoginBinding,
    keys: &Keys,
    saved: &SealedValue,
    account: Option<&str>,
) -> Result<Login, ServiceError> {
    let account = system
        .accounts()
        .map(|accounts| (accounts, account.unwrap_or_default().trim()));
    if account.as_ref().is_some_and(|(_, name)| name.is_empty()) {
        return Err(ServiceError::BadRequest(
            "Username must not be empty.".to_string(),
        ));
    }
    let login = binding
        .open(keys, saved)
        .and_then(|login| system.check_login(&login).map_err(service_error))
        .map_err(|err| {
            tracing::warn!(plugin_id = %binding.place().plugin, error = ?err, "failed to open the saved login");
            ServiceError::BadRequest(system.wording().login_lost.to_string())
        })?;
    match account {
        Some((accounts, name)) => accounts.rename(&login, name).map_err(service_error),
        None => Ok(login),
    }
}

/// Atomically lock the plugin row (`FOR UPDATE`), verify endpoint-swap credential rules against the
/// locked state, encrypt a new login, update the
/// row, forget the places of the sync if the server or the login changed, and record `plugin.updated` in
/// `ingest.audit_log`.
/// Preserve the locked row's sync mode when the caller omitted it.
pub async fn update_plugin_tx(
    Connections { pools, systems }: &Connections,
    caller: &Caller,
    owner: PluginOwner<'_>,
    plugin_id: PluginUuid,
    change: PluginChange,
    audit_meta: PluginAuditMeta<'_>,
    preserve_existing_sync_mode: bool,
) -> Result<Option<(PluginRecord, Option<String>)>, ServiceError> {
    let PluginChange {
        name,
        kind,
        mut settings,
        login: login_change,
        enabled,
    } = change;
    let mut tx = pools.begin_write_tx(caller).await?;
    let existing = sqlx::query(
        "SELECT owner_user_id, kind, config, login
         FROM ingest.plugins
         WHERE id = $1
         FOR UPDATE",
    )
    .bind(plugin_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;

    let Some(existing_row) = existing else {
        return Ok(None);
    };

    let owner_user_id: UserId = existing_row.entity_uuid("owner_user_id")?;
    let existing_kind: PluginKind = existing_row.validated("kind")?;
    if existing_kind != kind {
        return Err(ServiceError::BadRequest(
            "Cannot change the kind of a plugin.".to_string(),
        ));
    }

    let system = systems.get(kind)?;
    let existing_login = login(&existing_row)?;
    let previous = match system.read_settings(existing_row.get("config")) {
        Ok(previous) => Some(previous),
        Err(error) => {
            tracing::warn!(%plugin_id, %error, "replacing settings that cannot be read");
            None
        }
    };
    if preserve_existing_sync_mode && let Some(previous) = &previous {
        settings.set_sync_mode(previous.sync_mode);
    }
    let endpoint_changed = previous.is_none_or(|previous| previous.endpoint != settings.endpoint);

    let binding = LoginBinding::new(plugin_id, owner_user_id, &settings.endpoint);
    let login_changed = matches!(login_change, LoginChange::New(_));
    let new_login = match login_change {
        LoginChange::New(login) => system.check_login(&login).map_err(service_error)?,
        // Otherwise a new address could send the saved login to somebody else.
        LoginChange::Keep { .. } if endpoint_changed => {
            return Err(ServiceError::BadRequest(
                system.wording().login_for_other_server.to_string(),
            ));
        }
        LoginChange::Keep { account } => kept_login(
            system,
            &binding,
            pools.keys(),
            &existing_login,
            account.as_deref(),
        )?,
    };
    let account = account_name(system, &new_login)?;
    // The same login always encrypts to the same value.
    let sealed_login = binding.seal(pools.keys(), &new_login)?;
    let forget_places =
        system.finds_new().is_some() && (endpoint_changed || sealed_login != existing_login);

    let row = sqlx::query(concat!(
        "UPDATE ingest.plugins
         SET name = $2, config = $3,
             login = $4,
             enabled = $5, last_error = NULL, consecutive_errors = 0,
             next_sync_at = NULL, updated_at = now()
         WHERE id = $1
         RETURNING ",
        plugin_returning_cols!()
    ))
    .bind(plugin_id.as_uuid())
    .bind(name.as_str())
    .bind(&settings.saved)
    .bind(sealed_login.as_bytes())
    .bind(enabled)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| map_plugin_name_conflict(&name, e))?;

    let Some(updated_row) = row else {
        return Ok(None);
    };
    let updated = parse_plugin_row(systems, &updated_row)?;

    if forget_places {
        sqlx::query("DELETE FROM ingest.sync_places WHERE plugin_id = $1")
            .bind(plugin_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(from_sqlx)?;
    }

    let mut details = plugin_audit_details(&updated);
    details.extend([
        (
            system.wording().login_changed_field.to_owned(),
            login_changed.into(),
        ),
        ("endpoint_changed".to_owned(), endpoint_changed.into()),
    ]);
    insert_plugin_audit_in_tx(
        &mut tx,
        owner,
        updated.id,
        PluginAuditAction::PluginUpdated,
        audit_meta,
        details.into(),
    )
    .await?;

    tx.commit().await.map_err(from_sqlx)?;
    Ok(Some((updated, account)))
}

pub async fn toggle_plugin_enabled_with_audit(
    Connections { pools, .. }: &Connections,
    caller: &Caller,
    owner: PluginOwner<'_>,
    plugin_id: PluginUuid,
    audit_meta: PluginAuditMeta<'_>,
) -> Result<Option<bool>, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let enabled: Option<bool> = sqlx::query_scalar(
        "UPDATE ingest.plugins
         SET enabled = NOT enabled,
             next_sync_at = CASE WHEN NOT enabled THEN NULL ELSE next_sync_at END,
             updated_at = now()
         WHERE id = $1
         RETURNING enabled",
    )
    .bind(plugin_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;

    let Some(new_enabled) = enabled else {
        return Ok(None);
    };

    insert_plugin_audit_in_tx(
        &mut tx,
        owner,
        plugin_id,
        PluginAuditAction::PluginToggled,
        audit_meta,
        serde_json::json!({ "enabled": new_enabled }),
    )
    .await?;

    tx.commit().await.map_err(from_sqlx)?;
    Ok(Some(new_enabled))
}

pub async fn delete_plugin_with_audit(
    Connections { pools, .. }: &Connections,
    caller: &Caller,
    owner: PluginOwner<'_>,
    plugin_id: PluginUuid,
    audit_meta: PluginAuditMeta<'_>,
) -> Result<bool, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let res = sqlx::query("DELETE FROM ingest.plugins WHERE id = $1")
        .bind(plugin_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;

    if res.rows_affected() == 0 {
        return Ok(false);
    }

    insert_plugin_audit_in_tx(
        &mut tx,
        owner,
        plugin_id,
        PluginAuditAction::PluginDeleted,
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
    plugin: &PluginRecord,
    imported_count: u32,
) -> Result<(), ServiceError> {
    let interval_secs = plugin
        .settings
        .sync_every
        .clamp(Duration::from_secs(60), Duration::from_secs(86_400))
        .as_secs() as f64;
    let mut tx = pools.begin_write_tx(caller).await?;
    let updated = sqlx::query(
        "UPDATE ingest.plugins
         SET last_sync_at = now(),
             last_success_at = now(),
             next_sync_at = now() + make_interval(secs => $3),
             last_sync_count = $2,
             consecutive_errors = 0,
             last_error = NULL,
             updated_at = now()
         WHERE id = $1 AND enabled AND updated_at=$4",
    )
    .bind(plugin.id.as_uuid())
    .bind(i32::try_from(imported_count).unwrap_or(i32::MAX))
    .bind(interval_secs)
    .bind(plugin.updated_at.to_sqlx())
    .execute(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await.map_err(from_sqlx)?;
    require_current_plugin(updated.rows_affected() == 1)
}

pub async fn record_sync_error(
    pools: &DbPools,
    caller: &Caller,
    plugin: &PluginRecord,
    error_message: &str,
) -> Result<(), ServiceError> {
    let bounded: String = error_message.chars().take(500).collect();
    let backoff_secs = compute_error_backoff(plugin.settings.sync_every, plugin.consecutive_errors)
        .as_secs() as f64;
    let mut tx = pools.begin_write_tx(caller).await?;
    let updated = sqlx::query(
        "UPDATE ingest.plugins
         SET last_sync_at = now(),
             next_sync_at = now() + make_interval(secs => $3),
             consecutive_errors = LEAST(32767, consecutive_errors + 1)::smallint,
             last_error = $2,
             updated_at = now()
         WHERE id = $1 AND enabled AND updated_at=$4",
    )
    .bind(plugin.id.as_uuid())
    .bind(bounded)
    .bind(backoff_secs)
    .bind(plugin.updated_at.to_sqlx())
    .execute(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await.map_err(from_sqlx)?;
    require_current_plugin(updated.rows_affected() == 1)
}

pub(super) fn require_current_plugin(current: bool) -> Result<(), ServiceError> {
    if current {
        Ok(())
    } else {
        Err(ServiceError::Conflict(
            "Mailbox changed during sync. Reload the plugin.".into(),
        ))
    }
}
