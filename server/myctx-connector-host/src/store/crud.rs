use myctx_caller::{Caller, ServiceError};
use myctx_connector_api::{Connector, Login};
use myctx_database::connected_accounts::audit::{
    ConnectedAccountAuditAction, ConnectedAccountAuditMeta, ConnectedAccountOwner,
    insert_connected_account_audit_in_tx,
};
use myctx_database::records::texts::RowSealed as _;
use myctx_database::{RowEntityUuid, RowTimestamp, RowValidated, answer_for_constraint, from_sqlx};
use myctx_sealing::Keys;
use myctx_sealing::SealedValue;
use myctx_types::{
    AccountAccess, ConnectedAccountName, ConnectedAccountUuid, ConnectorKind, UserId,
};
use serde_json::{Map, Value};
use sqlx::Row;

use crate::crypto::LoginBinding;
use crate::error::service_error;
use crate::store::types::{ConnectedAccountChange, ConnectedAccountRecord, LoginChange};
use crate::{Connections, Connectors};

/// For the ID of a person, so that two new connected accounts cannot both be the last one that is allowed.
const CONNECTED_ACCOUNT_QUOTA_LOCK: i64 = 0x6c63_7371;

/// Parse a row with every column of `ingest.connected_accounts`.
pub fn parse_connected_account_row(
    systems: &Connectors,
    row: &sqlx::postgres::PgRow,
) -> Result<ConnectedAccountRecord, ServiceError> {
    let owner_user_id: UserId = row.entity_uuid("owner_user_id")?;
    let kind: ConnectorKind = row.validated("kind")?;
    let settings = systems.read_settings(kind, row.get("config"))?;

    Ok(ConnectedAccountRecord {
        id: row.entity_uuid("id")?,
        owner_user_id,
        name: row.validated("name")?,
        kind,
        settings,
        login: row.sealed("login")?,
        enabled: row.get("enabled"),
        assistant_access: row.validated("assistant_access")?,
        changes_explained: row.opt_timestamp("changes_explained_at").is_some(),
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

/// What [`parse_connected_account_row`] reads.
macro_rules! account_columns {
    () => {
        "id, owner_user_id, name, kind, config, \
         login, \
         enabled, assistant_access, changes_explained_at, last_sync_at, last_success_at, next_sync_at, \
         last_sync_count, consecutive_errors, last_error, created_at, updated_at"
    };
}

/// Row rules limit every query here to the connected accounts of the caller.
pub async fn list_user_connected_accounts(
    Connections { pools, systems, .. }: &Connections,
    caller: &Caller,
) -> Result<Vec<ConnectedAccountRecord>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let rows = sqlx::query(concat!(
        "SELECT ",
        account_columns!(),
        " FROM ingest.connected_accounts ORDER BY created_at ASC"
    ))
    .fetch_all(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    rows.iter()
        .map(|row| parse_connected_account_row(systems, row))
        .collect()
}

pub async fn get_user_connected_account(
    Connections { pools, systems, .. }: &Connections,
    caller: &Caller,
    connected_account_id: ConnectedAccountUuid,
) -> Result<Option<ConnectedAccountRecord>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let row = sqlx::query(concat!(
        "SELECT ",
        account_columns!(),
        " FROM ingest.connected_accounts WHERE id = $1"
    ))
    .bind(connected_account_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    row.as_ref()
        .map(|row| parse_connected_account_row(systems, row))
        .transpose()
}

/// The answer to a change that gives two connected accounts of a person the same name.
fn name_taken(name: &ConnectedAccountName) -> impl FnOnce(sqlx::Error) -> ServiceError {
    let answer = ServiceError::Conflict(format!(
        "A connected account named {:?} already exists for your account.",
        name.as_str()
    ));
    answer_for_constraint("uq_ingest_connected_accounts_owner_name", answer)
}

fn connected_account_audit_details(
    connected_account: &ConnectedAccountRecord,
) -> Map<String, Value> {
    let mut details = connected_account.settings.noted.clone();
    details.extend([
        ("name".to_owned(), connected_account.name.as_str().into()),
        ("kind".to_owned(), connected_account.kind.as_str().into()),
        (
            "sync_mode".to_owned(),
            connected_account.settings.sync_mode.as_str().into(),
        ),
        ("enabled".to_owned(), connected_account.enabled.into()),
        (
            "assistant_access".to_owned(),
            connected_account.assistant_access.as_str().into(),
        ),
    ]);
    details
}

/// Encrypt the login for its server and save a new connected account, unless its owner already has
/// `max_connected_accounts_per_user`. One transaction checks the limit, inserts the connected account
/// and records `connected_account.created` in `ingest.audit_log`. An advisory
/// lock per owner keeps two new connected accounts from passing the limit together.
/// Returns the connected account and its username, if its login has one.
pub async fn create_connected_account_with_limit(
    Connections {
        pools,
        keys,
        systems,
    }: &Connections,
    caller: &Caller,
    owner: ConnectedAccountOwner<'_>,
    max_connected_accounts_per_user: usize,
    change: ConnectedAccountChange,
    audit_meta: ConnectedAccountAuditMeta<'_>,
) -> Result<(ConnectedAccountRecord, Option<String>), ServiceError> {
    let ConnectedAccountChange {
        name,
        kind,
        settings,
        login,
        enabled,
        assistant_access,
    } = change;
    let LoginChange::New(login) = login else {
        return Err(ServiceError::Invalid(
            "New connected accounts require credentials matching the kind of connected account."
                .into(),
        ));
    };
    let id = ConnectedAccountUuid::now_v7();
    let system = systems.get(kind)?;
    let login = system.check_login(&login).map_err(service_error)?;
    let username = username_of(system, &login)?;
    let login = LoginBinding::new(id, owner.id, &settings.endpoint).seal(keys, &login)?;
    let mut tx = pools.begin_write_tx(caller).await?;

    tx.lock(
        &owner.id.as_uuid().to_string(),
        CONNECTED_ACCOUNT_QUOTA_LOCK,
    )
    .await?;

    let current_count: i64 = sqlx::query_scalar("SELECT count(*) FROM ingest.connected_accounts")
        .fetch_one(&mut *tx)
        .await
        .map_err(from_sqlx)?;

    if current_count as usize >= max_connected_accounts_per_user {
        return Err(ServiceError::Invalid(format!(
            "Connected account limit reached (max {max_connected_accounts_per_user} connected accounts per user)."
        )));
    }

    let sql = concat!(
        "INSERT INTO ingest.connected_accounts (
           id, owner_user_id, name, kind, config, login, enabled, assistant_access
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         RETURNING ",
        account_columns!()
    );
    let row = sqlx::query(sql)
        .bind(id.as_uuid())
        .bind(owner.id.as_uuid())
        .bind(name.as_str())
        .bind(kind.as_str())
        .bind(&settings.saved)
        .bind(login.as_bytes())
        .bind(enabled)
        .bind(
            assistant_access
                .unwrap_or_else(|| AccountAccess::default_of(kind))
                .as_str(),
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(name_taken(&name))?;
    let created = parse_connected_account_row(systems, &row)?;

    insert_connected_account_audit_in_tx(
        &mut tx,
        owner,
        created.id,
        ConnectedAccountAuditAction::ConnectedAccountCreated,
        audit_meta,
        connected_account_audit_details(&created).into(),
    )
    .await?;

    tx.commit().await?;
    Ok((created, username))
}

pub(crate) fn username_of(
    system: &dyn Connector,
    login: &Login,
) -> Result<Option<String>, ServiceError> {
    system
        .usernames()
        .map(|usernames| usernames.name(login))
        .transpose()
        .map_err(service_error)
}

/// The saved login with the username that somebody entered. A login without a username stays as it is.
fn kept_login(
    system: &dyn Connector,
    binding: &LoginBinding,
    keys: &Keys,
    saved: &SealedValue,
    username: Option<&str>,
) -> Result<Login, ServiceError> {
    let username = system
        .usernames()
        .map(|usernames| (usernames, username.unwrap_or_default().trim()));
    if username.as_ref().is_some_and(|(_, name)| name.is_empty()) {
        return Err(ServiceError::Invalid(
            "Username must not be empty.".to_string(),
        ));
    }
    let login = binding
        .open(keys, saved)
        .and_then(|login| system.check_login(&login).map_err(service_error))
        .map_err(|err| {
            tracing::warn!(connected_account_id = %binding.place().connected_account, error = ?err, "failed to open the saved login");
            ServiceError::Invalid(system.wording().login_lost.to_string())
        })?;
    match username {
        Some((usernames, name)) => usernames.rename(&login, name).map_err(service_error),
        None => Ok(login),
    }
}

/// Atomically lock the connected account row (`FOR UPDATE`), verify endpoint-swap credential rules against the
/// locked state, encrypt a new login, update the
/// row, forget the places of the sync if the server or the login changed, and record `connected_account.updated` in
/// `ingest.audit_log`.
pub async fn update_connected_account_tx(
    Connections {
        pools,
        keys,
        systems,
    }: &Connections,
    caller: &Caller,
    owner: ConnectedAccountOwner<'_>,
    connected_account_id: ConnectedAccountUuid,
    change: ConnectedAccountChange,
    audit_meta: ConnectedAccountAuditMeta<'_>,
) -> Result<Option<(ConnectedAccountRecord, Option<String>)>, ServiceError> {
    let ConnectedAccountChange {
        name,
        kind,
        settings,
        login: login_change,
        enabled,
        assistant_access,
    } = change;
    if assistant_access.is_some() {
        return Err(ServiceError::Invalid(
            "What assistants may do with a saved connected account has a request of its own."
                .into(),
        ));
    }
    let mut tx = pools.begin_write_tx(caller).await?;
    let existing = sqlx::query(
        "SELECT owner_user_id, kind, config, login
         FROM ingest.connected_accounts
         WHERE id = $1
         FOR UPDATE",
    )
    .bind(connected_account_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;

    let Some(existing_row) = existing else {
        return Ok(None);
    };

    let owner_user_id: UserId = existing_row.entity_uuid("owner_user_id")?;
    let existing_kind: ConnectorKind = existing_row.validated("kind")?;
    if existing_kind != kind {
        return Err(ServiceError::Invalid(
            "Cannot change the kind of a connected account.".to_string(),
        ));
    }

    let system = systems.get(kind)?;
    let existing_login = existing_row.sealed("login")?;
    let previous = match system.read_settings(existing_row.get("config")) {
        Ok(previous) => Some(previous),
        Err(error) => {
            tracing::warn!(%connected_account_id, %error, "replacing settings that cannot be read");
            None
        }
    };
    let endpoint_changed = previous.is_none_or(|previous| previous.endpoint != settings.endpoint);

    let binding = LoginBinding::new(connected_account_id, owner_user_id, &settings.endpoint);
    let login_changed = matches!(login_change, LoginChange::New(_));
    let new_login = match login_change {
        LoginChange::New(login) => system.check_login(&login).map_err(service_error)?,
        // Otherwise a new address could send the saved login to somebody else.
        LoginChange::Keep { .. } if endpoint_changed => {
            return Err(ServiceError::Invalid(
                system.wording().login_for_other_server.to_string(),
            ));
        }
        LoginChange::Keep { username } => {
            kept_login(system, &binding, keys, &existing_login, username.as_deref())?
        }
    };
    let username = username_of(system, &new_login)?;
    // The same login always encrypts to the same value.
    let sealed_login = binding.seal(keys, &new_login)?;
    let forget_places =
        system.finds_new().is_some() && (endpoint_changed || sealed_login != existing_login);

    let row = sqlx::query(concat!(
        "UPDATE ingest.connected_accounts
         SET name = $2, config = $3,
             login = $4,
             enabled = $5, last_error = NULL, consecutive_errors = 0,
             next_sync_at = NULL, updated_at = now()
         WHERE id = $1
         RETURNING ",
        account_columns!()
    ))
    .bind(connected_account_id.as_uuid())
    .bind(name.as_str())
    .bind(&settings.saved)
    .bind(sealed_login.as_bytes())
    .bind(enabled)
    .fetch_optional(&mut *tx)
    .await
    .map_err(name_taken(&name))?;

    let Some(updated_row) = row else {
        return Ok(None);
    };
    let updated = parse_connected_account_row(systems, &updated_row)?;

    if forget_places {
        sqlx::query("DELETE FROM ingest.sync_places WHERE connected_account_id = $1")
            .bind(connected_account_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(from_sqlx)?;
    }

    let mut details = connected_account_audit_details(&updated);
    details.extend([
        (
            system.wording().login_changed_field.to_owned(),
            login_changed.into(),
        ),
        ("endpoint_changed".to_owned(), endpoint_changed.into()),
    ]);
    insert_connected_account_audit_in_tx(
        &mut tx,
        owner,
        updated.id,
        ConnectedAccountAuditAction::ConnectedAccountUpdated,
        audit_meta,
        details.into(),
    )
    .await?;

    tx.commit().await?;
    Ok(Some((updated, username)))
}

pub async fn toggle_connected_account_enabled_with_audit(
    Connections { pools, .. }: &Connections,
    caller: &Caller,
    owner: ConnectedAccountOwner<'_>,
    connected_account_id: ConnectedAccountUuid,
    audit_meta: ConnectedAccountAuditMeta<'_>,
) -> Result<Option<bool>, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let enabled: Option<bool> = sqlx::query_scalar(
        "UPDATE ingest.connected_accounts
         SET enabled = NOT enabled,
             next_sync_at = CASE WHEN NOT enabled THEN NULL ELSE next_sync_at END,
             updated_at = now()
         WHERE id = $1
         RETURNING enabled",
    )
    .bind(connected_account_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;

    let Some(new_enabled) = enabled else {
        return Ok(None);
    };

    insert_connected_account_audit_in_tx(
        &mut tx,
        owner,
        connected_account_id,
        ConnectedAccountAuditAction::ConnectedAccountToggled,
        audit_meta,
        serde_json::json!({ "enabled": new_enabled }),
    )
    .await?;

    tx.commit().await?;
    Ok(Some(new_enabled))
}

pub async fn delete_connected_account_with_audit(
    Connections { pools, .. }: &Connections,
    caller: &Caller,
    owner: ConnectedAccountOwner<'_>,
    connected_account_id: ConnectedAccountUuid,
    audit_meta: ConnectedAccountAuditMeta<'_>,
) -> Result<bool, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let res = sqlx::query("DELETE FROM ingest.connected_accounts WHERE id = $1")
        .bind(connected_account_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;

    if res.rows_affected() == 0 {
        return Ok(false);
    }

    insert_connected_account_audit_in_tx(
        &mut tx,
        owner,
        connected_account_id,
        ConnectedAccountAuditAction::ConnectedAccountDeleted,
        audit_meta,
        serde_json::json!({}),
    )
    .await?;

    tx.commit().await?;
    Ok(true)
}
