//! The accounts themselves, with their settings and logins. Nothing here reads settings or logins, which only connectors
//! can.

use myctx_sealing::Keys;
use myctx_secret::SecretBytes;
use myctx_types::{
    AccountAccess, ConnectedAccountName, ConnectedAccountUuid, ConnectorKind, UserId,
};
use serde_json::{Map, Value};
use sqlx::Row;

use crate::connected_accounts::audit::{
    ConnectedAccountAuditAction, ConnectedAccountAuditMeta, ConnectedAccountOwner,
    insert_connected_account_audit_in_tx,
};
use crate::connected_accounts::logins::LoginBinding;
use crate::connected_accounts::record::{
    AccountFields, ChangedConnectedAccount, CheckedSettings, ConnectedAccountRecord, DecidedLogin,
    LockedAccount, NewConnectedAccount,
};
use crate::db::DbPools;
use crate::records::texts::RowSealed as _;
use crate::{
    Caller, Database, RowEntityUuid, RowTimestamp, RowValidated, ServiceError,
    answer_for_constraint, from_sqlx,
};

/// For the ID of a person, so that two new connected accounts cannot both be the last one that is allowed.
const CONNECTED_ACCOUNT_QUOTA_LOCK: i64 = 0x6c63_7371;

/// Parse a row with every column of `ingest.connected_accounts`.
pub fn parse_connected_account_row(
    row: &sqlx::postgres::PgRow,
) -> Result<ConnectedAccountRecord<Value>, ServiceError> {
    let kind = row.validated("kind")?;
    let current = row.opt_timestamp("account_changes_explained_at").is_some();
    Ok(ConnectedAccountRecord {
        id: row.entity_uuid("id")?,
        owner_user_id: row.entity_uuid("owner_user_id")?,
        name: row.validated("name")?,
        kind,
        settings: row.get("config"),
        login: row.sealed("login")?.into(),
        enabled: row.get("enabled"),
        assistant_access: row.validated("assistant_access")?,
        changes_explained: match kind {
            ConnectorKind::Imap => current && row.opt_timestamp("changes_explained_at").is_some(),
            ConnectorKind::Paperless => current,
            ConnectorKind::Bitwarden => true,
        },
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
         enabled, assistant_access, changes_explained_at, account_changes_explained_at, last_sync_at, last_success_at, next_sync_at, \
         last_sync_count, consecutive_errors, last_error, created_at, updated_at"
    };
}

/// Row rules limit every query here to the connected accounts of the caller.
pub async fn list_user_connected_accounts(
    Database { pools, .. }: &Database,
    caller: &Caller,
) -> Result<Vec<ConnectedAccountRecord<Value>>, ServiceError> {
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
    rows.iter().map(parse_connected_account_row).collect()
}

pub async fn get_user_connected_account(
    Database { pools, .. }: &Database,
    caller: &Caller,
    connected_account_id: ConnectedAccountUuid,
) -> Result<Option<ConnectedAccountRecord<Value>>, ServiceError> {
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
    row.as_ref().map(parse_connected_account_row).transpose()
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
    connected_account: &ConnectedAccountRecord<Value>,
    settings: CheckedSettings<'_>,
) -> Map<String, Value> {
    let mut details = settings.noted.clone();
    details.extend([
        ("name".to_owned(), connected_account.name.as_str().into()),
        ("kind".to_owned(), connected_account.kind.as_str().into()),
        ("sync_mode".to_owned(), settings.sync_mode.as_str().into()),
        ("enabled".to_owned(), connected_account.enabled.into()),
        (
            "assistant_access".to_owned(),
            connected_account.assistant_access.as_str().into(),
        ),
    ]);
    details
}

/// A connector has checked the settings and the login, and the settings name the server that gets the login.
///
/// Encrypt the login for its server and save a new connected account, unless its owner already has
/// `max_connected_accounts_per_user`. One transaction checks the limit, inserts the connected account
/// and records `connected_account.created` in `ingest.audit_log`. An advisory
/// lock per owner keeps two new connected accounts from passing the limit together.
pub async fn create_connected_account(
    pools: &DbPools,
    keys: &Keys,
    caller: &Caller,
    owner: ConnectedAccountOwner<'_>,
    new: NewConnectedAccount<'_>,
    login: &SecretBytes,
    audit_meta: ConnectedAccountAuditMeta<'_>,
) -> Result<ConnectedAccountRecord<Value>, ServiceError> {
    let NewConnectedAccount {
        fields:
            AccountFields {
                name,
                kind,
                settings,
                enabled,
            },
        max_connected_accounts_per_user,
        assistant_access,
    } = new;
    let id = ConnectedAccountUuid::now_v7();
    let login = LoginBinding::new(id, owner.id, settings.endpoint).seal(keys, login)?;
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
        .bind(settings.saved)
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
    let created = parse_connected_account_row(&row)?;

    insert_connected_account_audit_in_tx(
        &mut tx,
        owner,
        created.id,
        ConnectedAccountAuditAction::ConnectedAccountCreated,
        audit_meta,
        connected_account_audit_details(&created, settings).into(),
    )
    .await?;

    tx.commit().await?;
    Ok(created)
}

/// Atomically lock the connected account row (`FOR UPDATE`), encrypt the login that it has from now on, update the row,
/// forget the places of the sync if the server or the login changed, and record `connected_account.updated` in
/// `ingest.audit_log`.
///
/// The settings are checked as in [`create_connected_account`]. `decide` gets the saved state and says which login the
/// connected account has from now on. The saved login opens for it only if the settings still name the same server.
pub async fn update_connected_account<E: From<ServiceError>>(
    pools: &DbPools,
    keys: &Keys,
    caller: &Caller,
    owner: ConnectedAccountOwner<'_>,
    ChangedConnectedAccount {
        id: connected_account_id,
        fields,
    }: ChangedConnectedAccount<'_>,
    audit_meta: ConnectedAccountAuditMeta<'_>,
    decide: impl FnOnce(LockedAccount<'_>) -> Result<DecidedLogin, E>,
) -> Result<Option<ConnectedAccountRecord<Value>>, E> {
    let AccountFields {
        name,
        kind,
        settings,
        enabled,
    } = fields;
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
        )
        .into());
    }

    let existing_login = existing_row.sealed("login")?;
    let binding = LoginBinding::new(connected_account_id, owner_user_id, settings.endpoint);
    let DecidedLogin {
        login,
        endpoint_changed,
        login_changed,
        login_changed_field,
    } = decide(LockedAccount {
        settings: existing_row.get("config"),
        binding: &binding,
        login: &existing_login,
        keys,
    })?;
    // The same login always encrypts to the same value.
    let sealed_login = binding.seal(keys, &login)?;
    let forget_places = endpoint_changed || sealed_login != existing_login;

    let row = sqlx::query(concat!(
        "UPDATE ingest.connected_accounts
         SET name = $2, config = $3,
             login = $4,
             enabled = $5,
             login_refused = login_refused AND NOT $6,
             last_error = CASE WHEN login_refused AND NOT $6 THEN last_error END,
             consecutive_errors = 0,
             next_sync_at = NULL, updated_at = now()
         WHERE id = $1
         RETURNING ",
        account_columns!()
    ))
    .bind(connected_account_id.as_uuid())
    .bind(name.as_str())
    .bind(settings.saved)
    .bind(sealed_login.as_bytes())
    .bind(enabled)
    .bind(forget_places)
    .fetch_optional(&mut *tx)
    .await
    .map_err(name_taken(&name))?;

    let Some(updated_row) = row else {
        return Ok(None);
    };
    let updated = parse_connected_account_row(&updated_row)?;

    if forget_places {
        sqlx::query("DELETE FROM ingest.sync_places WHERE connected_account_id = $1")
            .bind(connected_account_id.as_uuid())
            .execute(&mut *tx)
            .await
            .map_err(from_sqlx)?;
    }

    let mut details = connected_account_audit_details(&updated, settings);
    details.extend([
        (login_changed_field.to_owned(), login_changed.into()),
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
    Ok(Some(updated))
}

pub async fn toggle_connected_account_enabled_with_audit(
    Database { pools, .. }: &Database,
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
    Database { pools, .. }: &Database,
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
