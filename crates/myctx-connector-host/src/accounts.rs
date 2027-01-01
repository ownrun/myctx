//! The connected accounts of people, with what only a connector can read in them: the settings and the login.

use myctx_connector_api::{Connector, Login, Settings};
use myctx_database::Caller;
use myctx_database::connected_accounts::accounts;
use myctx_database::connected_accounts::audit::{ConnectedAccountAuditMeta, ConnectedAccountOwner};
use myctx_database::connected_accounts::record::{
    self, AccountFields, ChangedConnectedAccount, CheckedSettings, DecidedLogin, LockedAccount,
    NewConnectedAccount,
};
use myctx_sealing::Keys;
use myctx_types::{AccountAccess, ConnectedAccountName, ConnectedAccountUuid, ConnectorKind};

use crate::Connections;
use crate::error::ConnectedAccountError;

pub type ConnectedAccountRecord = record::ConnectedAccountRecord<Settings>;

/// A new connected account, or a change of one. A new connected account needs a new login.
pub struct ConnectedAccountChange {
    pub name: ConnectedAccountName,
    pub kind: ConnectorKind,
    /// Checked by [`Connections::check_settings`].
    pub settings: Settings,
    pub login: LoginChange,
    pub enabled: bool,
    /// Only for a new connected account. Without a value it gets the default of its kind. `myctx-database` changes it.
    pub assistant_access: Option<AccountAccess>,
}

#[derive(Debug, Clone)]
pub enum LoginChange {
    /// Its connector checks it before it is saved.
    New(Login),
    /// Refused if the settings name another server. `username` is the name in the login, if it has one, and can be new.
    Keep { username: Option<String> },
}

pub fn open_login(
    connected_account: &ConnectedAccountRecord,
    keys: &Keys,
) -> Result<Login, ConnectedAccountError> {
    Ok(Login::from_json(connected_account.open_login(keys)?))
}

/// The settings as the next one reads them. What the connector cannot read is never saved, because then nobody could list
/// the accounts of this person.
fn as_saved(system: &dyn Connector, settings: Settings) -> Result<Settings, ConnectedAccountError> {
    Ok(system.read_settings(settings.saved)?)
}

fn checked(settings: &Settings) -> CheckedSettings<'_> {
    CheckedSettings {
        saved: &settings.saved,
        endpoint: &settings.endpoint,
        sync_mode: settings.sync_mode,
        noted: &settings.noted,
    }
}

pub async fn list_user_connected_accounts(
    connections: &Connections,
    caller: &Caller,
) -> Result<Vec<ConnectedAccountRecord>, ConnectedAccountError> {
    accounts::list_user_connected_accounts(&connections.database, caller)
        .await?
        .into_iter()
        .map(|saved| connections.systems.read_account(saved))
        .collect()
}

pub async fn get_user_connected_account(
    connections: &Connections,
    caller: &Caller,
    connected_account_id: ConnectedAccountUuid,
) -> Result<Option<ConnectedAccountRecord>, ConnectedAccountError> {
    accounts::get_user_connected_account(&connections.database, caller, connected_account_id)
        .await?
        .map(|saved| connections.systems.read_account(saved))
        .transpose()
}

/// Returns the connected account and its username, if its login has one.
pub async fn create_connected_account_with_limit(
    Connections {
        pools,
        keys,
        systems,
        ..
    }: &Connections,
    caller: &Caller,
    owner: ConnectedAccountOwner<'_>,
    max_connected_accounts_per_user: usize,
    change: ConnectedAccountChange,
    audit_meta: ConnectedAccountAuditMeta<'_>,
) -> Result<(ConnectedAccountRecord, Option<String>), ConnectedAccountError> {
    let ConnectedAccountChange {
        name,
        kind,
        settings,
        login,
        enabled,
        assistant_access,
    } = change;
    let LoginChange::New(login) = login else {
        return Err(ConnectedAccountError::Invalid(
            "New connected accounts require credentials matching the kind of connected account."
                .into(),
        ));
    };
    let system = systems.get(kind)?;
    let login = system.check_login(&login)?;
    let username = username_of(system, &login)?;
    let settings = as_saved(system, settings)?;
    let new = NewConnectedAccount {
        fields: AccountFields {
            name,
            kind,
            settings: checked(&settings),
            enabled,
        },
        max_connected_accounts_per_user,
        assistant_access,
    };
    let created = accounts::create_connected_account(
        pools,
        keys,
        caller,
        owner,
        new,
        login.as_ref(),
        audit_meta,
    )
    .await?;
    let created = created.with_settings(|_, _| Ok::<_, ConnectedAccountError>(settings))?;
    Ok((created, username))
}

/// Returns the same as [`create_connected_account_with_limit`], or `None` if the caller has no such connected account.
pub async fn update_connected_account_tx(
    Connections {
        pools,
        keys,
        systems,
        ..
    }: &Connections,
    caller: &Caller,
    owner: ConnectedAccountOwner<'_>,
    connected_account_id: ConnectedAccountUuid,
    change: ConnectedAccountChange,
    audit_meta: ConnectedAccountAuditMeta<'_>,
) -> Result<Option<(ConnectedAccountRecord, Option<String>)>, ConnectedAccountError> {
    let ConnectedAccountChange {
        name,
        kind,
        settings,
        login,
        enabled,
        assistant_access,
    } = change;
    if assistant_access.is_some() {
        return Err(ConnectedAccountError::Invalid(
            "What assistants may do with a saved connected account has a request of its own."
                .into(),
        ));
    }
    let system = systems.get(kind)?;
    let settings = as_saved(system, settings)?;
    let fields = AccountFields {
        name,
        kind,
        settings: checked(&settings),
        enabled,
    };
    let mut username = None;
    let updated = accounts::update_connected_account::<ConnectedAccountError>(
        pools,
        keys,
        caller,
        owner,
        ChangedConnectedAccount {
            id: connected_account_id,
            fields,
        },
        audit_meta,
        |saved| {
            let decided = decide_login(system, connected_account_id, &saved, &settings, login)?;
            username = username_of(system, &decided.0)?;
            Ok(decided.1)
        },
    )
    .await?;
    updated
        .map(|updated| {
            let updated = updated.with_settings(|_, _| Ok::<_, ConnectedAccountError>(settings))?;
            Ok((updated, username))
        })
        .transpose()
}

/// The login from now on, in the form of its connector and in the form that is saved.
fn decide_login(
    system: &dyn Connector,
    connected_account_id: ConnectedAccountUuid,
    saved: &LockedAccount<'_>,
    settings: &Settings,
    change: LoginChange,
) -> Result<(Login, DecidedLogin), ConnectedAccountError> {
    let previous = match system.read_settings(saved.settings.clone()) {
        Ok(previous) => Some(previous),
        Err(error) => {
            let error = anyhow::Error::from(error);
            tracing::warn!(%connected_account_id, error = %format!("{error:#}"), "replacing settings that cannot be read");
            None
        }
    };
    let endpoint_changed = previous.is_none_or(|previous| previous.endpoint != settings.endpoint);
    let login_changed = matches!(change, LoginChange::New(_));
    let login = match change {
        LoginChange::New(login) => system.check_login(&login)?,
        // Otherwise a new address could send the saved login to somebody else.
        LoginChange::Keep { .. } if endpoint_changed => {
            return Err(ConnectedAccountError::Invalid(
                system.wording().login_for_other_server.to_string(),
            ));
        }
        LoginChange::Keep { username } => {
            kept_login(system, connected_account_id, saved, username.as_deref())?
        }
    };
    let decided = DecidedLogin {
        login: login.as_ref().clone(),
        endpoint_changed,
        login_changed,
        login_changed_field: system.wording().login_changed_field,
    };
    Ok((login, decided))
}

pub(crate) fn username_of(
    system: &dyn Connector,
    login: &Login,
) -> Result<Option<String>, ConnectedAccountError> {
    Ok(system
        .usernames()
        .map(|usernames| usernames.name(login))
        .transpose()?)
}

/// The saved login with the username that somebody entered. A login without a username stays as it is.
fn kept_login(
    system: &dyn Connector,
    connected_account_id: ConnectedAccountUuid,
    saved: &LockedAccount<'_>,
    username: Option<&str>,
) -> Result<Login, ConnectedAccountError> {
    let username = system
        .usernames()
        .map(|usernames| (usernames, username.unwrap_or_default().trim()));
    if username.as_ref().is_some_and(|(_, name)| name.is_empty()) {
        return Err(ConnectedAccountError::Invalid(
            "Username must not be empty.".to_string(),
        ));
    }
    let login = saved
        .open_login()
        .map_err(ConnectedAccountError::from)
        .and_then(|login| Ok(system.check_login(&Login::from_json(login))?))
        .map_err(|err| {
            tracing::warn!(%connected_account_id, error = ?err, "failed to open the saved login");
            ConnectedAccountError::Invalid(system.wording().login_lost.to_string())
        })?;
    match username {
        Some((usernames, name)) => Ok(usernames.rename(&login, name)?),
        None => Ok(login),
    }
}
