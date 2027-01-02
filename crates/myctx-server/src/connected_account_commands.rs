use std::io::Read;
use std::sync::Arc;

use anyhow::{Context, Result};
use myctx_config::Config;
use myctx_config::stores;
use myctx_connector_host::accounts::{
    ConnectedAccountChange, create_connected_account_with_limit, list_user_connected_accounts,
    update_connected_account_tx,
};
use myctx_connector_host::{
    ConnectedAccountRecord, ConnectedAccountSyncEngine, Connections, Login, LoginChange,
    SyncOutcome,
};
use myctx_connector_imap::{
    ImapTransport as _, LiveImapTransport, check_login, settings_of, validate_and_normalize,
};
use myctx_database::auth::users::{EnabledUser, find_enabled_user, find_enabled_user_by_name};
use myctx_database::connected_accounts::audit::{
    ConnectedAccountAuditActor, ConnectedAccountAuditMeta, ConnectedAccountOwner,
};
use myctx_database::db::DbPools;
use myctx_database::records::texts::key_error;
use myctx_database::{Caller, Database};
use myctx_transfers::FileStore;
use myctx_types::{
    ConnectedAccountName, ConnectedAccountUuid, ConnectorKind, EffectiveScopes, ImapTlsMode,
    MailLogin, MailPassword, MailSettings, SyncMode, UserId, Username,
};
use zeroize::Zeroizing;

use crate::connectors::connectors;
use crate::options::{pool_options, sync_options};
use crate::run::{ConnectedDatabase, connect_database};

fn load_config() -> Result<Config> {
    let config = Config::load_from_env()?;
    if config.connectors.enabled == Some(false) {
        anyhow::bail!("connected accounts are turned off: connectors.enabled is false");
    }
    config.verify_runtime_prereqs()?;
    Ok(config)
}

async fn start_engine() -> Result<(DbPools, ConnectedAccountSyncEngine)> {
    let mut config = load_config()?;
    let ConnectedDatabase { pools, keys, .. } = connect_database(
        pool_options(&config)?,
        config.server.database_key.as_deref(),
        myctx_schema::KeyUse::Check,
        std::time::Duration::ZERO,
    )
    .await?;

    let store = FileStore::new(Arc::new(stores::open_registry(&config).await?));
    // Drop and zeroize all private age keys immediately after eager boot validation.
    config.secrets.drop_private_keys();
    let engine = ConnectedAccountSyncEngine::new(
        sync_options(&config),
        Database::new(pools.clone(), keys.clone(), config.server.trash_days),
        pools.clone(),
        keys,
        store,
        connectors(),
    );
    Ok((pools, engine))
}

/// `user` is an ID or a name.
async fn enabled_user(pools: &DbPools, user: &str) -> Result<EnabledUser> {
    let user = user.trim();
    let found = match UserId::parse(user) {
        Ok(id) => find_enabled_user(pools, id).await?,
        Err(_) => find_enabled_user_by_name(pools, &Username::parse(user)?).await?,
    };
    found.with_context(|| format!("there is no enabled user {user:?}"))
}

/// Run `sync` until `stop`, then let others sync these connected accounts.
async fn sync_until<T>(
    stop: impl Future<Output = ()>,
    pools: &DbPools,
    engine: &ConnectedAccountSyncEngine,
    sync: impl Future<Output = Result<T>>,
) -> Result<T> {
    let synced = tokio::select! {
        synced = sync => synced,
        () = stop => Err(anyhow::anyhow!("stopped before the end, run it again to go on")),
    };
    engine.give_back_claims().await;
    pools.close().await;
    synced
}

pub async fn sync_connected_account(
    connected_account_id: ConnectedAccountUuid,
    stop: impl Future<Output = ()>,
) -> Result<SyncOutcome> {
    let (pools, engine) = start_engine().await?;
    let sync = Box::pin(engine.sync_connected_account_by_id(connected_account_id));
    sync_until(stop, &pools, &engine, sync).await
}

/// Sync all enabled connected accounts that find new items, or those of one person by ID or name. The number counts the ones that could not be loaded.
pub async fn sync_connected_accounts(
    user: Option<&str>,
    stop: impl Future<Output = ()>,
) -> Result<(Vec<(ConnectedAccountRecord, Result<SyncOutcome>)>, usize)> {
    let (pools, engine) = start_engine().await?;
    let user_filter = match user {
        Some(raw) => Some(enabled_user(&pools, raw).await?.user_id),
        None => None,
    };
    let sync = Box::pin(engine.sync_all_enabled(user_filter));
    sync_until(stop, &pools, &engine, sync).await
}

/// An IMAP connected account as a person typed it. Nothing is checked yet.
pub struct ImapConnectedAccount {
    /// ID or name of the owner.
    pub user: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub tls_mode: ImapTlsMode,
    pub username: String,
    pub folders: Vec<String>,
    pub tags: Vec<String>,
    pub sync_mode: SyncMode,
    pub save_attachments: bool,
    /// Save it without trying the login first.
    pub no_test: bool,
}

pub struct UpsertedConnectedAccount {
    pub record: ConnectedAccountRecord,
    pub owner_role: Username,
    pub created: bool,
}

/// Create the connected account, or change the one of this person with the same name.
pub async fn upsert_connected_account(
    args: ImapConnectedAccount,
    password: impl Read,
) -> Result<UpsertedConnectedAccount> {
    let name = ConnectedAccountName::try_new(&args.name)?;
    let mut raw_password = Zeroizing::new(String::new());
    password
        .take(4096)
        .read_to_string(&mut raw_password)
        .context("failed to read IMAP password from stdin")?;
    let raw_password = raw_password.trim_end_matches(['\n', '\r']);
    if raw_password.is_empty() {
        anyhow::bail!("IMAP password read from stdin must not be empty");
    }

    let creds = MailLogin {
        username: args.username.trim().to_string(),
        password: MailPassword::new(raw_password.into()),
    };
    check_login(&creds)?;

    let mut config = load_config()?;
    let ConnectedDatabase { pools, keys, .. } = connect_database(
        pool_options(&config)?,
        config.server.database_key.as_deref(),
        myctx_schema::KeyUse::Check,
        std::time::Duration::ZERO,
    )
    .await?;
    config.secrets.drop_private_keys();
    // Before the login goes to the other server.
    keys.require_for_logins().map_err(key_error)?;

    let EnabledUser {
        user_id: owner_user_id,
        username: owner_role,
        ..
    } = enabled_user(&pools, &args.user).await?;

    let folders = if args.folders.is_empty() {
        vec![myctx_types::ImapFolder::try_new("INBOX")?]
    } else {
        args.folders
            .iter()
            .filter(|raw| !raw.trim().is_empty())
            .map(myctx_types::ImapFolder::try_new)
            .collect::<Result<Vec<_>, _>>()?
    };

    let mut imap_cfg = MailSettings {
        host: args.host,
        port: args.port,
        tls_mode: args.tls_mode,
        folders,
        default_tags: if args.tags.is_empty() {
            vec!["email".to_string()]
        } else {
            args.tags
        },
        sender_rules: Vec::new(),
        only_matching_rules: false,
        save_attachments: args.save_attachments,
        max_initial_messages: config.connectors.max_initial_messages.into_inner(),
        poll_interval: config.connectors.default_poll_interval.into_inner(),
        sync_mode: args.sync_mode,
    };
    validate_and_normalize(&mut imap_cfg)?;

    if !args.no_test {
        LiveImapTransport
            .test_and_list_folders(&imap_cfg, &creds, &config.connectors.allowed_private_hosts)
            .await
            .context("IMAP connectivity test failed (pass --no-test to skip)")?;
    }

    let key_id = keys.id();
    let audit_meta = ConnectedAccountAuditMeta {
        actor: ConnectedAccountAuditActor::Cli,
        auth_key_id: None,
        session_jti: None,
        enc_key_id: key_id.as_deref(),
    };

    #[expect(
        clippy::disallowed_methods,
        reason = "the administrator acts for the owner"
    )]
    let caller = Caller::new(owner_user_id, EffectiveScopes::console_full(), "sync-cli")
        .with_reason("myctx upsert-connected-account");
    let connections = Connections::new(
        Database::new(pools.clone(), keys.clone(), config.server.trash_days),
        pools.clone(),
        keys,
        connectors(),
    );
    let existing = list_user_connected_accounts(&connections, &caller)
        .await?
        .into_iter()
        .find(|s| s.name.eq_ignore_ascii_case(name.as_str()));

    let owner = ConnectedAccountOwner {
        id: owner_user_id,
        username: &owner_role,
    };
    let (record, created) = if let Some(prev) = existing {
        if prev.kind != ConnectorKind::Imap {
            pools.close().await;
            anyhow::bail!(
                "connected account {:?} already exists and is not a mailbox ({})",
                prev.name,
                prev.kind.as_str()
            );
        }
        // Without `..`, so a new setting has to say if it is kept.
        let MailSettings {
            sender_rules,
            only_matching_rules,
            max_initial_messages,
            poll_interval,
            host: _,
            port: _,
            tls_mode: _,
            folders: _,
            default_tags: _,
            save_attachments: _,
            sync_mode: _,
        } = serde_json::from_value(prev.settings.saved)?;
        imap_cfg = MailSettings {
            sender_rules,
            only_matching_rules,
            max_initial_messages,
            poll_interval,
            ..imap_cfg
        };
        let updated = update_connected_account_tx(
            &connections,
            &caller,
            owner,
            prev.id,
            ConnectedAccountChange {
                name,
                kind: ConnectorKind::Imap,
                settings: settings_of(&imap_cfg)?,
                login: LoginChange::New(Login::of(&creds)?),
                enabled: true,
                assistant_access: None,
            },
            audit_meta,
        )
        .await?
        .context("connected account disappeared during update")?
        .0;
        (updated, false)
    } else {
        let inserted = create_connected_account_with_limit(
            &connections,
            &caller,
            owner,
            config
                .connectors
                .max_connected_accounts_per_user
                .into_inner(),
            ConnectedAccountChange {
                name,
                kind: ConnectorKind::Imap,
                settings: settings_of(&imap_cfg)?,
                login: LoginChange::New(Login::of(&creds)?),
                enabled: true,
                assistant_access: None,
            },
            audit_meta,
        )
        .await?
        .0;
        (inserted, true)
    };

    pools.close().await;
    Ok(UpsertedConnectedAccount {
        record,
        owner_role,
        created,
    })
}
