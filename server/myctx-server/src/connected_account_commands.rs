use std::io::Read;
use std::sync::Arc;

use anyhow::{Context, Result};
use myctx_caller::Caller;
use myctx_config::stores;
use myctx_config::{Config, DbRole};
use myctx_db::db::DbPools;
use myctx_plugin_host::store::{
    PluginChange, PluginOwner, create_plugin_with_limit, list_user_plugins, update_plugin_tx,
};
use myctx_plugin_host::{
    Connections, Login, LoginChange, PluginAuditActor, PluginAuditMeta, PluginRecord,
    PluginSyncEngine, SyncOutcome,
};
use myctx_plugin_imap::{
    ImapTransport as _, LiveImapTransport, check_login, settings_of, validate_and_normalize,
};
use myctx_transfers::FileStore;
use myctx_types::{
    EffectiveScopes, ImapTlsMode, MailLogin, MailPassword, MailSettings, PluginKind, PluginName,
    PluginUuid, SyncMode, UserId, Username,
};
use zeroize::Zeroizing;

use crate::options::{pool_options, sync_options};
use crate::plugins::plugins;
use crate::run::connect_database;

fn load_config() -> Result<Config> {
    let config = Config::load_from_env()?;
    if config.plugins.enabled == Some(false) {
        anyhow::bail!("plugins are turned off: plugins.enabled is false");
    }
    config.verify_runtime_prereqs()?;
    Ok(config)
}

async fn start_engine() -> Result<(DbPools, PluginSyncEngine)> {
    let mut config = load_config()?;
    let (pools, _enabled_users) = connect_database(&pool_options(&config)?).await?;

    let store = FileStore::new(Arc::new(stores::open_registry(&config).await?));
    // Drop and zeroize all private age keys immediately after eager boot validation.
    config.secrets.drop_private_keys();
    let engine = PluginSyncEngine::new(sync_options(&config), pools.clone(), store, plugins());
    Ok((pools, engine))
}

pub async fn sync_plugin(plugin_id: PluginUuid) -> Result<SyncOutcome> {
    let (pools, engine) = start_engine().await?;
    let outcome = engine.sync_plugin_by_id(plugin_id).await?;
    pools.close().await;
    Ok(outcome)
}

/// Sync all enabled plugins that find new items, or those of one person by ID or name. The number counts the ones that could not be loaded.
pub async fn sync_plugins(
    user: Option<&str>,
) -> Result<(Vec<(PluginRecord, Result<SyncOutcome>)>, usize)> {
    let (pools, engine) = start_engine().await?;
    let user_filter = match user {
        Some(raw) => {
            let db_user = if let Ok(uid) = UserId::parse(raw) {
                pools
                    .lookup_user_by_id(uid)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?
            } else {
                let role = DbRole::parse(raw)?;
                pools
                    .lookup_user_by_username(role.as_str())
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?
            };
            let Some(u) = db_user else {
                pools.close().await;
                anyhow::bail!("user {:?} not found in mcp.users_ro", raw.trim());
            };
            Some(u.user_id)
        }
        None => None,
    };
    let synced = engine.sync_all_enabled(user_filter).await?;
    pools.close().await;
    Ok(synced)
}

/// An IMAP plugin as a person typed it. Nothing is checked yet.
pub struct ImapPlugin {
    /// ID or name of the owner.
    pub user: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub tls_mode: String,
    pub username: String,
    pub folders: Vec<String>,
    pub tags: Vec<String>,
    pub sync_mode: String,
    pub save_attachments: bool,
    /// Save it without trying the login first.
    pub no_test: bool,
}

pub struct UpsertedPlugin {
    pub record: PluginRecord,
    pub owner_role: Username,
    pub created: bool,
}

/// Create the plugin, or change the one of this person with the same name.
pub async fn upsert_plugin(args: ImapPlugin, password: impl Read) -> Result<UpsertedPlugin> {
    let raw_user = args.user.trim().to_string();
    let parsed_uid = UserId::parse(&raw_user).ok();
    let parsed_role = if parsed_uid.is_none() {
        Some(DbRole::parse(&raw_user)?)
    } else {
        None
    };
    let name = PluginName::try_new(&args.name)?;
    let tls_mode = args
        .tls_mode
        .trim()
        .parse::<ImapTlsMode>()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let sync_mode = args
        .sync_mode
        .trim()
        .parse::<SyncMode>()
        .map_err(|e| anyhow::anyhow!("{e}"))?;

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

    let config = Arc::new(load_config()?);
    let (pools, enabled_users) = connect_database(&pool_options(&config)?).await?;
    // Before the login goes to the other server.
    pools.keys().require()?;

    let Some(owner_user) = enabled_users.iter().find(|u| {
        if let Some(uid) = parsed_uid {
            u.user_id == uid
        } else {
            parsed_role
                .as_ref()
                .is_some_and(|r| u.username.as_str() == r.as_str())
        }
    }) else {
        pools.close().await;
        anyhow::bail!("user {raw_user:?} is not an enabled user in mcp.users_ro");
    };
    let owner_user_id = owner_user.user_id;
    let owner_role = owner_user.username.clone();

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
        tls_mode,
        folders,
        default_tags: if args.tags.is_empty() {
            vec!["email".to_string()]
        } else {
            args.tags
        },
        sender_rules: Vec::new(),
        only_matching_rules: false,
        save_attachments: args.save_attachments,
        max_initial_messages: config.plugins.max_initial_messages.into_inner(),
        poll_interval: config.plugins.default_poll_interval.into_inner(),
        sync_mode,
    };
    validate_and_normalize(&mut imap_cfg).map_err(|e| anyhow::anyhow!("{e}"))?;

    if !args.no_test {
        LiveImapTransport
            .test_and_list_folders(&imap_cfg, &creds, &config.plugins.allowed_private_hosts)
            .await
            .context("IMAP connectivity test failed (pass --no-test to skip)")?;
    }

    let key_id = pools.keys().id();
    let audit_meta = PluginAuditMeta {
        actor: PluginAuditActor::Cli,
        auth_key_id: None,
        session_jti: None,
        enc_key_id: key_id.as_deref(),
    };

    #[expect(
        clippy::disallowed_methods,
        reason = "the administrator acts for the owner"
    )]
    let caller = Caller::new(owner_user_id, EffectiveScopes::console_full(), "sync-cli")
        .with_reason("myctx upsert-plugin");
    let connections = Connections::new(pools.clone(), plugins());
    let existing = list_user_plugins(&connections, &caller)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .into_iter()
        .find(|s| s.name.eq_ignore_ascii_case(name.as_str()));

    let owner = PluginOwner {
        id: owner_user_id,
        username: &owner_role,
    };
    let (record, created) = if let Some(prev) = existing {
        if prev.kind != PluginKind::Imap {
            pools.close().await;
            anyhow::bail!(
                "plugin {:?} already exists and is not a mailbox ({})",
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
        let updated = update_plugin_tx(
            &connections,
            &caller,
            owner,
            prev.id,
            PluginChange {
                name,
                kind: PluginKind::Imap,
                settings: settings_of(&imap_cfg)?,
                login: LoginChange::New(Login::of(&creds)?),
                enabled: true,
            },
            audit_meta,
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .context("plugin disappeared during update")?
        .0;
        (updated, false)
    } else {
        let inserted = create_plugin_with_limit(
            &connections,
            &caller,
            owner,
            config.plugins.max_plugins_per_user.into_inner(),
            PluginChange {
                name,
                kind: PluginKind::Imap,
                settings: settings_of(&imap_cfg)?,
                login: LoginChange::New(Login::of(&creds)?),
                enabled: true,
            },
            audit_meta,
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .0;
        (inserted, true)
    };

    pools.close().await;
    Ok(UpsertedPlugin {
        record,
        owner_role,
        created,
    })
}
