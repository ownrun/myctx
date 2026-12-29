use std::io::Read;
use std::sync::Arc;

use anyhow::{Context, Result};
use myctx_blobs::BlobStore;
use myctx_caller::Caller;
use myctx_config::{Config, DbRole};
use myctx_db::db::DbPools;
use myctx_options::stores;
use myctx_plugin_imap::{ImapCredentials, ImapSourceConfig, ImapTransport as _, LiveImapTransport};
use myctx_plugins::store::{
    SourceChange, SourceOwner, create_source_with_limit, list_user_sources, update_source_tx,
};
use myctx_plugins::{
    Connections, Login, LoginChange, SourceAuditActor, SourceAuditMeta, SourceRecord,
    SourceSyncEngine, SyncOutcome,
};
use myctx_types::{
    EffectiveScopes, ImapTlsMode, SourceKind, SourceName, SourceUuid, SyncMode, UserId, Username,
};
use zeroize::Zeroizing;

use crate::options::sync_options;
use crate::plugins::plugins;
use crate::run::connect_database;

async fn start_engine() -> Result<(DbPools, SourceSyncEngine)> {
    let mut config = Config::load_from_env()?;
    config.verify_runtime_prereqs()?;
    let (pools, _enabled_users) = connect_database(&config).await?;

    let blobs: Arc<dyn BlobStore> = Arc::new(stores::open_registry(&config).await?);
    // Drop and zeroize all raw age private identities immediately after eager boot validation.
    config.secrets.drop_private_keys();
    let engine = SourceSyncEngine::new(sync_options(&config), pools.clone(), blobs, plugins());
    Ok((pools, engine))
}

pub async fn sync_source(source_id: SourceUuid) -> Result<SyncOutcome> {
    let (pools, engine) = start_engine().await?;
    let outcome = engine.sync_source_by_id(source_id).await?;
    pools.close().await;
    Ok(outcome)
}

/// Sync all enabled sources, or those of one person by ID or name. The number counts the ones that could not be loaded.
pub async fn sync_sources(
    user: Option<&str>,
) -> Result<(Vec<(SourceRecord, Result<SyncOutcome>)>, usize)> {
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

/// An IMAP source as a person typed it. Nothing is checked yet.
pub struct ImapSource {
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

pub struct UpsertedSource {
    pub record: SourceRecord,
    pub owner_role: Username,
    pub created: bool,
}

/// Create the source, or change the one of this person with the same name.
pub async fn upsert_source(args: ImapSource, password: impl Read) -> Result<UpsertedSource> {
    let raw_user = args.user.trim().to_string();
    let parsed_uid = UserId::parse(&raw_user).ok();
    let parsed_role = if parsed_uid.is_none() {
        Some(DbRole::parse(&raw_user)?)
    } else {
        None
    };
    let name = SourceName::try_new(&args.name)?;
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

    let creds = ImapCredentials {
        username: args.username.trim().to_string(),
        password: raw_password.to_string(),
    };
    creds.validate()?;

    let config = Arc::new(Config::load_from_env()?);
    if !config.sources.enabled {
        anyhow::bail!(
            "sources.enabled is false in config.toml; enable [sources] before adding sources"
        );
    }
    config.verify_runtime_prereqs()?;
    let (pools, enabled_users) = connect_database(&config).await?;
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

    let mut imap_cfg = ImapSourceConfig {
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
        max_initial_messages: config.sources.max_initial_messages,
        poll_interval: config.sources.default_poll_interval,
        sync_mode,
    };
    imap_cfg
        .validate_and_normalize()
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    if !args.no_test {
        LiveImapTransport
            .test_and_list_folders(&imap_cfg, &creds, &config.sources.allowed_private_hosts)
            .await
            .context("IMAP connectivity test failed (pass --no-test to skip)")?;
    }

    let key_id = pools.keys().id();
    let audit_meta = SourceAuditMeta {
        actor: SourceAuditActor::Cli,
        auth_key_id: None,
        session_jti: None,
        enc_key_id: key_id.as_deref(),
    };

    #[expect(
        clippy::disallowed_methods,
        reason = "the administrator acts for the owner"
    )]
    let caller = Caller::new(owner_user_id, EffectiveScopes::console_full(), "sync-cli")
        .with_reason("myctx upsert-source");
    let connections = Connections::new(pools.clone(), plugins());
    let existing = list_user_sources(&connections, &caller)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .into_iter()
        .find(|s| s.name.eq_ignore_ascii_case(name.as_str()));

    let owner = SourceOwner {
        id: owner_user_id,
        username: &owner_role,
    };
    let (record, created) = if let Some(prev) = existing {
        if prev.kind != SourceKind::Imap {
            pools.close().await;
            anyhow::bail!(
                "source {:?} already exists as a non-IMAP connector ({})",
                prev.name,
                prev.kind.as_str()
            );
        }
        let kept: ImapSourceConfig = serde_json::from_value(prev.settings.saved)?;
        imap_cfg.sender_rules = kept.sender_rules;
        imap_cfg.only_matching_rules = kept.only_matching_rules;
        imap_cfg.max_initial_messages = kept.max_initial_messages;
        imap_cfg.poll_interval = kept.poll_interval;
        let updated = update_source_tx(
            &connections,
            &caller,
            owner,
            prev.id,
            SourceChange {
                name,
                kind: SourceKind::Imap,
                settings: imap_cfg.settings()?,
                login: LoginChange::New(Login::of(&creds)?),
                enabled: true,
            },
            audit_meta,
            false,
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .context("source disappeared during update")?
        .0;
        (updated, false)
    } else {
        let inserted = create_source_with_limit(
            &connections,
            &caller,
            owner,
            config.sources.max_sources_per_user,
            SourceChange {
                name,
                kind: SourceKind::Imap,
                settings: imap_cfg.settings()?,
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
    Ok(UpsertedSource {
        record,
        owner_role,
        created,
    })
}
