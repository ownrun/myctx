use std::fs;
use std::io::Read as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{ArgAction, Args, Parser, Subcommand};
use lifecontext_mcp::config::{Config, DbRole, RuntimeSecrets, normalize_database_url};
use lifecontext_mcp::db::DbPools;
use lifecontext_mcp::doctor::run_doctor;
use lifecontext_mcp::files::{FilesState, InMemoryCapabilityStore, LocalFsBlobStore, run_gc_blobs};
use lifecontext_mcp::oauth::{OAuthState, revoke_all_tokens, revoke_user_tokens};
use lifecontext_mcp::server::{ServerComponents, build_app};
use lifecontext_mcp::sources::store::{
    create_source_with_limit, list_user_sources, update_source_tx, validate_source_name,
};
use lifecontext_mcp::sources::{
    CredentialUpdate, EndpointBinding, ImapCredentials, ImapSourceConfig, ImapTlsMode,
    ImapTransport as _, LiveImapTransport, SourceAuditActor, SourceAuditMeta, SourceCipher,
    SourceConfig, SourceDraftStore, SourceSyncEngine, SourcesState, SyncMode,
};
use lifecontext_mcp::types::{BlobStore, CapabilityStore};
use secrecy::SecretString;
use sqlx::postgres::PgPoolOptions;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "lifecontext-mcp",
    about = "Remote MCP server, OAuth 2.1 broker, and file gateway for lifecontext"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start the HTTP MCP server, OAuth 2.1 broker, and file gateway
    Serve,
    /// Reap unreferenced orphan blobs older than 24h (must run as DB owner `context`)
    GcBlobs {
        /// PostgreSQL owner (`context`) connection URL (defaults to DATABASE_URL)
        #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
        database_url: String,
    },
    /// Revoke active OAuth 2.1 refresh tokens in `mcp.refresh_tokens`
    Revoke(RevokeArgs),
    /// Probe local /healthz endpoint (for distroless container healthchecks)
    Healthcheck {
        /// Local server bind address to probe (defaults to LIFECONTEXT_BIND_ADDR or config bind_addr)
        #[arg(long, env = "LIFECONTEXT_BIND_ADDR")]
        addr: Option<SocketAddr>,
    },
    /// Run 5-point startup diagnostics (config, Postgres RLS, blob_dir, Rauthy JWKS, OAuth broker)
    Doctor,
    /// Run a one-shot incremental sync of enabled email sources
    SyncSources(SyncSourcesArgs),
    /// Create or update an encrypted IMAP email source for a user (password read strictly from stdin)
    UpsertSource(UpsertSourceArgs),
}

#[derive(Args)]
struct UpsertSourceArgs {
    /// PostgreSQL user role name owning this source (must be enabled in `mcp.users`)
    #[arg(long)]
    user: String,
    /// Human-friendly source name (upsert key per user, case-insensitive)
    #[arg(long)]
    name: String,
    /// IMAP server hostname (e.g. `imap.gmail.com`)
    #[arg(long)]
    host: String,
    /// IMAP server port (default 993)
    #[arg(long, default_value_t = 993)]
    port: u16,
    /// IMAP TLS mode: `implicit` (default) or `starttls`
    #[arg(long, default_value = "implicit")]
    tls_mode: String,
    /// IMAP login username / email address
    #[arg(long)]
    username: String,
    /// Required flag: read IMAP password from stdin (never passed via CLI arguments)
    #[arg(long, required = true)]
    password_stdin: bool,
    /// IMAP folder(s) to associate with this source (repeatable; defaults to `["INBOX"]`)
    #[arg(long = "folder")]
    folders: Vec<String>,
    /// Default tag(s) for imported emails (repeatable; defaults to `["email"]`)
    #[arg(long = "tag")]
    tags: Vec<String>,
    /// Sync mode: `manual` (default - on-demand search/read/import only) or `auto`
    #[arg(long, default_value = "manual")]
    sync_mode: String,
    /// Whether to save safe PDF & image attachments into `vault.files`
    #[arg(long, default_value_t = true, action = ArgAction::Set)]
    save_attachments: bool,
    /// Skip the pre-save live IMAP connectivity & login test
    #[arg(long)]
    no_test: bool,
}

#[derive(Args)]
struct SyncSourcesArgs {
    /// Sync only sources owned by this PostgreSQL user role (e.g. `alice`)
    #[arg(long, conflicts_with = "source")]
    user: Option<String>,
    /// Sync only a single source UUID
    #[arg(long, conflicts_with = "user")]
    source: Option<uuid::Uuid>,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct RevokeArgs {
    /// PostgreSQL user role name whose refresh tokens should be revoked (e.g. `alice`)
    #[arg(long)]
    user: Option<String>,
    /// Revoke all active refresh tokens across every user
    #[arg(long)]
    all: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = dotenvy::dotenv();
    // Share the `ring` crypto provider with sqlx (`tls-rustls-ring-webpki`) and reqwest (`rustls-no-provider`).
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cli = Cli::parse();
    match cli.command {
        Command::Serve => cmd_serve().await,
        Command::GcBlobs { database_url } => cmd_gc_blobs(&database_url).await,
        Command::Revoke(args) => cmd_revoke(args).await,
        Command::Healthcheck { addr } => cmd_healthcheck(addr).await,
        Command::Doctor => cmd_doctor().await,
        Command::SyncSources(args) => cmd_sync_sources(args).await,
        Command::UpsertSource(args) => cmd_upsert_source(args).await,
    }
}

fn init_tracing() {
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,lifecontext_mcp=info,sqlx=warn"));
    let compact = std::env::var("LIFECONTEXT_LOG_FORMAT")
        .map(|v| v.eq_ignore_ascii_case("compact"))
        .unwrap_or(false);

    if compact {
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .compact()
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .json()
            .init();
    }
}

async fn cmd_serve() -> Result<()> {
    init_tracing();

    let config = Arc::new(Config::load_from_env()?);
    let signing_key = config.verify_runtime_prereqs()?;
    let pools = DbPools::connect(&config).await?;
    let enabled_users = pools.boot_self_check().await?;
    if config.sources.enabled {
        pools.verify_ingest_schema(&enabled_users).await?;
    }

    let blobs: Arc<dyn BlobStore> =
        Arc::new(LocalFsBlobStore::open(config.files.blob_dir.clone())?);
    let caps: Arc<dyn CapabilityStore> =
        Arc::new(InMemoryCapabilityStore::from_config(&config.files));
    let oauth = Arc::new(OAuthState::new(config.clone(), pools.clone(), signing_key)?);
    let files = Arc::new(FilesState::new(
        config.clone(),
        pools.clone(),
        caps.clone(),
        blobs.clone(),
    ));

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let (sources, sync_handle) = if config.sources.enabled {
        let key = config
            .secrets
            .parse_sources_key()?
            .context("sources.enabled = true requires LIFECONTEXT_SOURCES_KEY_FILE or LIFECONTEXT_SOURCES_KEY")?;
        let cipher = Arc::new(SourceCipher::new(&key)?);
        let sync_engine = Arc::new(SourceSyncEngine::new(
            config.clone(),
            pools.clone(),
            blobs.clone(),
            cipher,
        ));
        let sources_state = Arc::new(SourcesState {
            config: config.clone(),
            pools: pools.clone(),
            oauth: oauth.clone(),
            sync: Some(sync_engine.clone()),
            drafts: Some(Arc::new(SourceDraftStore::new())),
            blobs: blobs.clone(),
            transfer_semaphore: files.transfer_semaphore.clone(),
        });
        let handle = tokio::spawn(sync_engine.run_background_loop(shutdown_rx));
        (Some(sources_state), Some(handle))
    } else {
        let console_state = Arc::new(SourcesState {
            config: config.clone(),
            pools: pools.clone(),
            oauth: oauth.clone(),
            sync: None,
            drafts: None,
            blobs: blobs.clone(),
            transfer_semaphore: files.transfer_semaphore.clone(),
        });
        (Some(console_state), None)
    };

    let app = build_app(ServerComponents {
        config: config.clone(),
        pools: pools.clone(),
        oauth,
        files,
        caps,
        blobs,
        sources,
    })?;

    let bind_addr = config.server.bind_addr;
    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind TCP listener on {bind_addr}"))?;

    tracing::info!(
        bind_addr = %bind_addr,
        public_base_url = %config.server.public_base_url_trimmed(),
        enabled_users = enabled_users.len(),
        sources_enabled = config.sources.enabled,
        "lifecontext-mcp listening"
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("HTTP server exited with error")?;

    let _ = shutdown_tx.send(true);
    if let Some(handle) = sync_handle {
        let _ = handle.await;
    }

    tracing::info!("draining database pools");
    pools.close().await;
    Ok(())
}

async fn cmd_gc_blobs(database_url: &str) -> Result<()> {
    let config = load_config_without_signing_key(database_url)?;
    let stats = run_gc_blobs(&config, database_url).await?;
    println!(
        "{}",
        serde_json::json!({
            "scanned": stats.scanned,
            "referenced": stats.referenced,
            "deleted": stats.deleted,
            "freed_bytes": stats.freed_bytes,
        })
    );
    Ok(())
}

async fn cmd_revoke(args: RevokeArgs) -> Result<()> {
    let db_url = resolve_db_url_for_cli()?;
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&db_url)
        .await
        .context("failed to connect to PostgreSQL for revoke")?;

    let revoked = if args.all {
        revoke_all_tokens(&pool).await?
    } else if let Some(raw_user) = args.user {
        let role = DbRole::parse(&raw_user)?;
        revoke_user_tokens(&pool, role.as_str()).await?
    } else {
        bail!("either --user <role> or --all must be specified");
    };

    pool.close().await;
    println!("Revoked {revoked} active refresh token(s).");
    Ok(())
}

async fn cmd_healthcheck(addr: Option<SocketAddr>) -> Result<()> {
    let target = match addr {
        Some(a) => a,
        None => {
            load_bind_addr_from_config().unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 8090)))
        }
    };

    let url = format!("http://{target}/healthz");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .context("failed to construct healthcheck HTTP client")?;
    let resp = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("healthcheck request to {url} failed"))?;

    if !resp.status().is_success() {
        bail!("healthcheck returned HTTP {}", resp.status());
    }
    Ok(())
}

async fn cmd_doctor() -> Result<()> {
    let report = run_doctor().await;
    print!("{}", report.format_report());
    if !report.all_passed() {
        bail!("doctor found {} failing check(s)", report.failed_count());
    }
    Ok(())
}

async fn cmd_sync_sources(args: SyncSourcesArgs) -> Result<()> {
    init_tracing();

    let config = Arc::new(Config::load_from_env()?);
    let key = config
        .secrets
        .parse_sources_key()?
        .context("sync-sources requires LIFECONTEXT_SOURCES_KEY_FILE or LIFECONTEXT_SOURCES_KEY")?;
    let _ = config.verify_runtime_prereqs()?;
    let pools = DbPools::connect(&config).await?;
    let enabled_users = pools.boot_self_check().await?;
    pools.verify_ingest_schema(&enabled_users).await?;

    let blobs: Arc<dyn BlobStore> =
        Arc::new(LocalFsBlobStore::open(config.files.blob_dir.clone())?);
    let cipher = Arc::new(SourceCipher::new(&key)?);
    let engine = SourceSyncEngine::new(config.clone(), pools.clone(), blobs, cipher);

    let mut failed = 0usize;
    if let Some(source_id) = args.source {
        let outcome = engine.sync_source_by_id(source_id).await?;
        println!(
            "Synced {} ({}): {} imported, {} attachment(s), {} fetched, {} filtered",
            outcome.source_name,
            outcome.owner_role,
            outcome.imported_items,
            outcome.attached_files,
            outcome.fetched_messages,
            outcome.skipped_filtered
        );
    } else {
        let role_filter = match args.user {
            Some(raw) => Some(DbRole::parse(&raw)?),
            None => None,
        };
        let results = engine
            .sync_all_enabled(role_filter.as_ref().map(DbRole::as_str))
            .await?;
        if results.is_empty() {
            println!("No enabled email sources found.");
        }
        for (src, res) in results {
            match res {
                Ok(outcome) => println!(
                    "[OK]   {} ({}): {} imported, {} attachment(s), {} fetched, {} filtered",
                    outcome.source_name,
                    outcome.owner_role,
                    outcome.imported_items,
                    outcome.attached_files,
                    outcome.fetched_messages,
                    outcome.skipped_filtered
                ),
                Err(err) => {
                    failed += 1;
                    eprintln!("[FAIL] {} ({}): {err}", src.name, src.owner_role);
                }
            }
        }
    }

    pools.close().await;
    if failed > 0 {
        bail!("{failed} email source sync(s) failed");
    }
    Ok(())
}

async fn cmd_upsert_source(args: UpsertSourceArgs) -> Result<()> {
    if !args.password_stdin {
        bail!("--password-stdin is required");
    }

    let owner_role = DbRole::parse(&args.user)?;
    let name = validate_source_name(&args.name).map_err(|e| anyhow::anyhow!("{e}"))?;
    let tls_mode = ImapTlsMode::parse(&args.tls_mode).map_err(|e| anyhow::anyhow!("{e}"))?;
    let sync_mode = SyncMode::parse(&args.sync_mode).map_err(|e| anyhow::anyhow!("{e}"))?;

    let mut raw_password = Zeroizing::new(String::new());
    std::io::stdin()
        .take(4096)
        .read_to_string(&mut raw_password)
        .context("failed to read IMAP password from stdin")?;
    while raw_password.ends_with('\n') || raw_password.ends_with('\r') {
        raw_password.pop();
    }
    if raw_password.is_empty() {
        bail!("IMAP password read from stdin must not be empty");
    }

    let creds = ImapCredentials {
        username: args.username.trim().to_string(),
        password: raw_password.to_string(),
    };
    creds.validate()?;

    let config = Arc::new(Config::load_from_env()?);
    if !config.sources.enabled {
        bail!("sources.enabled is false in mcp.toml; enable [sources] before adding sources");
    }
    let key = config.secrets.parse_sources_key()?.context(
        "upsert-source requires LIFECONTEXT_SOURCES_KEY_FILE or LIFECONTEXT_SOURCES_KEY",
    )?;
    let _ = config.verify_runtime_prereqs()?;
    let pools = DbPools::connect(&config).await?;
    let enabled_users = pools.boot_self_check().await?;
    pools.verify_ingest_schema(&enabled_users).await?;

    if !enabled_users
        .iter()
        .any(|u| u.db_role.as_str() == owner_role.as_str())
    {
        pools.close().await;
        bail!(
            "user {:?} is not an enabled user in mcp.users",
            owner_role.as_str()
        );
    }

    let mut imap_cfg = ImapSourceConfig {
        host: args.host,
        port: args.port,
        tls_mode,
        folders: if args.folders.is_empty() {
            vec!["INBOX".to_string()]
        } else {
            args.folders
        },
        default_tags: if args.tags.is_empty() {
            vec!["email".to_string()]
        } else {
            args.tags
        },
        sender_rules: Vec::new(),
        only_matching_rules: false,
        save_attachments: args.save_attachments,
        max_initial_messages: config.sources.max_initial_messages,
        poll_interval_secs: config.sources.default_poll_interval_secs,
        sync_mode,
    };
    imap_cfg
        .validate_and_normalize(config.sources.max_initial_messages)
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    if !args.no_test {
        LiveImapTransport
            .test_and_list_folders(&imap_cfg, &creds, &config.sources.allowed_private_hosts)
            .await
            .context("IMAP connectivity test failed (pass --no-test to skip)")?;
    }

    let cipher = SourceCipher::new(&key)?;
    let audit_meta = SourceAuditMeta {
        actor: SourceAuditActor::Cli,
        auth_key_id: None,
        session_jti: None,
        enc_key_id: Some(cipher.key_id()),
    };

    let existing = list_user_sources(pools.main_pool(), owner_role.as_str())
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .into_iter()
        .find(|s| s.name.eq_ignore_ascii_case(&name));

    let (record, created) = if let Some(prev) = existing {
        let Some(prev_imap) = prev.imap_config() else {
            pools.close().await;
            bail!(
                "source {:?} already exists as a non-IMAP connector ({})",
                prev.name,
                prev.kind.as_str()
            );
        };
        // Preserve existing sender_rules / only_matching_rules / poll_interval when updating via CLI.
        imap_cfg.sender_rules = prev_imap.sender_rules.clone();
        imap_cfg.only_matching_rules = prev_imap.only_matching_rules;
        imap_cfg.max_initial_messages = prev_imap.max_initial_messages;
        imap_cfg.poll_interval_secs = prev_imap.poll_interval_secs;
        let cfg_enum = SourceConfig::Imap(imap_cfg);
        let updated = update_source_tx(
            pools.main_pool(),
            &cipher,
            owner_role.as_str(),
            prev.id,
            &name,
            &cfg_enum,
            CredentialUpdate::Replace(creds),
            true,
            audit_meta,
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .context("source disappeared during update")?
        .0;
        (updated, false)
    } else {
        let new_id = uuid::Uuid::now_v7();
        let binding = EndpointBinding {
            owner_role: owner_role.as_str(),
            source_id: new_id,
            host: &imap_cfg.host,
            port: imap_cfg.port,
            tls_mode: imap_cfg.tls_mode,
        };
        let enc = cipher.encrypt_for_endpoint(&binding, &creds)?;
        let cfg_enum = SourceConfig::Imap(imap_cfg);
        let inserted = create_source_with_limit(
            pools.main_pool(),
            new_id,
            owner_role.as_str(),
            config.sources.max_sources_per_user,
            &name,
            &cfg_enum,
            &enc,
            true,
            audit_meta,
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        (inserted, true)
    };

    pools.close().await;
    let (host, port) = match &record.config {
        SourceConfig::Imap(c) => (c.host.as_str(), c.port),
        SourceConfig::Paperless(_) => ("", 0),
    };
    println!(
        "{}",
        serde_json::json!({
            "id": record.id,
            "owner_role": record.owner_role.as_str(),
            "name": record.name,
            "kind": record.kind.as_str(),
            "host": host,
            "port": port,
            "sync_mode": record.config.sync_mode().as_str(),
            "created": created,
        })
    );
    Ok(())
}

fn load_config_without_signing_key(db_url: &str) -> Result<Config> {
    let config_path = std::env::var("LIFECONTEXT_MCP_CONFIG")
        .unwrap_or_else(|_| "/etc/lifecontext/mcp.toml".to_string());
    let toml_str = fs::read_to_string(&config_path)
        .with_context(|| format!("failed to read config file {config_path}"))?;
    let secrets = RuntimeSecrets {
        db_url: SecretString::from(normalize_database_url(db_url)),
        oauth_signing_key_pem: SecretString::from(String::new()),
        oauth_signing_key_path: None,
        sources_key: None,
        sources_key_path: None,
    };
    Config::from_toml_and_secrets(&toml_str, secrets)
}

fn load_bind_addr_from_config() -> Option<SocketAddr> {
    let config_path = std::env::var("LIFECONTEXT_MCP_CONFIG")
        .unwrap_or_else(|_| "/etc/lifecontext/mcp.toml".to_string());
    let toml_str = fs::read_to_string(config_path).ok()?;
    let secrets = RuntimeSecrets {
        db_url: SecretString::from(String::new()),
        oauth_signing_key_pem: SecretString::from(String::new()),
        oauth_signing_key_path: None,
        sources_key: None,
        sources_key_path: None,
    };
    Config::from_toml_and_secrets(&toml_str, secrets)
        .ok()
        .map(|c| c.server.bind_addr)
}

fn resolve_db_url_for_cli() -> Result<String> {
    if let Ok(path) = std::env::var("LIFECONTEXT_DB_URL_FILE")
        && !path.trim().is_empty()
    {
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("failed to read LIFECONTEXT_DB_URL_FILE at {path}"))?;
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Ok(normalize_database_url(trimmed));
        }
    }
    for var in ["LIFECONTEXT_DB_URL", "DATABASE_URL"] {
        if let Ok(val) = std::env::var(var)
            && !val.trim().is_empty()
        {
            return Ok(normalize_database_url(val.trim()));
        }
    }
    bail!("missing LIFECONTEXT_DB_URL_FILE, LIFECONTEXT_DB_URL, or DATABASE_URL")
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => tracing::info!("received SIGINT, shutting down"),
        () = terminate => tracing::info!("received SIGTERM, shutting down"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_sources_user_and_source_flags_conflict() {
        assert!(
            Cli::try_parse_from(["lifecontext-mcp", "sync-sources", "--user", "alice"]).is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "lifecontext-mcp",
                "sync-sources",
                "--source",
                "01950000-0000-7000-8000-000000000001"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "lifecontext-mcp",
                "sync-sources",
                "--user",
                "alice",
                "--source",
                "01950000-0000-7000-8000-000000000001"
            ])
            .is_err()
        );
    }

    #[test]
    fn upsert_source_cli_requires_password_stdin_and_defaults_to_manual() -> anyhow::Result<()> {
        let parsed = Cli::try_parse_from([
            "lifecontext-mcp",
            "upsert-source",
            "--user",
            "alice",
            "--name",
            "Personal Gmail",
            "--host",
            "imap.gmail.com",
            "--username",
            "alice@example.com",
            "--password-stdin",
            "--folder",
            "INBOX",
            "--folder",
            "Receipts",
            "--tag",
            "email",
            "--tag",
            "gmail",
        ])?;

        match parsed.command {
            Command::UpsertSource(args) => {
                assert_eq!(args.user, "alice");
                assert_eq!(args.port, 993);
                assert_eq!(args.tls_mode, "implicit");
                assert_eq!(args.sync_mode, "manual");
                assert!(args.password_stdin);
                assert!(args.save_attachments);
                assert!(!args.no_test);
                assert_eq!(args.folders, vec!["INBOX", "Receipts"]);
                assert_eq!(args.tags, vec!["email", "gmail"]);
            }
            _ => panic!("expected UpsertSource command"),
        }

        // Rejects missing --password-stdin
        assert!(
            Cli::try_parse_from([
                "lifecontext-mcp",
                "upsert-source",
                "--user",
                "alice",
                "--name",
                "Gmail",
                "--host",
                "imap.gmail.com",
                "--username",
                "alice@example.com",
            ])
            .is_err()
        );

        // Rejects plaintext --password flag
        assert!(
            Cli::try_parse_from([
                "lifecontext-mcp",
                "upsert-source",
                "--user",
                "alice",
                "--name",
                "Gmail",
                "--host",
                "imap.gmail.com",
                "--username",
                "alice@example.com",
                "--password",
                "secret",
            ])
            .is_err()
        );
        Ok(())
    }
}
