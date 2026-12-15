use std::fs;
use std::io::Read as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{ArgAction, ArgGroup, Args, Parser, Subcommand};
use lifecontext::blobs_cli::{
    DEFAULT_ROTATE_GEN_CONCURRENCY, RecoverBlobFromS3Options, RecoverBlobOfflineOptions,
    RotateGenReencryptOptions, VerifyBlobsOptions, lookup_optional_identities_from_env,
    run_keys_drain_uploads, run_keys_init, run_keys_rewrap, run_keys_rotate_gen_init,
    run_keys_rotate_gen_reencrypt, run_recover_blob_from_s3, run_recover_blob_offline,
    run_verify_blobs,
};
use lifecontext::config::{
    Config, DbRole, RuntimeSecrets, normalize_database_url, resolve_config_path,
};
use lifecontext::db::DbPools;
use lifecontext::doctor::run_doctor;
use lifecontext::files::{
    DEFAULT_MIGRATE_CONCURRENCY, FilesState, GcBlobsOptions, InMemoryCapabilityStore,
    MigrateBlobsOptions, MultipartUploadService, ParsedIdentities, S3BlobStore, S3Client,
    StoreRegistry, run_gc_blobs_with_options, run_migrate_blobs, run_s3_provider_qualification,
};
use lifecontext::oauth::{OAuthState, revoke_all_tokens, revoke_user_tokens};
use lifecontext::server::{ServerComponents, build_app};
use lifecontext::sources::store::{
    create_source_with_limit, list_user_sources, update_source_tx, validate_source_name,
};
use lifecontext::sources::{
    CredentialUpdate, EndpointBinding, ImapCredentials, ImapSourceConfig, ImapTlsMode,
    ImapTransport as _, LiveImapTransport, SourceAuditActor, SourceAuditMeta, SourceCipher,
    SourceConfig, SourceDraftStore, SourceSyncEngine, SourcesState, SyncMode,
};
use lifecontext::types::{BlobStore, CapabilityStore};
use lifecontext::validated::{BlobId, S3Prefix, StoreId, StoreName, UserId};
use lifecontext::{BootstrapArgs, DatabaseUrlArg, RevertArgs, UsersArgs};
use secrecy::SecretString;
use sqlx::Row as _;
use sqlx::postgres::PgPoolOptions;
use tracing_subscriber::EnvFilter;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "lifecontext",
    about = "Personal & family context vault server, OAuth 2.1 broker, Web Console, and PostgreSQL administration CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start the HTTP MCP server, OAuth 2.1 broker, and file gateway
    Serve,
    /// Apply all pending sqlx migrations (must run as DB owner `context`)
    Migrate(DatabaseUrlArg),
    /// Revert applied sqlx migrations (must run as DB owner `context`; requires --yes)
    Revert(RevertArgs),
    /// Print static 4-role PostgreSQL 18 bootstrap SQL to stdout (pipe to `psql -U postgres`)
    RolesSql,
    /// Show applied and pending sqlx migrations
    Status(DatabaseUrlArg),
    /// Verify database connection, schema objects, and static 4-role setup
    Check(DatabaseUrlArg),
    /// Create the initial admin user and print a one-time /invite/<token> URL (must run as `context`)
    Bootstrap(BootstrapArgs),
    /// Manage SQL user accounts, invites, and session revocations (must run as `context`)
    Users(UsersArgs),
    /// Reap unreferenced orphan blobs across local and S3 stores (must run as DB owner `context`)
    GcBlobs(GcBlobsArgs),
    /// Copy blobs between configured stores (`local`, S3) without deleting source blobs (must run as `context`)
    MigrateBlobs(MigrateBlobsArgs),
    /// Run S3 provider qualification probes (conditional CAS, Range+If-Match, multipart, ListV2, DeleteObjects)
    S3Qualify(S3QualifyArgs),
    /// Bump tokens_valid_after and revoke active OAuth 2.1 refresh tokens
    Revoke(RevokeArgs),
    /// Probe local /healthz endpoint (for distroless container healthchecks)
    Healthcheck {
        /// Local server bind address to probe (defaults to LIFECONTEXT_BIND_ADDR or config bind_addr)
        #[arg(long, env = "LIFECONTEXT_BIND_ADDR")]
        addr: Option<SocketAddr>,
    },
    /// Run 5-point startup diagnostics (config, Postgres RLS, blob stores, OIDC JWKS, OAuth broker)
    Doctor,
    /// Manage encrypted S3 store generation keys (`init`, `rewrap`, `rotate-gen`, `drain-uploads`)
    Keys(KeysArgs),
    /// Verify encrypted S3 blobs referenced in vault.files (must run as DB owner `context`)
    VerifyBlobs(VerifyBlobsArgs),
    /// Decrypt an LCB2 blob offline from disk or directly from S3 (zero Postgres dependency)
    RecoverBlob(RecoverBlobArgs),
    /// Run a one-shot incremental sync of enabled email sources
    SyncSources(SyncSourcesArgs),
    /// Create or update an encrypted IMAP email source for a user (password read strictly from stdin)
    UpsertSource(UpsertSourceArgs),
}

#[derive(Args)]
struct KeysArgs {
    /// Configured S3 store name from `[files.stores.<name>]`
    #[arg(long)]
    store: String,
    #[command(subcommand)]
    action: KeysAction,
}

#[derive(Subcommand)]
enum KeysAction {
    /// Initialize generation 1 in bootstrap mode, upload keys/gen-1.age with If-None-Match: *, and print TOML snippet
    Init {
        /// Optional age private identity file (owner-only) for round-trip decryption verification
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Allow minting a fresh store_id even when config.toml already configures store_id or generations
        #[arg(long)]
        force: bool,
    },
    /// Re-wrap generation key(s) to current PQ recipients using strict If-Match CAS
    Rewrap(KeysRewrapArgs),
    /// Mint a new generation (`--init-only`) or re-encrypt blobs from `--from <X>` to `--to <Y>` (Playbook B)
    RotateGen(KeysRotateGenArgs),
    /// Drain/abort non-terminal multipart upload sessions for this store (Playbook B Barrier Step 2 / Restore Step 5)
    DrainUploads(KeysDrainUploadsArgs),
}

#[derive(Args)]
#[command(group(
    ArgGroup::new("mode")
        .required(true)
        .args(["init_only", "from"])
))]
struct KeysRotateGenArgs {
    /// Mint and upload the next generation key (`keys/gen-<Y>.age`) with `If-None-Match: *` without touching blobs
    #[arg(
        long,
        conflicts_with_all = ["from", "to", "concurrency", "dry_run", "database_url"]
    )]
    init_only: bool,
    /// Optional owner-only age private identity file for `--init-only` round-trip decryption verification
    #[arg(long, conflicts_with_all = ["from", "to", "concurrency", "dry_run", "database_url"])]
    identity: Option<PathBuf>,
    /// Source generation ID to re-encrypt off (requires `--to`; must run as DB owner `context`)
    #[arg(long, requires = "to", conflicts_with = "init_only")]
    from: Option<u32>,
    /// Target generation ID to re-encrypt onto (requires `--from`; must equal configured `active_gen`)
    #[arg(long, requires = "from", conflicts_with = "init_only")]
    to: Option<u32>,
    /// Bounded concurrent row re-encryption workers (`1..=16`, default `4`)
    #[arg(long, conflicts_with = "init_only")]
    concurrency: Option<usize>,
    /// Inspect 160-byte EOF footers and report matching rows without writing S3 or PostgreSQL
    #[arg(long, conflicts_with = "init_only")]
    dry_run: bool,
    /// PostgreSQL owner (`context`) connection URL for `--from`/`--to` mode (defaults to DATABASE_URL or DATABASE_URL_FILE)
    #[arg(long, conflicts_with = "init_only")]
    database_url: Option<String>,
}

#[derive(Args)]
struct KeysDrainUploadsArgs {
    #[command(flatten)]
    target: KeysDrainUploadsTarget,
    #[command(flatten)]
    db: DatabaseUrlArg,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct KeysDrainUploadsTarget {
    /// Drain/abort non-terminal uploads pinned to a specific generation ID
    #[arg(long = "gen")]
    gen_id: Option<u32>,
    /// Drain/abort all non-terminal uploads for this store regardless of generation ID
    #[arg(long)]
    all_gens: bool,
}

#[derive(Args)]
struct GcBlobsArgs {
    /// Sweep only this configured store name (mutually exclusive with `--all-stores`; defaults to all stores)
    #[arg(long, conflicts_with = "all_stores")]
    store: Option<String>,
    /// Sweep all configured local and S3 stores (default when neither flag is supplied)
    #[arg(long, conflicts_with = "store")]
    all_stores: bool,
    /// Minimum orphan age in hours before deletion (defaults to `max(24h, files.multipart_session_ttl_secs)`)
    #[arg(long)]
    grace_hours: Option<u64>,
    /// Explicitly permit `--grace-hours` below `max(24h, files.multipart_session_ttl_secs)` ONLY after quiescing live uploads, `migrate-blobs`, and `rotate-gen`
    #[arg(long)]
    allow_short_grace: bool,
    /// Report eligible orphan counts and bytes without deleting anything
    #[arg(long)]
    dry_run: bool,
    #[command(flatten)]
    db: DatabaseUrlArg,
}

#[derive(Args)]
struct MigrateBlobsArgs {
    /// Source configured store name (e.g. `local`, `myb2`, `my_r2`)
    #[arg(long)]
    from: String,
    /// Destination configured store name (e.g. `myb2`, `my_r2`, `local`)
    #[arg(long)]
    to: String,
    /// Run preflight checks and count candidate rows without copying blobs or modifying PostgreSQL
    #[arg(long)]
    dry_run: bool,
    /// Perform full destination readback decryption and SHA-256 verification after each copy
    #[arg(long)]
    verify: bool,
    /// Bounded concurrent row migration workers (`1..=16`, default `4`)
    #[arg(long, default_value_t = DEFAULT_MIGRATE_CONCURRENCY)]
    concurrency: usize,
    #[command(flatten)]
    db: DatabaseUrlArg,
}

#[derive(Args)]
struct S3QualifyArgs {
    /// Configured S3 store name from `[files.stores.<name>]`
    #[arg(long)]
    store: String,
    /// Optional probe key prefix inside the bucket (defaults to `<store.prefix>/_qualify`)
    #[arg(long)]
    prefix: Option<String>,
}

#[derive(Args)]
struct KeysRewrapArgs {
    #[command(flatten)]
    target: KeysRewrapTarget,
    /// Override age private identity file (owner-only permissions; ignores env identities)
    #[arg(long)]
    identity: Option<PathBuf>,
    /// Skip pre-PUT round-trip decryption check against loaded identities (escape hatch when rotating a separate offline key)
    #[arg(long)]
    skip_roundtrip_check: bool,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct KeysRewrapTarget {
    /// Re-wrap a single generation ID
    #[arg(long = "gen")]
    gen_id: Option<u32>,
    /// Re-wrap every generation listed in `[files.stores.<name>.encryption].generations`
    #[arg(long)]
    all: bool,
}

#[derive(Args)]
struct VerifyBlobsArgs {
    #[command(flatten)]
    target: VerifyBlobsTarget,
    /// Randomly sample N files in vault.files per targeted store
    #[arg(long, conflicts_with = "all")]
    sample: Option<u64>,
    /// Verify all files in vault.files per targeted store (default)
    #[arg(long, conflicts_with = "sample")]
    all: bool,
    /// Authenticate only the 160-byte EOF footer without streaming full encrypted payload
    #[arg(long)]
    headers_only: bool,
    /// Fail if any verified blob still uses the specified generation ID
    #[arg(long)]
    forbid_gen: Option<u32>,
    #[command(flatten)]
    db: DatabaseUrlArg,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct VerifyBlobsTarget {
    /// Configured S3 store name from `[files.stores.<name>]`
    #[arg(long)]
    store: Option<String>,
    /// Verify every configured S3 store in deterministic sorted order
    #[arg(long)]
    all_stores: bool,
}

#[derive(Args)]
#[command(group(
    ArgGroup::new("source")
        .required(true)
        .args(["store", "key_file"])
))]
struct RecoverBlobArgs {
    /// Configured S3 store name for direct S3 streaming recovery (zero Postgres; mutually exclusive with offline `--key-file`/`--store-id`/`--input`)
    #[arg(long, conflicts_with_all = ["key_file", "store_id", "input"])]
    store: Option<String>,
    /// Path to generation key envelope file (`gen-<N>.age`, standalone offline mode)
    #[arg(
        long,
        alias = "gen-file",
        conflicts_with = "store",
        requires_all = ["identity", "store_id", "input"]
    )]
    key_file: Option<PathBuf>,
    /// Path to owner-only age private identity file (required in offline mode; optional override in `--store` mode)
    #[arg(long)]
    identity: Option<PathBuf>,
    /// Immutable store UUIDv7 (`store_id`, standalone offline mode)
    #[arg(
        long,
        conflicts_with = "store",
        requires_all = ["key_file", "identity", "input"]
    )]
    store_id: Option<String>,
    /// Blob UUIDv7 (`blob_id`)
    #[arg(long)]
    blob_id: String,
    /// Path to raw encrypted LCB2 blob file (standalone offline mode)
    #[arg(
        long,
        conflicts_with = "store",
        requires_all = ["key_file", "identity", "store_id"]
    )]
    input: Option<PathBuf>,
    /// Path where verified plaintext will be written (refuses to overwrite existing files)
    #[arg(long)]
    output: PathBuf,
}

#[derive(Args)]
struct UpsertSourceArgs {
    /// Username owning this source (must be enabled in `context.users`)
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
        Command::Migrate(arg) => {
            let url = lifecontext::resolve_owner_database_url(arg.database_url.as_deref())?;
            let pool = lifecontext::connect(&url).await?;
            let res = lifecontext::cmd_migrate(&pool).await;
            pool.close().await;
            res
        }
        Command::Revert(args) => {
            let url = lifecontext::resolve_owner_database_url(args.database_url.as_deref())?;
            let pool = lifecontext::connect(&url).await?;
            let res = lifecontext::cmd_revert(&pool, &args).await;
            pool.close().await;
            res
        }
        Command::RolesSql => {
            print!("{}", lifecontext::ROLES_SQL);
            Ok(())
        }
        Command::Status(arg) => {
            let url = lifecontext::resolve_owner_database_url(arg.database_url.as_deref())?;
            let pool = lifecontext::connect(&url).await?;
            let res = lifecontext::cmd_status(&pool).await;
            pool.close().await;
            res
        }
        Command::Check(arg) => {
            let url = lifecontext::resolve_owner_database_url(arg.database_url.as_deref())?;
            let pool = lifecontext::connect(&url).await?;
            let res = lifecontext::cmd_check(&pool).await;
            pool.close().await;
            res
        }
        Command::Bootstrap(args) => lifecontext::run_bootstrap_cmd(args, None).await,
        Command::Users(args) => lifecontext::run_users_cmd(args, None).await,
        Command::GcBlobs(args) => cmd_gc_blobs(args).await,
        Command::MigrateBlobs(args) => cmd_migrate_blobs(args).await,
        Command::S3Qualify(args) => cmd_s3_qualify(args).await,
        Command::Revoke(args) => cmd_revoke(args).await,
        Command::Healthcheck { addr } => cmd_healthcheck(addr).await,
        Command::Doctor => cmd_doctor().await,
        Command::Keys(args) => cmd_keys(args).await,
        Command::VerifyBlobs(args) => cmd_verify_blobs(args).await,
        Command::RecoverBlob(args) => cmd_recover_blob(args).await,
        Command::SyncSources(args) => cmd_sync_sources(args).await,
        Command::UpsertSource(args) => cmd_upsert_source(args).await,
    }
}

fn init_tracing() {
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,lifecontext=info,lifecontext_mcp=info,sqlx=warn"));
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

    let mut config = Config::load_from_env_with_keygen(true)?;
    let signing_key = config.verify_runtime_prereqs()?;
    let pools = DbPools::connect(&config).await?;
    let enabled_users = pools.boot_self_check().await?;
    if config.sources.enabled {
        pools.verify_ingest_schema().await?;
    }

    let store_registry = Arc::new(StoreRegistry::open_from_config(&config).await?);
    let blobs: Arc<dyn BlobStore> = store_registry.clone();
    // Drop and zeroize all raw age private identities immediately after eager boot validation.
    config.secrets.drop_store_identities();
    let config = Arc::new(config);
    let caps: Arc<dyn CapabilityStore> =
        Arc::new(InMemoryCapabilityStore::from_config(&config.files));
    let oauth = Arc::new(OAuthState::new(config.clone(), pools.clone(), signing_key)?);
    // Bind '__legacy__' issuer rows ONLY after OIDC Discovery validates the sole configured issuer.
    oauth.enable_legacy_issuer_binding();
    for (provider_id, issuer, res) in oauth.discover_all_oidc_providers().await {
        if let Err(err) = res {
            tracing::warn!(
                provider_id = %provider_id,
                error = format!("{err:#}"),
                issuer = %issuer,
                "OIDC Discovery unavailable at startup; will retry on first login"
            );
        }
    }
    let transfer_semaphore = Arc::new(tokio::sync::Semaphore::new(
        config.files.max_concurrent_transfers,
    ));
    let multipart = Arc::new(MultipartUploadService::new(
        config.clone(),
        pools.clone(),
        Some(store_registry),
        transfer_semaphore,
    ));
    let files = Arc::new(FilesState::with_multipart(
        config.clone(),
        pools.clone(),
        caps.clone(),
        blobs.clone(),
        multipart.clone(),
    ));

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let sweeper_handle = tokio::spawn(
        multipart
            .clone()
            .run_background_sweeper(Duration::from_secs(3600), shutdown_rx.clone()),
    );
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
            multipart: multipart.clone(),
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
            multipart: multipart.clone(),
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
        "lifecontext listening"
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("HTTP server exited with error")?;

    let _ = shutdown_tx.send(true);
    let _ = sweeper_handle.await;
    if let Some(handle) = sync_handle {
        let _ = handle.await;
    }

    tracing::info!("draining database pools");
    pools.close().await;
    Ok(())
}

async fn cmd_gc_blobs(args: GcBlobsArgs) -> Result<()> {
    let url = lifecontext::resolve_owner_database_url(args.db.database_url.as_deref())?;
    let store_filter = match args.store {
        Some(ref raw) => Some(
            StoreName::parse_strict(raw)
                .map_err(|e| anyhow::anyhow!("invalid --store {raw:?}: {e}"))?,
        ),
        None => None,
    };
    let grace_period = match args.grace_hours {
        Some(hours) => {
            let secs = hours
                .checked_mul(3600)
                .context("--grace-hours value overflows u64 seconds")?;
            Some(Duration::from_secs(secs))
        }
        None => None,
    };

    // Identity-free least-privilege config load: zero OAuth signing key and zero age identities.
    let config = Config::load_for_blobs_cli(&url, false, store_filter.as_ref())?;
    let opts = GcBlobsOptions {
        all_stores: store_filter.is_none(),
        store: store_filter,
        grace_period,
        allow_short_grace: args.allow_short_grace,
        dry_run: args.dry_run,
    };
    let report = run_gc_blobs_with_options(&config, &url, opts).await?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    if report.totals.failed > 0 {
        bail!(
            "gc-blobs reported {} failed deletion(s) across {} store(s)",
            report.totals.failed,
            report.stores.len()
        );
    }
    Ok(())
}

async fn cmd_migrate_blobs(args: MigrateBlobsArgs) -> Result<()> {
    let from_store = StoreName::parse_strict(&args.from)
        .map_err(|e| anyhow::anyhow!("invalid --from {:?}: {e}", args.from))?;
    let to_store = StoreName::parse_strict(&args.to)
        .map_err(|e| anyhow::anyhow!("invalid --to {:?}: {e}", args.to))?;
    let url = lifecontext::resolve_owner_database_url(args.db.database_url.as_deref())?;

    let mut config = Config::load_for_blobs_cli(&url, true, None)?;
    let registry = StoreRegistry::open_from_config(&config).await?;
    // Drop and zeroize all raw age private identities immediately after opening stores.
    config.secrets.drop_store_identities();

    let pool = lifecontext::connect(&url).await?;
    let report = run_migrate_blobs(
        &registry,
        &config,
        &pool,
        MigrateBlobsOptions {
            from_store,
            to_store,
            dry_run: args.dry_run,
            verify: args.verify,
            concurrency: args.concurrency,
        },
    )
    .await;
    pool.close().await;

    let report = report?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    if report.failed > 0 {
        bail!(
            "migrate-blobs failed for {} of {} candidate(s) ({} -> {})",
            report.failed,
            report.total_candidates,
            report.from_store,
            report.to_store
        );
    }
    Ok(())
}

async fn cmd_s3_qualify(args: S3QualifyArgs) -> Result<()> {
    let store_name = StoreName::parse_strict(&args.store)
        .map_err(|e| anyhow::anyhow!("invalid --store {:?}: {e}", args.store))?;
    // Works pre-init (bootstrap mode), post-init, and on legacy-read-only stores without age identities.
    let bundle = Config::load_for_s3_qualify(&store_name)?;
    let client = S3Client::new(&bundle.store, &bundle.credentials).with_context(|| {
        format!(
            "failed initializing S3 client for store {:?}",
            bundle.store_name
        )
    })?;
    let probe_prefix = match args.prefix {
        Some(ref raw) => {
            let validated = S3Prefix::try_new(raw)
                .map_err(|e| anyhow::anyhow!("invalid --prefix {raw:?}: {e}"))?;
            validated.as_str().to_string()
        }
        None => bundle.store.prefix.join_key("_qualify"),
    };
    let report = run_s3_provider_qualification(&client, &probe_prefix).await?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "store_name": bundle.store_name.as_str(),
            "endpoint": bundle.store.endpoint,
            "bucket": bundle.store.bucket.as_str(),
            "probe_prefix": probe_prefix,
            "conditional_put": report.conditional_put,
            "passed": true,
        }))?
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

    let current_usr: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(&pool)
        .await
        .context("failed querying current_user for revoke")?;

    let (users_updated, revoked) = if current_usr == "context" || current_usr == "postgres" {
        let target_username = if args.all {
            None
        } else if let Some(ref raw_user) = args.user {
            if let Ok(uid) = UserId::parse(raw_user) {
                let resolved: Option<String> =
                    sqlx::query_scalar("SELECT username FROM context.users WHERE id = $1")
                        .bind(uid.as_uuid())
                        .fetch_optional(&pool)
                        .await
                        .context("failed resolving user UUID in context.users")?;
                let Some(username) = resolved else {
                    bail!("user {:?} not found", uid.to_string());
                };
                Some(DbRole::parse(&username)?)
            } else {
                Some(DbRole::parse(raw_user)?)
            }
        } else {
            bail!("either --user <username|uuid> or --all must be specified");
        };
        let outcome =
            lifecontext::revoke_user_sessions(&pool, target_username.as_ref().map(DbRole::as_str))
                .await?;
        (outcome.users_updated, outcome.refresh_tokens_revoked)
    } else if args.all {
        let enabled_user_ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT user_id FROM mcp.users_ro WHERE enabled = TRUE ORDER BY username ASC",
        )
        .fetch_all(&pool)
        .await
        .context("failed reading enabled users from mcp.users_ro")?;

        let mut total_revoked = 0u64;
        for raw_uid in &enabled_user_ids {
            let user_id =
                UserId::from_non_nil(*raw_uid).context("invalid/nil user_id in mcp.users_ro")?;
            total_revoked =
                total_revoked.saturating_add(revoke_sessions_via_proxy_rpc(&pool, user_id).await?);
        }
        // Also sweep any remaining refresh tokens (e.g. for disabled users).
        total_revoked = total_revoked.saturating_add(revoke_all_tokens(&pool).await?);
        (enabled_user_ids.len() as u64, total_revoked)
    } else if let Some(raw_user) = args.user {
        let row = if let Ok(uid) = UserId::parse(&raw_user) {
            sqlx::query("SELECT user_id, enabled FROM mcp.users_ro WHERE user_id = $1")
                .bind(uid.as_uuid())
                .fetch_optional(&pool)
                .await
                .context("failed checking user UUID in mcp.users_ro")?
        } else {
            let role = DbRole::parse(&raw_user)?;
            sqlx::query("SELECT user_id, enabled FROM mcp.users_ro WHERE username = $1")
                .bind(role.as_str())
                .fetch_optional(&pool)
                .await
                .context("failed checking user in mcp.users_ro")?
        };

        let Some(row) = row else {
            bail!("user {:?} not found", raw_user.trim());
        };
        let raw_uid: Uuid = row.get("user_id");
        let user_id =
            UserId::from_non_nil(raw_uid).context("invalid/nil user_id in mcp.users_ro")?;
        let is_enabled: bool = row.get("enabled");

        let mut revoked_cnt = 0u64;
        let users_cnt = if is_enabled {
            revoked_cnt =
                revoked_cnt.saturating_add(revoke_sessions_via_proxy_rpc(&pool, user_id).await?);
            1
        } else {
            0
        };
        revoked_cnt = revoked_cnt.saturating_add(revoke_user_tokens(&pool, user_id).await?);
        (users_cnt, revoked_cnt)
    } else {
        bail!("either --user <username|uuid> or --all must be specified");
    };

    pool.close().await;
    println!(
        "Invalidated sessions for {users_updated} user(s) and revoked {revoked} active refresh token(s)."
    );
    Ok(())
}

async fn revoke_sessions_via_proxy_rpc(pool: &sqlx::PgPool, user_id: UserId) -> Result<u64> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "SELECT
           pg_catalog.set_config('role', 'lifecontext_user', true),
           pg_catalog.set_config('lifecontext.user_id', $1, true),
           pg_catalog.set_config('search_path', 'pg_catalog, context, public', true),
           pg_catalog.set_config('lifecontext.actor', 'lifecontext-cli', true),
           pg_catalog.set_config('lifecontext.reason', 'CLI revoke', true)",
    )
    .bind(user_id.to_string())
    .execute(&mut *tx)
    .await?;

    let revoked: i64 = sqlx::query_scalar("SELECT context.revoke_user_sessions($1)")
        .bind(user_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(revoked.max(0) as u64)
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

async fn cmd_keys(args: KeysArgs) -> Result<()> {
    let store_name = StoreName::parse_strict(&args.store)
        .map_err(|e| anyhow::anyhow!("invalid --store {:?}: {e}", args.store))?;
    match args.action {
        KeysAction::Init { identity, force } => {
            let bundle = Config::load_for_keys_init(&store_name)?;
            let verify_identities = if let Some(ref path) = identity {
                Some(ParsedIdentities::from_file(path, false).with_context(|| {
                    format!("failed reading --identity file {}", path.display())
                })?)
            } else {
                lookup_optional_identities_from_env(&store_name)?
            };
            let outcome = run_keys_init(&bundle, verify_identities.as_ref(), force).await?;
            drop(verify_identities);
            let verify_note = if outcome.roundtrip_verified {
                "round-trip decryption verified"
            } else {
                "round-trip decryption skipped (no identity configured yet)"
            };
            eprintln!(
                "Initialized store {:?}: uploaded {} ({} bytes, etag={}, recipients={}, {verify_note}).",
                outcome.store_name,
                outcome.object_key,
                outcome.envelope_bytes,
                outcome.etag,
                outcome.recipient_count
            );
            eprintln!("Add the following block to config.toml:\n");
            print!(
                "{}",
                outcome.render_toml_snippet(&bundle.store.encryption.recipients)
            );
            Ok(())
        }
        KeysAction::Rewrap(rewrap_args) => {
            let bundle = Config::load_s3_store_for_cli(&store_name)?;
            let target_gen = if rewrap_args.target.all {
                None
            } else {
                rewrap_args.target.gen_id
            };
            let outcome = run_keys_rewrap(
                &bundle,
                target_gen,
                rewrap_args.identity.as_deref(),
                rewrap_args.skip_roundtrip_check,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&outcome)?);
            Ok(())
        }
        KeysAction::RotateGen(rotate_args) => {
            let mut bundle = Config::load_s3_store_for_cli(&store_name)?;
            if rotate_args.init_only {
                let verify_identities = if let Some(ref path) = rotate_args.identity {
                    Some(ParsedIdentities::from_file(path, false).with_context(|| {
                        format!("failed reading --identity file {}", path.display())
                    })?)
                } else if let Some(ref raw) = bundle.identities {
                    use secrecy::ExposeSecret as _;
                    Some(
                        ParsedIdentities::parse(raw.expose_secret(), false).with_context(|| {
                            format!(
                                "failed parsing age private identities for store {:?}",
                                bundle.store_name
                            )
                        })?,
                    )
                } else {
                    lookup_optional_identities_from_env(&store_name)?
                };
                // Drop raw identity secret immediately after parsing.
                bundle.identities = None;
                let outcome = run_keys_rotate_gen_init(&bundle, verify_identities.as_ref()).await?;
                drop(verify_identities);
                let verify_note = if outcome.roundtrip_verified {
                    "round-trip decryption verified"
                } else {
                    "round-trip decryption skipped (no identity configured)"
                };
                eprintln!(
                    "Minted generation {} for store {:?}: uploaded {} ({} bytes, etag={}, recipients={}, {verify_note}).",
                    outcome.gen_id,
                    outcome.store_name,
                    outcome.object_key,
                    outcome.envelope_bytes,
                    outcome.etag,
                    outcome.recipient_count
                );
                print!("{}", outcome.render_toml_update_hint());
                return Ok(());
            }

            let from_gen = rotate_args
                .from
                .context("--from <X> is required when --init-only is not set")?;
            let to_gen = rotate_args
                .to
                .context("--to <Y> is required when --init-only is not set")?;
            let concurrency = rotate_args
                .concurrency
                .unwrap_or(DEFAULT_ROTATE_GEN_CONCURRENCY);

            let identities = bundle.identities.take().with_context(|| {
                format!(
                    "missing age private identities for store {:?} (set LIFECONTEXT_STORE_{}_IDENTITIES_FILE or LIFECONTEXT_BLOBS_IDENTITIES_FILE)",
                    bundle.store_name,
                    bundle.store_name.env_suffix()
                )
            })?;
            let s3_store = S3BlobStore::open(
                bundle.store_name,
                bundle.store,
                &bundle.files,
                &bundle.credentials,
                &identities,
            )
            .await?;
            // Drop and zeroize raw age private identities immediately after opening store.
            drop(identities);

            let db_url =
                lifecontext::resolve_owner_database_url(rotate_args.database_url.as_deref())?;
            let pool = lifecontext::connect(&db_url).await?;
            let report = run_keys_rotate_gen_reencrypt(
                &s3_store,
                &pool,
                RotateGenReencryptOptions {
                    from_gen,
                    to_gen,
                    concurrency,
                    dry_run: rotate_args.dry_run,
                },
            )
            .await;
            pool.close().await;

            let report = report?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if report.failed > 0 {
                bail!(
                    "keys rotate-gen failed for {} blob(s) in store {:?} (gen {} -> {})",
                    report.failed,
                    report.store_name,
                    report.from_gen,
                    report.to_gen
                );
            }
            Ok(())
        }
        KeysAction::DrainUploads(drain_args) => {
            let bundle = Config::load_s3_store_for_cli_no_identities(&store_name)?;
            let gen_filter = if drain_args.target.all_gens {
                None
            } else {
                drain_args.target.gen_id
            };
            let db_url =
                lifecontext::resolve_owner_database_url(drain_args.db.database_url.as_deref())?;
            let pool = lifecontext::connect(&db_url).await?;
            let report = run_keys_drain_uploads(&bundle, &pool, gen_filter).await;
            pool.close().await;

            let report = report?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if report.remaining_non_terminal > 0 {
                bail!(
                    "keys drain-uploads finished with {} remaining non-terminal upload(s) in store {:?}",
                    report.remaining_non_terminal,
                    report.store_name
                );
            }
            Ok(())
        }
    }
}

async fn cmd_verify_blobs(args: VerifyBlobsArgs) -> Result<()> {
    let opts = VerifyBlobsOptions {
        sample: args.sample,
        headers_only: args.headers_only,
        forbid_gen: args.forbid_gen,
    };
    let db_url = lifecontext::resolve_owner_database_url(args.db.database_url.as_deref())?;

    if let Some(ref raw_store) = args.target.store {
        let store_name = StoreName::parse_strict(raw_store)
            .map_err(|e| anyhow::anyhow!("invalid --store {raw_store:?}: {e}"))?;
        let mut bundle = Config::load_s3_store_for_cli(&store_name)?;
        let identities = bundle.identities.take().with_context(|| {
            format!(
                "missing age private identities for store {:?} (set LIFECONTEXT_STORE_{}_IDENTITIES_FILE or LIFECONTEXT_BLOBS_IDENTITIES_FILE)",
                bundle.store_name,
                bundle.store_name.env_suffix()
            )
        })?;
        let s3_store = S3BlobStore::open(
            bundle.store_name,
            bundle.store,
            &bundle.files,
            &bundle.credentials,
            &identities,
        )
        .await?;
        // Drop and zeroize raw age private identities immediately after opening store.
        drop(identities);

        let pool = lifecontext::connect(&db_url).await?;
        let report = run_verify_blobs(&s3_store, &pool, opts).await;
        pool.close().await;

        let report = report?;
        println!("{}", serde_json::to_string_pretty(&report)?);
        if report.failed > 0 {
            bail!(
                "verify-blobs failed for {} of {} blob(s) in store {:?}",
                report.failed,
                report.checked,
                report.store_name
            );
        }
        return Ok(());
    }

    // `--all-stores`: verify every configured S3 store in deterministic sorted order.
    let mut config = Config::load_for_blobs_cli(&db_url, true, None)?;
    let s3_names = config.files.s3_store_names();
    let mut opened = Vec::with_capacity(s3_names.len());
    for name in s3_names {
        let s3_cfg = config
            .files
            .s3_store(&name)
            .cloned()
            .with_context(|| format!("S3 store {name:?} missing from config"))?;
        let creds = config
            .secrets
            .s3_credentials(&name)
            .with_context(|| format!("missing S3 credentials for store {name:?}"))?;
        let identities = config
            .secrets
            .store_identities(&name)
            .with_context(|| format!("missing age private identities for store {name:?}"))?;
        let s3_store = S3BlobStore::open(name, s3_cfg, &config.files, creds, identities).await?;
        opened.push(s3_store);
    }
    config.secrets.drop_store_identities();

    let pool = lifecontext::connect(&db_url).await?;
    let mut reports = Vec::with_capacity(opened.len());
    let mut total_checked = 0u64;
    let mut total_verified = 0u64;
    let mut total_failed = 0u64;
    for s3_store in &opened {
        match run_verify_blobs(s3_store, &pool, opts.clone()).await {
            Ok(report) => {
                total_checked = total_checked.saturating_add(report.checked);
                total_verified = total_verified.saturating_add(report.verified);
                total_failed = total_failed.saturating_add(report.failed);
                reports.push(report);
            }
            Err(err) => {
                pool.close().await;
                return Err(err);
            }
        }
    }
    pool.close().await;

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "headers_only": opts.headers_only,
            "stores": reports,
            "total_checked": total_checked,
            "total_verified": total_verified,
            "total_failed": total_failed,
        }))?
    );
    if total_failed > 0 {
        bail!(
            "verify-blobs --all-stores failed for {total_failed} of {total_checked} blob(s) across {} store(s)",
            reports.len()
        );
    }
    Ok(())
}

async fn cmd_recover_blob(args: RecoverBlobArgs) -> Result<()> {
    let blob_id = BlobId::parse(&args.blob_id)
        .map_err(|e| anyhow::anyhow!("invalid --blob-id {:?}: {e}", args.blob_id))?;

    let info = if let Some(ref raw_store) = args.store {
        let store_name = StoreName::parse_strict(raw_store)
            .map_err(|e| anyhow::anyhow!("invalid --store {raw_store:?}: {e}"))?;
        let bundle = Config::load_s3_store_for_cli(&store_name)?;
        run_recover_blob_from_s3(
            &bundle,
            &RecoverBlobFromS3Options {
                blob_id,
                output_path: args.output,
                identity_override: args.identity,
            },
        )
        .await?
    } else {
        let key_file = args
            .key_file
            .context("--key-file is required in offline recover-blob mode")?;
        let identity_file = args
            .identity
            .context("--identity is required in offline recover-blob mode")?;
        let raw_store_id = args
            .store_id
            .context("--store-id is required in offline recover-blob mode")?;
        let input_path = args
            .input
            .context("--input is required in offline recover-blob mode")?;
        let store_id = StoreId::parse(&raw_store_id)
            .map_err(|e| anyhow::anyhow!("invalid --store-id {raw_store_id:?}: {e}"))?;

        run_recover_blob_offline(&RecoverBlobOfflineOptions {
            key_file,
            identity_file,
            store_id,
            blob_id,
            input_path,
            output_path: args.output,
        })?
    };

    println!(
        "{}",
        serde_json::json!({
            "store_id": info.store_id.to_string(),
            "gen_id": info.gen_id,
            "blob_id": info.blob_id.to_string(),
            "plaintext_len": info.plaintext_len,
            "plaintext_sha256": info.plaintext_sha256_hex,
        })
    );
    Ok(())
}

async fn cmd_sync_sources(args: SyncSourcesArgs) -> Result<()> {
    init_tracing();

    let mut config = Config::load_from_env()?;
    let key = config
        .secrets
        .parse_sources_key()?
        .context("sync-sources requires LIFECONTEXT_SOURCES_KEY_FILE or LIFECONTEXT_SOURCES_KEY")?;
    let _ = config.verify_runtime_prereqs()?;
    let pools = DbPools::connect(&config).await?;
    let _enabled_users = pools.boot_self_check().await?;
    pools.verify_ingest_schema().await?;

    let blobs: Arc<dyn BlobStore> = Arc::new(StoreRegistry::open_from_config(&config).await?);
    // Drop and zeroize all raw age private identities immediately after eager boot validation.
    config.secrets.drop_store_identities();
    let config = Arc::new(config);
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
        let user_filter = match args.user {
            Some(ref raw) => {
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
                    bail!("user {:?} not found in mcp.users_ro", raw.trim());
                };
                Some(u.user_id)
            }
            None => None,
        };
        let results = engine.sync_all_enabled(user_filter).await?;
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
                    eprintln!("[FAIL] {} ({}): {err}", src.name, src.owner_user_id);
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

    let raw_user = args.user.trim().to_string();
    let parsed_uid = UserId::parse(&raw_user).ok();
    let parsed_role = if parsed_uid.is_none() {
        Some(DbRole::parse(&raw_user)?)
    } else {
        None
    };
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
        bail!("sources.enabled is false in config.toml; enable [sources] before adding sources");
    }
    let key = config.secrets.parse_sources_key()?.context(
        "upsert-source requires LIFECONTEXT_SOURCES_KEY_FILE or LIFECONTEXT_SOURCES_KEY",
    )?;
    let _ = config.verify_runtime_prereqs()?;
    let pools = DbPools::connect(&config).await?;
    let enabled_users = pools.boot_self_check().await?;
    pools.verify_ingest_schema().await?;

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
        bail!("user {raw_user:?} is not an enabled user in mcp.users_ro");
    };
    let owner_user_id = owner_user.user_id;
    let owner_role = owner_user.username.clone();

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

    let existing = list_user_sources(pools.main_pool(), owner_user_id)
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
            owner_user_id,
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
        let aad_owner = owner_user_id.to_string();
        let binding = EndpointBinding {
            owner_role: &aad_owner,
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
            owner_user_id,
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
            "owner_user_id": record.owner_user_id,
            "owner_role": owner_role.as_str(),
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

fn load_bind_addr_from_config() -> Option<SocketAddr> {
    let config_path = resolve_config_path();
    let toml_str = fs::read_to_string(config_path).ok()?;
    let secrets = RuntimeSecrets {
        db_url: SecretString::from(String::new()),
        oauth_signing_key_pem: SecretString::from(String::new()),
        oauth_signing_key_path: None,
        oidc_client_secret: None,
        oidc_client_secret_path: None,
        oidc_client_secrets: Default::default(),
        oidc_client_secret_paths: Default::default(),
        sources_key: None,
        sources_key_path: None,
        store_secrets: Default::default(),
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
    use lifecontext::UsersCommand;

    use super::*;

    #[test]
    fn unified_cli_parses_all_server_maintenance_and_users_subcommands() -> anyhow::Result<()> {
        for argv in [
            vec!["lifecontext", "serve"],
            vec!["lifecontext", "doctor"],
            vec!["lifecontext", "healthcheck"],
            vec![
                "lifecontext",
                "migrate",
                "--database-url",
                "postgres://context@localhost/context",
            ],
            vec![
                "lifecontext",
                "status",
                "--database-url",
                "postgres://context@localhost/context",
            ],
            vec![
                "lifecontext",
                "check",
                "--database-url",
                "postgres://context@localhost/context",
            ],
            vec![
                "lifecontext",
                "gc-blobs",
                "--database-url",
                "postgres://context@localhost/context",
            ],
            vec!["lifecontext", "revoke", "--all"],
            vec!["lifecontext", "bootstrap", "--username", "alice"],
            vec!["lifecontext", "users", "list", "--json"],
            vec!["lifecontext", "users", "add", "bob", "--vault"],
            vec!["lifecontext", "users", "update", "bob", "--admin", "true"],
            vec!["lifecontext", "users", "disable", "bob"],
            vec!["lifecontext", "users", "enable", "bob"],
            vec!["lifecontext", "users", "revoke-sessions", "bob"],
            vec!["lifecontext", "users", "revoke-sessions", "--all"],
            vec![
                "lifecontext",
                "users",
                "invite",
                "bob",
                "--circle",
                "family",
            ],
        ] {
            assert!(
                Cli::try_parse_from(&argv).is_ok(),
                "expected CLI to parse {argv:?}"
            );
        }

        let parsed_boot = Cli::try_parse_from([
            "lifecontext",
            "bootstrap",
            "--username",
            "alice",
            "--display-name",
            "Alice",
            "--vault",
            "false",
            "--ttl-minutes",
            "30",
        ])?;
        match parsed_boot.command {
            Command::Bootstrap(args) => {
                assert_eq!(args.username, "alice");
                assert_eq!(args.display_name, "Alice");
                assert!(!args.vault);
                assert_eq!(args.ttl_minutes, 30);
            }
            _ => bail!("expected bootstrap"),
        }

        let parsed_inv = Cli::try_parse_from([
            "lifecontext",
            "users",
            "invite",
            "bob",
            "--circle",
            "family",
            "--circle",
            "home",
            "--ttl-hours",
            "48",
        ])?;
        match parsed_inv.command {
            Command::Users(UsersArgs {
                command: UsersCommand::Invite(inv),
                ..
            }) => {
                assert_eq!(inv.username, "bob");
                assert_eq!(inv.circles, vec!["family", "home"]);
                assert_eq!(inv.ttl_hours, 48);
            }
            _ => bail!("expected users invite"),
        }

        assert!(
            Cli::try_parse_from([
                "lifecontext",
                "users",
                "add",
                "bob",
                "--oidc-issuer",
                "https://id.example.com",
            ])
            .is_err(),
            "--oidc-issuer without --oidc-sub must fail"
        );

        let parsed_upd = Cli::try_parse_from([
            "lifecontext",
            "users",
            "update",
            "alice",
            "--rename",
            "alice_new",
            "--display-name",
            "Alice New",
            "--vault",
            "true",
        ])?;
        match parsed_upd.command {
            Command::Users(UsersArgs {
                command: UsersCommand::Update(upd),
                ..
            }) => {
                assert_eq!(upd.username, "alice");
                assert_eq!(upd.rename.as_deref(), Some("alice_new"));
                assert_eq!(upd.display_name.as_deref(), Some("Alice New"));
                assert_eq!(upd.vault, Some(true));
                assert_eq!(upd.admin, None);
            }
            _ => bail!("expected users update"),
        }
        Ok(())
    }

    #[test]
    fn sync_sources_user_and_source_flags_conflict() {
        assert!(Cli::try_parse_from(["lifecontext", "sync-sources", "--user", "alice"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "lifecontext",
                "sync-sources",
                "--source",
                "01950000-0000-7000-8000-000000000001"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "lifecontext",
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
            "lifecontext",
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
                "lifecontext",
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
                "lifecontext",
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

    #[test]
    fn roles_sql_and_revert_cli_parsing() -> Result<()> {
        let roles_cmd = Cli::try_parse_from(["lifecontext", "roles-sql"])?;
        assert!(matches!(roles_cmd.command, Command::RolesSql));

        let rev_default = Cli::try_parse_from(["lifecontext", "revert", "--dry-run"])?;
        match rev_default.command {
            Command::Revert(args) => {
                assert_eq!(args.steps, None);
                assert_eq!(args.to, None);
                assert!(args.dry_run);
                assert!(!args.yes);
            }
            _ => panic!("expected Revert command"),
        }

        let rev_to =
            Cli::try_parse_from(["lifecontext", "revert", "--to", "20261214000003", "--yes"])?;
        match rev_to.command {
            Command::Revert(args) => {
                assert_eq!(args.to, Some(20261214000003));
                assert!(args.yes);
            }
            _ => panic!("expected Revert command"),
        }

        // --steps and --to conflict
        assert!(
            Cli::try_parse_from([
                "lifecontext",
                "revert",
                "--steps",
                "1",
                "--to",
                "20261214000003",
            ])
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn phase1_s3_blob_cli_subcommands_parse_and_validate_flags() -> anyhow::Result<()> {
        for argv in [
            vec!["lifecontext", "keys", "--store", "myb2", "init"],
            vec![
                "lifecontext",
                "keys",
                "--store",
                "myb2",
                "init",
                "--identity",
                "/tmp/id.key",
            ],
            vec!["lifecontext", "keys", "--store", "myb2", "rewrap", "--all"],
            vec![
                "lifecontext",
                "keys",
                "--store",
                "myb2",
                "rewrap",
                "--gen",
                "1",
                "--identity",
                "/tmp/recovery.key",
            ],
            vec!["lifecontext", "verify-blobs", "--store", "myb2", "--all"],
            vec![
                "lifecontext",
                "verify-blobs",
                "--store",
                "myb2",
                "--sample",
                "25",
                "--headers-only",
                "--forbid-gen",
                "1",
            ],
            vec![
                "lifecontext",
                "recover-blob",
                "--key-file",
                "/tmp/gen-1.age",
                "--identity",
                "/tmp/recovery.key",
                "--store-id",
                "01950a1b-0000-7000-8000-000000000001",
                "--blob-id",
                "01950a1b-0000-7000-8000-000000000002",
                "--input",
                "/tmp/blob.lcb2",
                "--output",
                "/tmp/out.bin",
            ],
            vec![
                "lifecontext",
                "recover-blob",
                "--gen-file",
                "/tmp/gen-1.age",
                "--identity",
                "/tmp/recovery.key",
                "--store-id",
                "01950a1b-0000-7000-8000-000000000001",
                "--blob-id",
                "01950a1b-0000-7000-8000-000000000002",
                "--input",
                "/tmp/blob.lcb2",
                "--output",
                "/tmp/out.bin",
            ],
        ] {
            assert!(
                Cli::try_parse_from(&argv).is_ok(),
                "expected CLI to parse {argv:?}"
            );
        }

        // `keys rewrap` requires exactly one of `--gen` or `--all`
        assert!(Cli::try_parse_from(["lifecontext", "keys", "--store", "myb2", "rewrap"]).is_err());
        assert!(
            Cli::try_parse_from([
                "lifecontext",
                "keys",
                "--store",
                "myb2",
                "rewrap",
                "--gen",
                "1",
                "--all"
            ])
            .is_err()
        );
        // `verify-blobs` rejects conflicting `--sample` + `--all`
        assert!(
            Cli::try_parse_from([
                "lifecontext",
                "verify-blobs",
                "--store",
                "myb2",
                "--sample",
                "10",
                "--all"
            ])
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn phase3_s3_ops_cli_subcommands_parse_and_enforce_mutual_exclusion() -> anyhow::Result<()> {
        for argv in [
            // keys rotate-gen
            vec![
                "lifecontext",
                "keys",
                "--store",
                "myb2",
                "rotate-gen",
                "--init-only",
            ],
            vec![
                "lifecontext",
                "keys",
                "--store",
                "myb2",
                "rotate-gen",
                "--init-only",
                "--identity",
                "/tmp/id.key",
            ],
            vec![
                "lifecontext",
                "keys",
                "--store",
                "myb2",
                "rotate-gen",
                "--from",
                "1",
                "--to",
                "2",
                "--concurrency",
                "8",
                "--dry-run",
                "--database-url",
                "postgres://context@localhost/context",
            ],
            // keys drain-uploads
            vec![
                "lifecontext",
                "keys",
                "--store",
                "myb2",
                "drain-uploads",
                "--gen",
                "1",
            ],
            vec![
                "lifecontext",
                "keys",
                "--store",
                "myb2",
                "drain-uploads",
                "--all-gens",
                "--database-url",
                "postgres://context@localhost/context",
            ],
            // gc-blobs
            vec!["lifecontext", "gc-blobs"],
            vec![
                "lifecontext",
                "gc-blobs",
                "--store",
                "myb2",
                "--grace-hours",
                "0",
                "--allow-short-grace",
                "--dry-run",
            ],
            vec![
                "lifecontext",
                "gc-blobs",
                "--all-stores",
                "--grace-hours",
                "48",
            ],
            // migrate-blobs
            vec![
                "lifecontext",
                "migrate-blobs",
                "--from",
                "local",
                "--to",
                "myb2",
                "--dry-run",
                "--verify",
                "--concurrency",
                "4",
            ],
            // s3-qualify
            vec!["lifecontext", "s3-qualify", "--store", "myb2"],
            vec![
                "lifecontext",
                "s3-qualify",
                "--store",
                "myb2",
                "--prefix",
                "custom-probe",
            ],
            // verify-blobs --all-stores
            vec![
                "lifecontext",
                "verify-blobs",
                "--all-stores",
                "--headers-only",
                "--forbid-gen",
                "1",
            ],
            // recover-blob --store (direct S3 streaming)
            vec![
                "lifecontext",
                "recover-blob",
                "--store",
                "myb2",
                "--blob-id",
                "01950a1b-0000-7000-8000-000000000002",
                "--output",
                "/tmp/out.bin",
            ],
            vec![
                "lifecontext",
                "recover-blob",
                "--store",
                "myb2",
                "--blob-id",
                "01950a1b-0000-7000-8000-000000000002",
                "--identity",
                "/tmp/recovery.key",
                "--output",
                "/tmp/out.bin",
            ],
        ] {
            assert!(
                Cli::try_parse_from(&argv).is_ok(),
                "expected CLI to parse {argv:?}"
            );
        }

        // Invalid / conflicting combinations MUST fail
        for bad in [
            // rotate-gen requires either --init-only or --from+--to
            vec!["lifecontext", "keys", "--store", "myb2", "rotate-gen"],
            vec![
                "lifecontext",
                "keys",
                "--store",
                "myb2",
                "rotate-gen",
                "--from",
                "1",
            ],
            vec![
                "lifecontext",
                "keys",
                "--store",
                "myb2",
                "rotate-gen",
                "--to",
                "2",
            ],
            vec![
                "lifecontext",
                "keys",
                "--store",
                "myb2",
                "rotate-gen",
                "--init-only",
                "--from",
                "1",
                "--to",
                "2",
            ],
            vec![
                "lifecontext",
                "keys",
                "--store",
                "myb2",
                "rotate-gen",
                "--init-only",
                "--database-url",
                "postgres://context@localhost/context",
            ],
            vec![
                "lifecontext",
                "keys",
                "--store",
                "myb2",
                "rotate-gen",
                "--from",
                "1",
                "--to",
                "2",
                "--identity",
                "/tmp/id.key",
            ],
            // drain-uploads requires exactly one of --gen or --all-gens
            vec!["lifecontext", "keys", "--store", "myb2", "drain-uploads"],
            vec![
                "lifecontext",
                "keys",
                "--store",
                "myb2",
                "drain-uploads",
                "--gen",
                "1",
                "--all-gens",
            ],
            // gc-blobs rejects --store + --all-stores together
            vec!["lifecontext", "gc-blobs", "--store", "myb2", "--all-stores"],
            // verify-blobs requires exactly one of --store or --all-stores
            vec!["lifecontext", "verify-blobs"],
            vec![
                "lifecontext",
                "verify-blobs",
                "--store",
                "myb2",
                "--all-stores",
            ],
            // recover-blob rejects missing source or mixed --store + offline flags
            vec![
                "lifecontext",
                "recover-blob",
                "--blob-id",
                "01950a1b-0000-7000-8000-000000000002",
                "--output",
                "/tmp/out.bin",
            ],
            vec![
                "lifecontext",
                "recover-blob",
                "--store",
                "myb2",
                "--key-file",
                "/tmp/gen-1.age",
                "--blob-id",
                "01950a1b-0000-7000-8000-000000000002",
                "--output",
                "/tmp/out.bin",
            ],
            vec![
                "lifecontext",
                "recover-blob",
                "--store",
                "myb2",
                "--input",
                "/tmp/blob.lcb2",
                "--blob-id",
                "01950a1b-0000-7000-8000-000000000002",
                "--output",
                "/tmp/out.bin",
            ],
            vec![
                "lifecontext",
                "recover-blob",
                "--key-file",
                "/tmp/gen-1.age",
                "--blob-id",
                "01950a1b-0000-7000-8000-000000000002",
                "--output",
                "/tmp/out.bin",
            ],
        ] {
            assert!(
                Cli::try_parse_from(&bad).is_err(),
                "expected CLI to reject invalid flags {bad:?}"
            );
        }
        Ok(())
    }
}
