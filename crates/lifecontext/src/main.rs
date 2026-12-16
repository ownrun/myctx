use std::fs;
use std::io::Read as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{ArgAction, ArgGroup, Args, Parser, Subcommand};
use lifecontext::blobs_cli::{
    DEFAULT_ROTATE_GEN_CONCURRENCY, RecoverBlobFromStoreOptions, RecoverBlobOfflineOptions,
    RotateGenReencryptOptions, VerifyBlobsOptions, build_backup_manifest,
    lookup_optional_identities_from_env, open_encrypted_store_from_cli_bundle,
    run_keys_drain_uploads, run_keys_init_encrypted, run_keys_init_recover_existing,
    run_keys_inspect, run_keys_rewrap_encrypted, run_keys_rotate_gen_init_encrypted,
    run_keys_rotate_gen_reencrypt_encrypted, run_recover_blob_from_store, run_recover_blob_offline,
    run_verify_blobs_encrypted, validate_all_referenced_encrypted_stores,
};
use lifecontext::config::{Config, DbRole, RuntimeSecrets, resolve_config_path};
use lifecontext::console::SourcesState;
use lifecontext::db::DbPools;
use lifecontext::doctor::{format_zero_users_hint, run_doctor};
use lifecontext::files::{
    DEFAULT_MIGRATE_CONCURRENCY, FilesState, GcBlobsOptions, GcBlobsReport,
    InMemoryCapabilityStore, MigrateBlobsOptions, MultipartUploadService,
    open_registry_for_migrate_blobs, run_gc_blobs_with_options, run_migrate_blobs,
};
use lifecontext::oauth::OAuthState;
use lifecontext::server::{ServerComponents, build_app};
use lifecontext::sources::store::{
    create_source_with_limit, list_user_sources, update_source_tx, validate_source_name,
};
use lifecontext::sources::{
    CredentialUpdate, EndpointBinding, ImapCredentials, ImapSourceConfig, ImapTlsMode,
    ImapTransport as _, LiveImapTransport, SourceAuditActor, SourceAuditMeta, SourceCipher,
    SourceConfig, SourceDraftStore, SourceSyncEngine, SyncMode,
};
use lifecontext::types::CapabilityStore;
use lifecontext::validated::{BlobId, S3Prefix, StoreId, StoreName, UserId};
use lifecontext::{DatabaseUrlArg, OwnershipArgs, RevertArgs, SearchLanguagesArgs, UsersArgs};
use lifecontext_blobs::{
    BlobStore, ParsedIdentities, S3Client, StoreRegistry, run_local_filesystem_qualification,
    run_s3_provider_qualification,
};
use secrecy::SecretString;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "lifecontext",
    about = "Personal & family context vault server, external-AS RFC 9728 resource server, Web Console, and PostgreSQL administration CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start the HTTP MCP resource server, Web Console BFF, and file gateway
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
    /// Show or set the search languages (must run as DB owner `context`; `--set` reindexes every item)
    SearchLanguages(SearchLanguagesArgs),
    /// Manage SQL user accounts, identities, invites, merges, and session revocations (must run as `context`)
    Users(UsersArgs),
    /// Inspect and transfer circle/item ownership and locate orphaned resources (must run as `context`)
    Ownership(OwnershipArgs),
    /// Reap unreferenced orphan blobs across local and S3 stores (must run as DB owner `context`)
    GcBlobs(GcBlobsArgs),
    /// Copy blobs between configured stores (`local`, `local_enc`, S3) without deleting source blobs (must run as `context`)
    MigrateBlobs(MigrateBlobsArgs),
    /// Run S3 provider qualification probes (conditional CAS, Range+If-Match, multipart, ListV2, DeleteObjects)
    S3Qualify(S3QualifyArgs),
    /// Run local POSIX filesystem qualification probes (0700 perms, O_NOFOLLOW, flock, atomic linkat, fsync)
    LocalQualify(LocalQualifyArgs),
    /// Validate local store roots/markers/keys and emit read-only backup paths (JSON or --null)
    BackupManifest(BackupManifestArgs),
    /// Probe local /healthz endpoint (for distroless container healthchecks)
    Healthcheck {
        /// Local server bind address to probe (defaults to LIFECONTEXT_BIND_ADDR or config bind_addr)
        #[arg(long, env = "LIFECONTEXT_BIND_ADDR")]
        addr: Option<SocketAddr>,
    },
    /// Run 5-point read-only startup diagnostics (config, Postgres RLS, blob stores, OIDC JWKS, external AS)
    Doctor,
    /// Manage encrypted store generation keys (`init`, `inspect`, `rewrap`, `rotate-gen`, `drain-uploads`)
    Keys(KeysArgs),
    /// Verify encrypted blobs referenced in vault.files (must run as DB owner `context`)
    VerifyBlobs(VerifyBlobsArgs),
    /// Decrypt an LCB2 blob offline from disk or directly from an encrypted store (zero Postgres dependency)
    RecoverBlob(RecoverBlobArgs),
    /// Run a one-shot incremental sync of enabled email sources
    SyncSources(SyncSourcesArgs),
    /// Create or update an encrypted IMAP email source for a user (password read strictly from stdin)
    UpsertSource(UpsertSourceArgs),
}

#[derive(Args)]
struct KeysArgs {
    /// Configured encrypted store name from `[files.stores.<name>]`
    #[arg(long)]
    store: String,
    #[command(subcommand)]
    action: KeysAction,
}

#[derive(Subcommand)]
enum KeysAction {
    /// Initialize generation 1 in bootstrap mode, publish keys/gen-1.age exclusively, and print TOML snippet
    Init {
        /// Optional age private identity file (owner-only) for round-trip verification (required with --recover-existing)
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Allow minting a fresh store_id on S3 even when config.toml already configures store_id or generations (local stores never overwrite existing init artifacts)
        #[arg(long, conflicts_with = "recover_existing")]
        force: bool,
        /// Recover an interrupted local encrypted store init (`keys/gen-1.age` exists without `.lifecontext-store`) and print TOML snippet
        #[arg(long, requires = "identity", conflicts_with = "force")]
        recover_existing: bool,
    },
    /// Strictly read-only inspection of a generation KEK envelope (`keys/gen-<N>.age`) and store marker
    Inspect {
        /// Generation ID to inspect (defaults to 1)
        #[arg(long = "gen", default_value_t = 1)]
        gen_id: u32,
        /// Owner-only age private identity file used to decrypt and inspect the generation envelope
        #[arg(long)]
        identity: PathBuf,
    },
    /// Re-wrap generation key(s) to current PQ recipients using strict CAS
    Rewrap(KeysRewrapArgs),
    /// Mint a new generation (`--init-only`) or re-encrypt blobs from `--from <X>` to `--to <Y>` (Playbook B)
    RotateGen(KeysRotateGenArgs),
    /// Drain/abort non-terminal S3 multipart upload sessions for this store (S3-only)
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
    /// Source configured store name (e.g. `local`, `local_enc`, `myb2`, `my_r2`)
    #[arg(long)]
    from: String,
    /// Destination configured store name (e.g. `local_enc`, `myb2`, `my_r2`, `local`)
    #[arg(long)]
    to: String,
    /// Run preflight checks and count candidate rows without copying blobs or modifying PostgreSQL
    #[arg(long)]
    dry_run: bool,
    /// Perform full destination readback verification (decryption and/or SHA-256 check) after each copy (defaults to true for plaintext -> encrypted and for LocalCas destinations; disable with --no-verify)
    #[arg(long, conflicts_with = "no_verify")]
    verify: bool,
    /// Skip destination readback verification after each copy (overrides default verification for plaintext -> encrypted and LocalCas destinations)
    #[arg(long, conflicts_with = "verify")]
    no_verify: bool,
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
struct LocalQualifyArgs {
    /// Configured local store name (`LocalCas` or `LocalEncrypted`) from `[files.stores.<name>]`
    #[arg(long)]
    store: String,
}

#[derive(Args)]
struct BackupManifestArgs {
    /// Optional path to `config.toml` (defaults to `LIFECONTEXT_CONFIG` / standard search path)
    #[arg(long)]
    config: Option<PathBuf>,
    /// Emit NUL-delimited (`\0`) exact validated backup paths instead of JSON
    #[arg(long, conflicts_with = "restic_excludes_null")]
    null: bool,
    /// Emit NUL-delimited (`\0`) restic glob-escaped `--exclude` patterns instead of JSON
    #[arg(long, conflicts_with = "null")]
    restic_excludes_null: bool,
}

#[derive(Args)]
struct KeysRewrapArgs {
    #[command(flatten)]
    target: KeysRewrapTarget,
    /// Override age private identity file strictly for decrypting existing envelopes (owner-only; ignores env identities)
    #[arg(long)]
    identity: Option<PathBuf>,
    /// Verify the newly re-encrypted envelope decrypts using ONLY this owner-only age identity file before committing
    #[arg(long, conflicts_with = "skip_roundtrip_check")]
    verify_identity: Option<PathBuf>,
    /// Skip pre-commit round-trip decryption check (escape hatch when rotating a separate offline key)
    #[arg(long, conflicts_with = "verify_identity")]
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
        Command::SearchLanguages(args) => {
            let url = lifecontext::resolve_owner_database_url(args.database_url.as_deref())?;
            let pool = lifecontext::connect(&url).await?;
            let res = lifecontext::cmd_search_languages(&pool, &args).await;
            pool.close().await;
            res
        }
        Command::Users(args) => lifecontext::run_users_cmd(args, None).await,
        Command::Ownership(args) => lifecontext::run_ownership_cmd(args, None).await,
        Command::GcBlobs(args) => cmd_gc_blobs(args).await,
        Command::MigrateBlobs(args) => cmd_migrate_blobs(args).await,
        Command::S3Qualify(args) => cmd_s3_qualify(args).await,
        Command::LocalQualify(args) => cmd_local_qualify(args),
        Command::BackupManifest(args) => cmd_backup_manifest(args),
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

    let mut config = Config::load_from_env()?;
    config.verify_runtime_prereqs()?;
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
    let oauth = Arc::new(OAuthState::new(config.clone(), pools.clone())?);
    for (provider_id, issuer, res) in oauth.discover_all_oidc_providers().await {
        if let Err(err) = res {
            tracing::warn!(
                provider_id = %provider_id,
                error = format!("{err:#}"),
                issuer = %issuer,
                "OIDC Discovery unavailable at startup; will retry on first request"
            );
        }
    }
    let transfer_semaphore = Arc::new(tokio::sync::Semaphore::new(
        config.files.max_concurrent_transfers,
    ));
    let multipart = Arc::new(MultipartUploadService::new(
        config.clone(),
        pools.clone(),
        Some(store_registry.clone()),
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
    let auth_prune_handle = tokio::spawn(run_auth_prune_loop(
        oauth.clone(),
        Duration::from_secs(3600),
        shutdown_rx.clone(),
    ));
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
        let sync_engine = Arc::new(
            SourceSyncEngine::new(config.clone(), pools.clone(), blobs.clone(), cipher)
                .with_registry(store_registry),
        );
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

    if enabled_users.is_empty() {
        tracing::info!(hint = %format_zero_users_hint(&config), "starting with zero registered users");
    }

    tracing::info!(
        bind_addr = %bind_addr,
        public_base_url = %config.server.public_base_url_trimmed(),
        external_as_issuer = %config.auth.external_as.issuer,
        allow_secrets = config.server.allow_secrets,
        enabled_users = enabled_users.len(),
        sources_enabled = config.sources.enabled,
        "lifecontext listening"
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("HTTP server exited with error")?;

    let _ = shutdown_tx.send(true);
    let _ = auth_prune_handle.await;
    let _ = sweeper_handle.await;
    if let Some(handle) = sync_handle {
        let _ = handle.await;
    }

    tracing::info!("draining database pools");
    pools.close().await;
    Ok(())
}

fn gc_blobs_report_has_failures(report: &GcBlobsReport) -> bool {
    report.totals.failed > 0
        || report
            .stores
            .iter()
            .any(|s| s.tmp_orphans.as_ref().is_some_and(|t| t.failed > 0))
}

async fn run_auth_prune_loop(
    oauth: Arc<OAuthState>,
    interval: Duration,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                match oauth.run_prune_expired_auth_rows().await {
                    Ok(counts) if counts.total() > 0 => {
                        tracing::info!(
                            web_sessions = counts.web_sessions,
                            auth_transactions = counts.auth_transactions,
                            logout_token_jtis = counts.logout_token_jtis,
                            "pruned expired auth rows"
                        );
                    }
                    Ok(_) => {}
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            "hourly expired auth row prune completed with errors"
                        );
                    }
                }
            }
        }
    }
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

    // Identity-free least-privilege config load: zero age identities required.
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
    if gc_blobs_report_has_failures(&report) {
        let tmp_failed: u64 = report
            .stores
            .iter()
            .filter_map(|s| s.tmp_orphans.as_ref().map(|t| t.failed))
            .fold(0u64, u64::saturating_add);
        bail!(
            "gc-blobs reported failed deletion(s) across {} store(s) (totals.failed={}, tmp_orphans.failed={tmp_failed})",
            report.stores.len(),
            report.totals.failed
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

    let verify_opt = if args.verify {
        Some(true)
    } else if args.no_verify {
        Some(false)
    } else {
        None
    };

    let opts = MigrateBlobsOptions {
        from_store,
        to_store,
        dry_run: args.dry_run,
        verify: verify_opt,
        concurrency: args.concurrency,
    };

    let mut config = Config::load_for_blobs_cli(&url, true, None)?;
    let registry = open_registry_for_migrate_blobs(&config, &opts).await?;
    // Drop and zeroize all raw age private identities immediately after opening stores.
    config.secrets.drop_store_identities();

    let pool = lifecontext::connect(&url).await?;
    let report = run_migrate_blobs(&registry, &config, &pool, opts).await;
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
    let bundle = Config::load_for_s3_qualify(&store_name).with_context(|| {
        format!(
            "`s3-qualify` only supports S3 stores (for local stores run `lifecontext local-qualify --store {store_name}`)"
        )
    })?;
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

fn cmd_local_qualify(args: LocalQualifyArgs) -> Result<()> {
    let store_name = StoreName::parse_strict(&args.store)
        .map_err(|e| anyhow::anyhow!("invalid --store {:?}: {e}", args.store))?;
    let bundle = Config::load_for_local_qualify(&store_name)?;
    let report = run_local_filesystem_qualification(&bundle.blob_dir, bundle.is_encrypted)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "store_name": bundle.store_name.as_str(),
            "root": report.root,
            "is_encrypted": report.is_encrypted,
            "passed": report.passed,
            "checks": report.checks,
        }))?
    );
    if !report.passed {
        bail!(
            "local-qualify failed for store {:?} at {}",
            bundle.store_name,
            bundle.blob_dir.display()
        );
    }
    Ok(())
}

fn cmd_backup_manifest(args: BackupManifestArgs) -> Result<()> {
    let config_path = args
        .config
        .unwrap_or_else(|| PathBuf::from(resolve_config_path()));
    let manifest = build_backup_manifest(&config_path)?;
    if args.null {
        let stdout = std::io::stdout();
        let mut handle = stdout.lock();
        manifest.write_null_delimited(&mut handle)?;
    } else if args.restic_excludes_null {
        let stdout = std::io::stdout();
        let mut handle = stdout.lock();
        manifest.write_restic_excludes_null_delimited(&mut handle)?;
    } else {
        println!("{}", serde_json::to_string_pretty(&manifest)?);
    }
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

async fn cmd_keys(args: KeysArgs) -> Result<()> {
    let store_name = StoreName::parse_strict(&args.store)
        .map_err(|e| anyhow::anyhow!("invalid --store {:?}: {e}", args.store))?;
    match args.action {
        KeysAction::Init {
            identity,
            force,
            recover_existing,
        } => {
            if recover_existing {
                let id_path = identity
                    .as_deref()
                    .context("--identity <path> is required with --recover-existing")?;
                let bundle = Config::load_encrypted_store_for_inspect(&store_name)?;
                let outcome = run_keys_init_recover_existing(&bundle, id_path).await?;
                if outcome.marker_created {
                    eprintln!(
                        "Recovered interrupted init for store {:?}: committed missing .lifecontext-store (store_id={}).",
                        outcome.store_name, outcome.store_id
                    );
                } else {
                    eprintln!(
                        "Verified existing store {:?}: .lifecontext-store matches keys/gen-1.age (store_id={}, initial_store_name={:?}).",
                        outcome.store_name, outcome.store_id, outcome.initial_store_name
                    );
                }
                eprintln!(
                    "NOTE: Reconstructed commitment is trust-on-first-use operator output; never silently replace existing trusted pins in config.toml.\n"
                );
                print!(
                    "{}",
                    outcome.render_toml_snippet(&bundle.target.encryption().recipients)
                );
                return Ok(());
            }

            let bundle = Config::load_encrypted_store_for_keys_init(&store_name)?;
            let verify_identities = if let Some(ref path) = identity {
                Some(ParsedIdentities::from_file(path, false).with_context(|| {
                    format!("failed reading --identity file {}", path.display())
                })?)
            } else {
                lookup_optional_identities_from_env(&store_name)?
            };
            let outcome =
                run_keys_init_encrypted(&bundle, verify_identities.as_ref(), force).await?;
            drop(verify_identities);
            let verify_note = if outcome.roundtrip_verified {
                "round-trip decryption verified"
            } else {
                "round-trip decryption skipped (no identity configured yet)"
            };
            eprintln!(
                "Initialized store {:?}: published {} ({} bytes, version={}, recipients={}, {verify_note}).",
                outcome.store_name,
                outcome.object_key,
                outcome.envelope_bytes,
                outcome.etag,
                outcome.recipient_count
            );
            eprintln!("Add the following block to config.toml:\n");
            print!(
                "{}",
                outcome.render_toml_snippet(&bundle.target.encryption().recipients)
            );
            Ok(())
        }
        KeysAction::Inspect { gen_id, identity } => {
            let bundle = Config::load_encrypted_store_for_inspect(&store_name)?;
            let outcome = run_keys_inspect(&bundle, gen_id, &identity).await?;
            let marker_note = match outcome.marker_initial_store_name {
                Some(ref init_name) => {
                    format!("marker verified (initial_store_name={init_name:?})")
                }
                None if outcome.marker_present => "marker verified".to_string(),
                None => "no local marker".to_string(),
            };
            eprintln!(
                "Inspected store {:?} gen {} at {} (store_id={}, {marker_note}).",
                outcome.store_name, outcome.gen_id, outcome.envelope_location, outcome.store_id
            );
            eprintln!(
                "NOTE: Inspected commitment is trust-on-first-use operator output; never silently replace existing trusted pins in config.toml.\n"
            );
            print!(
                "{}",
                outcome.render_toml_snippet(&bundle.target.encryption().recipients)
            );
            Ok(())
        }
        KeysAction::Rewrap(rewrap_args) => {
            let bundle =
                Config::load_encrypted_store_for_cli(&store_name, rewrap_args.identity.is_none())?;
            let target_gen = if rewrap_args.target.all {
                None
            } else {
                rewrap_args.target.gen_id
            };
            let outcome = run_keys_rewrap_encrypted(
                &bundle,
                target_gen,
                rewrap_args.identity.as_deref(),
                rewrap_args.verify_identity.as_deref(),
                rewrap_args.skip_roundtrip_check,
            )
            .await?;
            println!("{}", serde_json::to_string_pretty(&outcome)?);
            Ok(())
        }
        KeysAction::RotateGen(rotate_args) => {
            let mut bundle =
                Config::load_encrypted_store_for_cli(&store_name, rotate_args.identity.is_none())?;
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
                let outcome =
                    run_keys_rotate_gen_init_encrypted(&bundle, verify_identities.as_ref()).await?;
                drop(verify_identities);
                let verify_note = if outcome.roundtrip_verified {
                    "round-trip decryption verified"
                } else {
                    "round-trip decryption skipped (no identity configured)"
                };
                eprintln!(
                    "Minted generation {} for store {:?}: published {} ({} bytes, version={}, recipients={}, {verify_note}).",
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
            let opened = open_encrypted_store_from_cli_bundle(&bundle, &identities).await?;
            // Drop and zeroize raw age private identities immediately after opening store.
            drop(identities);

            let db_url =
                lifecontext::resolve_owner_database_url(rotate_args.database_url.as_deref())?;
            let pool = lifecontext::connect(&db_url).await?;
            let report = run_keys_rotate_gen_reencrypt_encrypted(
                &opened,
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
            let bundle = Config::load_s3_store_for_cli_no_identities(&store_name).with_context(
                || {
                    format!(
                        "`keys drain-uploads` is only supported for S3 stores (store {store_name:?} is not type = \"s3\")"
                    )
                },
            )?;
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
        let mut bundle = Config::load_encrypted_store_for_cli(&store_name, true)?;
        let identities = bundle.identities.take().with_context(|| {
            format!(
                "missing age private identities for store {:?} (set LIFECONTEXT_STORE_{}_IDENTITIES_FILE or LIFECONTEXT_BLOBS_IDENTITIES_FILE)",
                bundle.store_name,
                bundle.store_name.env_suffix()
            )
        })?;
        let store = open_encrypted_store_from_cli_bundle(&bundle, &identities).await?;
        // Drop and zeroize raw age private identities immediately after opening store.
        drop(identities);

        let pool = lifecontext::connect(&db_url).await?;
        let report = run_verify_blobs_encrypted(&store, &pool, opts).await;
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

    // `--all-stores`: verify every configured encrypted store (`LocalEncrypted` and `S3Encrypted`)
    // in deterministic sorted order.
    let mut config = Config::load_for_blobs_cli(&db_url, true, None)?;
    let opened = StoreRegistry::open_encrypted_stores_from_config(&config).await?;
    config.secrets.drop_store_identities();

    let pool = lifecontext::connect(&db_url).await?;
    if let Err(err) = validate_all_referenced_encrypted_stores(&config.files, &pool).await {
        pool.close().await;
        return Err(err);
    }
    let mut reports = Vec::with_capacity(opened.len());
    let mut total_checked = 0u64;
    let mut total_verified = 0u64;
    let mut total_failed = 0u64;
    for (_name, store) in &opened {
        match run_verify_blobs_encrypted(store, &pool, opts.clone()).await {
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
        let bundle = Config::load_encrypted_store_for_cli(&store_name, args.identity.is_none())?;
        run_recover_blob_from_store(
            &bundle,
            &RecoverBlobFromStoreOptions {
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
    config.verify_runtime_prereqs()?;
    let pools = DbPools::connect(&config).await?;
    let _enabled_users = pools.boot_self_check().await?;
    pools.verify_ingest_schema().await?;

    let store_registry = Arc::new(StoreRegistry::open_from_config(&config).await?);
    let blobs: Arc<dyn BlobStore> = store_registry.clone();
    // Drop and zeroize all raw age private identities immediately after eager boot validation.
    config.secrets.drop_store_identities();
    let config = Arc::new(config);
    let cipher = Arc::new(SourceCipher::new(&key)?);
    let engine = SourceSyncEngine::new(config.clone(), pools.clone(), blobs, cipher)
        .with_registry(store_registry);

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
    config.verify_runtime_prereqs()?;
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
        oidc_client_secrets: Default::default(),
        oidc_client_secret_paths: Default::default(),
        introspection_client_secret: None,
        introspection_client_secret_path: None,
        sources_key: None,
        sources_key_path: None,
        store_secrets: Default::default(),
    };
    Config::from_toml_and_secrets(&toml_str, secrets)
        .ok()
        .map(|c| c.server.bind_addr)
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
    use lifecontext::{MergePersonalItemsPolicy, OwnershipCommand, UsersCommand};

    use super::*;

    #[test]
    fn unified_cli_parses_all_server_users_and_ownership_subcommands() -> anyhow::Result<()> {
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
            vec!["lifecontext", "users", "list", "--json"],
            vec!["lifecontext", "users", "add", "bob"],
            vec![
                "lifecontext",
                "users",
                "update",
                "bob",
                "--display-name",
                "Bob",
            ],
            vec!["lifecontext", "users", "disable", "bob"],
            vec!["lifecontext", "users", "enable", "bob"],
            vec!["lifecontext", "users", "revoke-sessions", "bob"],
            vec!["lifecontext", "users", "revoke-sessions", "--all"],
            vec![
                "lifecontext",
                "users",
                "invite",
                "bob",
                "--provider",
                "https://auth.example.com/auth/v1",
                "--email",
                "bob@example.com",
                "--circle",
                "family",
            ],
            vec!["lifecontext", "users", "identities", "bob", "--json"],
            vec![
                "lifecontext",
                "users",
                "link",
                "bob",
                "--issuer",
                "https://auth.example.com/auth/v1",
                "--sub",
                "sub-bob",
                "--email",
                "bob@example.com",
                "--email-verified",
            ],
            vec![
                "lifecontext",
                "users",
                "unlink",
                "bob",
                "--issuer",
                "https://auth.example.com/auth/v1",
                "--sub",
                "sub-bob",
            ],
            vec![
                "lifecontext",
                "users",
                "merge",
                "--from",
                "bob_old",
                "--into",
                "bob",
                "--personal-items",
                "archive",
                "--dry-run",
            ],
            vec!["lifecontext", "ownership", "orphans", "--json"],
            vec!["lifecontext", "ownership", "inspect", "bob", "--json"],
            vec![
                "lifecontext",
                "ownership",
                "transfer-circle",
                "family",
                "--to",
                "bob",
                "--dry-run",
            ],
            vec![
                "lifecontext",
                "ownership",
                "transfer-item",
                "01950000-0000-7000-8000-000000000001",
                "--to",
                "bob",
                "--dry-run",
            ],
        ] {
            assert!(
                Cli::try_parse_from(&argv).is_ok(),
                "expected CLI to parse {argv:?}"
            );
        }

        // Removed legacy commands & flags MUST be rejected.
        for bad_argv in [
            vec!["lifecontext", "bootstrap", "--username", "alice"],
            vec!["lifecontext", "revoke", "--all"],
            vec!["lifecontext", "users", "add", "bob", "--vault"],
            vec!["lifecontext", "users", "add", "bob", "--admin"],
            vec!["lifecontext", "users", "update", "bob", "--vault", "true"],
            vec!["lifecontext", "users", "update", "bob", "--admin", "true"],
            vec![
                "lifecontext",
                "users",
                "add",
                "bob",
                "--oidc-issuer",
                "https://id.example.com",
            ],
        ] {
            assert!(
                Cli::try_parse_from(&bad_argv).is_err(),
                "expected removed/invalid CLI args to fail: {bad_argv:?}"
            );
        }

        let parsed_inv = Cli::try_parse_from([
            "lifecontext",
            "users",
            "invite",
            "bob",
            "--provider",
            "https://auth.example.com/auth/v1",
            "--email",
            "bob@example.com",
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
                assert_eq!(inv.user, "bob");
                assert_eq!(
                    inv.provider.as_deref(),
                    Some("https://auth.example.com/auth/v1")
                );
                assert_eq!(inv.email.as_deref(), Some("bob@example.com"));
                assert_eq!(inv.circles, vec!["family", "home"]);
                assert_eq!(inv.ttl_hours, 48);
            }
            _ => bail!("expected users invite"),
        }

        let parsed_merge = Cli::try_parse_from([
            "lifecontext",
            "users",
            "merge",
            "--from",
            "bob_old",
            "--into",
            "bob",
            "--personal-items",
            "archive",
            "--dry-run",
        ])?;
        match parsed_merge.command {
            Command::Users(UsersArgs {
                command: UsersCommand::Merge(m),
                ..
            }) => {
                assert_eq!(m.from, "bob_old");
                assert_eq!(m.into, "bob");
                assert_eq!(m.personal_items, MergePersonalItemsPolicy::Archive);
                assert!(m.dry_run);
            }
            _ => bail!("expected users merge"),
        }

        let parsed_own = Cli::try_parse_from([
            "lifecontext",
            "ownership",
            "transfer-circle",
            "family",
            "--to",
            "alice",
        ])?;
        match parsed_own.command {
            Command::Ownership(OwnershipArgs {
                command: OwnershipCommand::TransferCircle(tc),
                ..
            }) => {
                assert_eq!(tc.circle, "family");
                assert_eq!(tc.to, "alice");
                assert!(!tc.dry_run);
            }
            _ => bail!("expected ownership transfer-circle"),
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

    #[test]
    fn rfc0008_local_encrypted_cli_subcommands_parse_and_enforce_conflicts() -> anyhow::Result<()> {
        for argv in [
            vec![
                "lifecontext",
                "keys",
                "--store",
                "local_enc",
                "init",
                "--recover-existing",
                "--identity",
                "/tmp/id.key",
            ],
            vec![
                "lifecontext",
                "keys",
                "--store",
                "local_enc",
                "inspect",
                "--gen",
                "1",
                "--identity",
                "/tmp/id.key",
            ],
            vec![
                "lifecontext",
                "keys",
                "--store",
                "local_enc",
                "inspect",
                "--identity",
                "/tmp/id.key",
            ],
            vec![
                "lifecontext",
                "keys",
                "--store",
                "local_enc",
                "rewrap",
                "--all",
                "--identity",
                "/tmp/old.key",
                "--verify-identity",
                "/tmp/new.key",
            ],
            vec![
                "lifecontext",
                "migrate-blobs",
                "--from",
                "local",
                "--to",
                "local_enc",
                "--no-verify",
            ],
            vec!["lifecontext", "local-qualify", "--store", "local_enc"],
            vec!["lifecontext", "backup-manifest"],
            vec![
                "lifecontext",
                "backup-manifest",
                "--config",
                "/etc/lifecontext/config.toml",
            ],
            vec![
                "lifecontext",
                "backup-manifest",
                "--config",
                "/etc/lifecontext/config.toml",
                "--null",
            ],
            vec![
                "lifecontext",
                "backup-manifest",
                "--config",
                "/etc/lifecontext/config.toml",
                "--restic-excludes-null",
            ],
        ] {
            assert!(
                Cli::try_parse_from(&argv).is_ok(),
                "expected CLI to parse {argv:?}"
            );
        }

        for bad in [
            vec![
                "lifecontext",
                "backup-manifest",
                "--null",
                "--restic-excludes-null",
            ],
            // --recover-existing requires --identity and conflicts with --force
            vec![
                "lifecontext",
                "keys",
                "--store",
                "local_enc",
                "init",
                "--recover-existing",
            ],
            vec![
                "lifecontext",
                "keys",
                "--store",
                "local_enc",
                "init",
                "--recover-existing",
                "--identity",
                "/tmp/id.key",
                "--force",
            ],
            // inspect requires --identity
            vec![
                "lifecontext",
                "keys",
                "--store",
                "local_enc",
                "inspect",
                "--gen",
                "1",
            ],
            // rewrap --verify-identity conflicts with --skip-roundtrip-check
            vec![
                "lifecontext",
                "keys",
                "--store",
                "local_enc",
                "rewrap",
                "--all",
                "--verify-identity",
                "/tmp/new.key",
                "--skip-roundtrip-check",
            ],
            // migrate-blobs --verify conflicts with --no-verify
            vec![
                "lifecontext",
                "migrate-blobs",
                "--from",
                "local",
                "--to",
                "local_enc",
                "--verify",
                "--no-verify",
            ],
        ] {
            assert!(
                Cli::try_parse_from(&bad).is_err(),
                "expected CLI to reject invalid flags {bad:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn gc_blobs_report_has_failures_detects_tmp_orphan_failures() -> anyhow::Result<()> {
        use lifecontext::files::{GcStats, StoreGcReport};
        use lifecontext_blobs::TmpSweepStats;

        let clean = GcBlobsReport {
            dry_run: false,
            grace_period_secs: 86400,
            stores: vec![StoreGcReport {
                store: StoreName::parse_strict("local_enc")?,
                store_type: "local_encrypted".to_string(),
                dry_run: false,
                scanned: 2,
                referenced: 2,
                skipped_grace: 0,
                eligible: 0,
                would_delete: 0,
                would_free_bytes: 0,
                deleted: 0,
                freed_bytes: 0,
                failed: 0,
                tmp_orphans: Some(TmpSweepStats {
                    scanned: 1,
                    skipped_grace: 0,
                    eligible: 1,
                    would_delete: 0,
                    would_free_bytes: 0,
                    deleted: 1,
                    freed_bytes: 16,
                    failed: 0,
                }),
            }],
            totals: GcStats::default(),
        };
        assert!(!gc_blobs_report_has_failures(&clean));

        let mut tmp_failed_only = clean.clone();
        tmp_failed_only.stores[0].tmp_orphans = Some(TmpSweepStats {
            scanned: 1,
            skipped_grace: 0,
            eligible: 1,
            would_delete: 0,
            would_free_bytes: 0,
            deleted: 0,
            freed_bytes: 0,
            failed: 1,
        });
        assert!(gc_blobs_report_has_failures(&tmp_failed_only));

        let mut blob_failed = clean;
        blob_failed.totals.failed = 1;
        assert!(gc_blobs_report_has_failures(&blob_failed));
        Ok(())
    }
}
