use std::io::Read as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{ArgAction, ArgGroup, Args, Parser, Subcommand, ValueEnum};
use myctx::blobs_cli::{
    build_backup_manifest, lookup_optional_identities_from_env, render_keys_init_snippet,
    render_keys_inspect_snippet, render_keys_recover_existing_snippet, render_keys_update_hint,
};
use myctx::doctor::{format_zero_users_hint, run_doctor};
use myctx::options::{file_options, oauth_options};
use myctx::self_check::boot_self_check;
use myctx::server::{ServerComponents, build_app};
use myctx_admin::blobs::{
    DEFAULT_MIGRATE_CONCURRENCY, DEFAULT_ROTATE_GEN_CONCURRENCY, GcBlobsOptions, GcBlobsReport,
    MigrateBlobsOptions, RotateGenReencryptOptions, VerifyBlobsOptions,
    open_registry_for_migrate_blobs, run_gc_blobs_with_options, run_keys_drain_uploads,
    run_keys_rotate_gen_reencrypt_encrypted, run_migrate_blobs, run_verify_blobs_encrypted,
    validate_all_referenced_encrypted_stores,
};
use myctx_admin::database::{
    self, DatabaseUrlArg, MigrateArgs, RevertArgs, SearchLanguagesArgs, connect,
    connect_same_version, resolve_owner_database_url,
};
use myctx_admin::database_key::{KeyArgs, cmd_key};
use myctx_admin::embeddings::{EmbeddingsArgs, cmd_embeddings};
use myctx_admin::provision::{BootstrapArgs, cmd_bootstrap};
use myctx_admin::trash::{empty_trash, overdue};
use myctx_admin::users::{OwnershipArgs, UsersArgs, run_ownership_cmd, run_users_cmd};
use myctx_blobs::maintenance::{
    RecoverBlobFromStoreOptions, RecoverBlobOfflineOptions, run_keys_init_encrypted,
    run_keys_init_recover_existing, run_keys_inspect, run_keys_rewrap_encrypted,
    run_keys_rotate_gen_init_encrypted, run_recover_blob_from_store, run_recover_blob_offline,
};
use myctx_blobs::{
    BlobStore, S3Client, run_local_filesystem_qualification, run_s3_provider_qualification,
};
use myctx_caller::Caller;
use myctx_config::{Config, DbRole, resolve_config_path};
use myctx_core::db::DbPools;
use myctx_keyfiles::ParsedIdentities;
use myctx_oauth::OAuthState;
use myctx_options::pools::pool_options;
use myctx_options::search::search_options;
use myctx_options::stores;
use myctx_search::options::EmbeddingMode;
use myctx_sources::store::{
    SourceChange, SourceOwner, create_source_with_limit, list_user_sources, update_source_tx,
};
use myctx_sources::{
    Connections, CredentialUpdate, ImapCredentials, ImapSourceConfig, ImapTlsMode,
    ImapTransport as _, LiveImapTransport, SourceAuditActor, SourceAuditMeta, SourceConfig,
    SourceSyncEngine, SourcesHandle, SyncMode,
};
use myctx_transfers::FilesState;
use myctx_types::{BlobId, EffectiveScopes, S3Prefix, SourceName, StoreId, StoreName, UserId};
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "myctx",
    version,
    about = "Self-hosted MCP server for private and shared notes and files"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
#[command(mut_subcommands = hide_legacy_db_command)]
enum Command {
    /// Start the HTTP MCP resource server, Web Console BFF, and file gateway
    ///
    /// Background jobs run in `myctx worker`, or here with --with-worker.
    ///
    /// Set MYCTX_CONFIG_TOML for inline non-secret configuration. If present,
    /// it takes precedence over the configuration file selected by MYCTX_CONFIG.
    Serve(ServeArgs),
    /// Run the background jobs: index files and embeddings, sync sources and clean up expired data
    ///
    /// Uses the configuration and environment of the server. Opens no port.
    Worker(StartupArgs),
    /// Initialize PostgreSQL, manage migrations and check the database
    #[command(subcommand)]
    Db(DbCommand),
    // Old scripts and released integrations use the same commands at the root.
    #[command(flatten)]
    LegacyDb(DbCommand),
    /// Show or set the search languages (must run as DB owner `context`; `--set` reindexes every document)
    SearchLanguages(SearchLanguagesArgs),
    /// Show or change user and circle enrollment for hosted embeddings (database owner only)
    Embeddings(EmbeddingsArgs),
    /// Manage SQL user accounts, identities, invites, merges, and session revocations (must run as `context`)
    Users(UsersArgs),
    /// Inspect and transfer circle/document ownership and locate orphaned resources (must run as `context`)
    Ownership(OwnershipArgs),
    /// Empty the trash of what is overdue, then delete stored contents that nothing uses (must run as DB owner `context`)
    ///
    /// Run it once a day, and never during a backup. Nobody can restore what it removes.
    Gc(GcArgs),
    /// Reap unreferenced orphan blobs across local and S3 stores (must run as DB owner `context`)
    ///
    /// The second step of `myctx gc` alone. The trash stays as it is.
    GcBlobs(GcBlobsArgs),
    /// Copy blobs between configured stores (`local`, `local_enc`, S3) without deleting source blobs (must run as `context`)
    MigrateBlobs(MigrateBlobsArgs),
    /// Run S3 provider qualification probes (conditional CAS, Range+If-Match, multipart, ListV2, DeleteObjects)
    S3Qualify(S3QualifyArgs),
    /// Run local POSIX filesystem qualification probes (0700 perms, O_NOFOLLOW, atomic linkat, fsync)
    LocalQualify(LocalQualifyArgs),
    /// Validate local store roots/markers/keys and emit read-only backup paths (JSON or --null)
    BackupManifest(BackupManifestArgs),
    /// Probe local /healthz endpoint (for distroless container healthchecks)
    Healthcheck {
        /// Local server bind address to probe (defaults to MYCTX_BIND_ADDR or config bind_addr)
        #[arg(long, env = "MYCTX_BIND_ADDR")]
        addr: Option<SocketAddr>,
    },
    /// Run 5-point read-only startup diagnostics (config, Postgres RLS, blob stores, OIDC JWKS, external AS)
    Doctor,
    /// Manage encrypted store generation keys (`init`, `inspect`, `rewrap`, `rotate-gen`, `drain-uploads`)
    Keys(KeysArgs),
    /// Read the contents in encrypted stores and check them against the database (must run as DB owner `context`)
    VerifyBlobs(VerifyBlobsArgs),
    /// Decrypt an LCB2 blob offline from disk or directly from an encrypted store (zero Postgres dependency)
    RecoverBlob(RecoverBlobArgs),
    /// Run a one-shot incremental sync of enabled email sources
    SyncSources(SyncSourcesArgs),
    /// Create or update an encrypted IMAP email source for a user (password read strictly from stdin)
    UpsertSource(UpsertSourceArgs),
}

fn hide_legacy_db_command(command: clap::Command) -> clap::Command {
    if DbCommand::has_subcommand(command.get_name()) {
        command.hide(true)
    } else {
        command
    }
}

#[derive(Subcommand)]
enum DbCommand {
    /// Prepare a dedicated PostgreSQL database, migrate it and verify it, then exit.
    ///
    /// Run as a one-shot job on a dedicated PostgreSQL 18 cluster with an existing
    /// context database. If the login as its owner context works, only migrate
    /// and check. If it is refused, first set up the database as postgres. That
    /// needs an empty database owned by postgres.
    ///
    /// Supply CONTEXT_OWNER_PASSWORD, MYCTX_MCP_PASSWORD and, for the first
    /// setup, POSTGRES_PASSWORD through the environment or matching _FILE variables.
    /// Use distinct random URL-safe values (at least 24 characters each).
    /// Never give the server the administrator or owner credentials.
    Bootstrap(BootstrapArgs),
    /// Apply all pending sqlx migrations (must run as DB owner `context`)
    ///
    /// Take a backup first. The upgrade from a version with secret fields adds them to the text of
    /// their documents, makes these sensitive and needs the key. Without it, nothing changes.
    Migrate(MigrateArgs),
    /// Revert applied sqlx migrations (must run as DB owner `context`; requires --yes)
    Revert(RevertArgs),
    /// Print the SQL that an administrator runs to prepare an empty database
    #[command(alias = "roles-sql")]
    SetupSql,
    /// Show applied and pending sqlx migrations
    Status(DatabaseUrlArg),
    /// Make, show, test or reseal the key for sensitive records and logins
    Key(KeyArgs),
    /// Check database setup and exit nonzero on missing roles, missing users table or identity issues
    Check(DatabaseUrlArg),
}

impl DbCommand {
    async fn run(self) -> Result<()> {
        match self {
            Self::Bootstrap(args) => cmd_bootstrap(args).await,
            Self::SetupSql => {
                print!("{}", myctx_database::SETUP_SQL);
                Ok(())
            }
            Self::Migrate(args) => {
                with_owner_pool(args.database.database_url.as_deref(), async |pool| {
                    database::cmd_migrate(pool, &args.keys).await
                })
                .await
            }
            Self::Key(args) => cmd_key(args).await,
            Self::Status(arg) => {
                with_owner_pool(arg.database_url.as_deref(), database::cmd_status).await
            }
            Self::Check(arg) => {
                with_owner_pool(arg.database_url.as_deref(), database::cmd_check).await
            }
            Self::Revert(args) => {
                with_owner_pool(args.database_url.as_deref(), async |pool| {
                    database::cmd_revert(pool, &args).await
                })
                .await
            }
        }
    }
}

async fn with_owner_pool(
    database_url: Option<&str>,
    run: impl AsyncFnOnce(&sqlx::PgPool) -> Result<()>,
) -> Result<()> {
    let url = resolve_owner_database_url(database_url)?;
    let pool = connect(&url).await?;
    let result = run(&pool).await;
    pool.close().await;
    result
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
        /// Recover an interrupted local encrypted store init (`keys/gen-1.age` exists without `.myctx-store`) and print TOML snippet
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
struct GcArgs {
    /// Run one of the two steps, where no service reaches both the database as owner and the stores
    #[arg(long, value_enum)]
    only: Option<GcStep>,
    /// Keep running and repeat it every day. After a failure, try again in an hour
    #[arg(long, conflicts_with_all = ["dry_run", "allow_short_grace"])]
    daily: bool,
    #[command(flatten)]
    contents: GcBlobsArgs,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum GcStep {
    /// Remove overdue records from the database. Needs no store or configuration
    Trash,
    /// Delete stored contents that nothing uses, as `gc-blobs` does
    Contents,
}

#[derive(Args)]
struct GcBlobsArgs {
    /// Sweep only this configured store name (mutually exclusive with `--all-stores`; defaults to all stores)
    #[arg(long, conflicts_with = "all_stores")]
    store: Option<String>,
    /// Sweep all configured local and S3 stores (default when neither flag is supplied)
    #[arg(long, conflicts_with = "store")]
    all_stores: bool,
    /// Minimum orphan age in hours before deletion (defaults to `max(24h, files.multipart_session_ttl)`)
    #[arg(long)]
    grace_hours: Option<u64>,
    /// Explicitly permit `--grace-hours` below `max(24h, files.multipart_session_ttl)` ONLY after quiescing live uploads, `migrate-blobs`, and `rotate-gen`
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
    /// Source configured store name (e.g. `local`, `local_enc`, `myb2`, `my_r2`), or `database` for small files that older versions kept in PostgreSQL
    #[arg(long)]
    from: String,
    /// Destination configured store name (e.g. `local_enc`, `myb2`, `my_r2`, `local`)
    #[arg(long)]
    to: String,
    /// Run preflight checks and count candidate rows without copying blobs or modifying PostgreSQL
    #[arg(long)]
    dry_run: bool,
    /// Perform full destination readback verification (decryption and/or SHA-256 check) after each copy (defaults to true for plaintext -> encrypted and for LocalPlaintext destinations; disable with --no-verify)
    #[arg(long, conflicts_with = "no_verify")]
    verify: bool,
    /// Skip destination readback verification after each copy (overrides default verification for plaintext -> encrypted and LocalPlaintext destinations)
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
    /// Name of an encrypted store from `[files.stores.<name>]`
    #[arg(long)]
    store: String,
    /// Optional probe key prefix inside the bucket (defaults to `<store.prefix>/_qualify`)
    #[arg(long)]
    prefix: Option<String>,
}

#[derive(Args)]
struct LocalQualifyArgs {
    /// Configured local store name (`LocalPlaintext` or `LocalEncrypted`) from `[files.stores.<name>]`
    #[arg(long)]
    store: String,
}

#[derive(Args)]
struct BackupManifestArgs {
    /// Path to config.toml. Required for inline configuration. Otherwise defaults to MYCTX_CONFIG or the standard search path.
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
    /// Check N random stored contents in each store
    #[arg(long, conflicts_with = "all")]
    sample: Option<u64>,
    /// Check all stored contents in each store (default)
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
    /// Name of an encrypted store from `[files.stores.<name>]`
    #[arg(long)]
    store: Option<String>,
    /// Check every encrypted store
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
    /// Whether to save safe PDF & image attachments into `context.record_versions`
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
    source: Option<myctx_types::SourceUuid>,
}

#[tokio::main]
async fn main() -> Result<()> {
    #[cfg(unix)]
    disable_core_dumps()?;
    let cli = Cli::parse();
    if !matches!(
        cli.command,
        Command::Serve(_) | Command::Worker(_) | Command::SyncSources(_)
    ) {
        init_command_tracing();
    }
    match cli.command {
        Command::Serve(args) => cmd_serve(args).await,
        Command::Worker(startup) => cmd_worker(startup).await,
        Command::Db(command) | Command::LegacyDb(command) => command.run().await,
        Command::Embeddings(args) => {
            with_owner_pool(args.database.database_url.as_deref(), async |pool| {
                myctx_database::check_version(pool).await?;
                cmd_embeddings(pool, &args).await
            })
            .await
        }
        Command::SearchLanguages(args) => {
            with_owner_pool(args.database_url.as_deref(), async |pool| {
                myctx_database::check_version(pool).await?;
                database::cmd_search_languages(pool, &args).await
            })
            .await
        }
        Command::Users(args) => run_users_cmd(args).await,
        Command::Ownership(args) => run_ownership_cmd(args).await,
        Command::Gc(args) => cmd_gc(&args).await,
        Command::GcBlobs(args) => cmd_gc_blobs(&args).await,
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

/// Memory holds private keys, which a crash must not write to disk.
#[cfg(unix)]
fn disable_core_dumps() -> Result<()> {
    use rustix::process::{Resource, Rlimit, setrlimit};

    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, none).context("could not set the core dump limit to 0")?;
    // Linux ignores that limit when a program such as systemd-coredump collects the dumps.
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .context("could not turn off core dumps")?;
    Ok(())
}

/// One-shot commands print results on stdout, so their warnings go to stderr.
fn init_command_tracing() {
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        // Migrations report what they could not keep as PostgreSQL warnings.
        EnvFilter::new("warn,sqlx=error,sqlx::postgres::notice=warn")
    });
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_writer(std::io::stderr)
        .compact()
        .init();
}

fn init_tracing() {
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,myctx=info,myctx_mcp=info,sqlx=warn"));
    let compact = std::env::var("MYCTX_LOG_FORMAT")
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

#[derive(Args)]
struct ServeArgs {
    #[command(flatten)]
    startup: StartupArgs,
    /// Also run the background jobs of `myctx worker` in this process
    #[arg(long)]
    with_worker: bool,
}

#[derive(Args)]
struct StartupArgs {
    /// Retry database startup checks for up to this many seconds when services start together.
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u32).range(0..=3600))]
    wait_for_db_secs: u32,
}

impl StartupArgs {
    // Only repeat read-only initialization. Never replay a migration or serve
    // requests until the normal runtime privilege checks have succeeded.
    async fn wait_for_database<T, F>(&self, mut check: impl FnMut() -> F) -> Result<T>
    where
        F: Future<Output = Result<T>>,
    {
        if self.wait_for_db_secs == 0 {
            return check().await;
        }
        let limit = Duration::from_secs(self.wait_for_db_secs.into());
        let mut last_error: Option<anyhow::Error> = None;
        let attempt = async {
            loop {
                match check().await {
                    Ok(value) => return value,
                    Err(error) => {
                        let text = format!("{error:#}");
                        if last_error
                            .as_ref()
                            .is_none_or(|last| format!("{last:#}") != text)
                        {
                            tracing::warn!(error = %text, "database not ready; retrying");
                        }
                        last_error = Some(error);
                    }
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        };
        tokio::time::timeout(limit, attempt)
            .await
            .map_err(|elapsed| last_error.unwrap_or_else(|| elapsed.into()))
            .context("timed out waiting for database startup")
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "the schema version belongs to no person"
)]
async fn connect_database(config: &Config) -> Result<(DbPools, Vec<myctx_core::db::DbUser>)> {
    let pools = DbPools::connect(&pool_options(config)?).await?;
    myctx_database::check_version(pools.main_pool()).await?;
    let enabled_users = boot_self_check(&pools).await?;
    Ok((pools, enabled_users))
}

/// What the server and the worker both need.
struct Runtime {
    config: Arc<Config>,
    pools: DbPools,
    enabled_users: Vec<myctx_core::db::DbUser>,
    blobs: Arc<dyn BlobStore>,
    oauth: Arc<OAuthState>,
    files: Arc<FilesState>,
    sync: Option<Arc<SourceSyncEngine>>,
}

impl Runtime {
    async fn start(startup: &StartupArgs) -> Result<Self> {
        let mut config = Config::load_from_env()?;
        config.verify_runtime_prereqs()?;
        let (pools, enabled_users) = startup
            .wait_for_database(|| connect_database(&config))
            .await?;

        let store_registry = Arc::new(stores::open_registry(&config).await?);
        let blobs: Arc<dyn BlobStore> = store_registry.clone();
        // Drop and zeroize all raw age private identities immediately after eager boot validation.
        config.secrets.drop_private_keys();
        if pools.keys().id().is_none() {
            tracing::warn!(
                "the database has no key, so sensitive records and new connected services are refused. `myctx db migrate` makes one"
            );
        }
        let config = Arc::new(config);
        let oauth = Arc::new(OAuthState::new(oauth_options(&config), pools.clone())?);
        let files = Arc::new(FilesState::with_registry(
            Arc::new(file_options(&config)),
            pools.clone(),
            store_registry,
        ));
        let sync = if config.sources.enabled {
            Some(Arc::new(SourceSyncEngine::new(
                config.clone(),
                pools.clone(),
                blobs.clone(),
            )))
        } else {
            None
        };
        Ok(Self {
            config,
            pools,
            enabled_users,
            blobs,
            oauth,
            files,
            sync,
        })
    }

    /// Start all work that no request waits for.
    #[expect(clippy::disallowed_methods, reason = "sign-in state lives in mcp.*")]
    fn spawn_jobs(&self, shutdown: &watch::Receiver<bool>) -> Result<JoinSet<()>> {
        let Self { config, pools, .. } = self;
        let search = search_options(config);
        let embeddings_on = search.mode != EmbeddingMode::Off;
        let mut jobs = JoinSet::new();
        let extractor = myctx_search::text::Extractor {
            embeddings: embeddings_on,
        };
        jobs.spawn(extractor.run(pools.clone(), self.blobs.clone(), shutdown.clone()));
        if embeddings_on {
            jobs.spawn(myctx_search::embeddings::run_indexer(
                search.profiles,
                pools.clone(),
                shutdown.clone(),
            ));
        }
        jobs.spawn(run_prune_loop(
            self.oauth.clone(),
            pools.main_pool().clone(),
            Duration::from_secs(60),
            shutdown.clone(),
        ));
        jobs.spawn(
            self.files
                .transfers
                .clone()
                .run_background_sweeper(Duration::from_secs(3600), shutdown.clone()),
        );
        if let Some(sync) = &self.sync {
            jobs.spawn(sync.clone().run_background_loop(shutdown.clone()));
        }
        Ok(jobs)
    }
}

/// Wait for the signal to stop. The jobs only return after a shutdown. If one stops before, that is an error, so
/// that the service restarts.
async fn until_stopped(stop: impl Future<Output = ()>, jobs: &mut JoinSet<()>) -> Result<()> {
    tokio::select! {
        () = stop => Ok(()),
        Some(result) = jobs.join_next() => Err(match result {
            Err(error) => anyhow::Error::new(error).context("a background job failed"),
            Ok(()) => anyhow::anyhow!("a background job stopped"),
        }),
    }
}

/// Let the jobs finish what they are doing.
async fn finish_jobs(mut jobs: JoinSet<()>) {
    while let Some(result) = jobs.join_next().await {
        if let Err(error) = result {
            tracing::error!(%error, "background job failed");
        }
    }
}

async fn cmd_worker(startup: StartupArgs) -> Result<()> {
    init_tracing();
    let runtime = Runtime::start(&startup).await?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut jobs = runtime.spawn_jobs(&shutdown_rx)?;
    tracing::info!(jobs = jobs.len(), "myctx worker started");
    let outcome = until_stopped(shutdown_signal(), &mut jobs).await;
    shutdown_tx.send_replace(true);
    finish_jobs(jobs).await;
    runtime.pools.close().await;
    outcome
}

async fn cmd_serve(args: ServeArgs) -> Result<()> {
    init_tracing();
    let runtime = Runtime::start(&args.startup).await?;
    runtime
        .oauth
        .discover_all_oidc_providers()
        .await
        .into_iter()
        .for_each(|(provider_id, issuer, res)| {
            if let Err(err) = res {
                tracing::warn!(
                    provider_id = %provider_id,
                    error = format!("{err:#}"),
                    issuer = %issuer,
                    "OIDC Discovery unavailable at startup; will retry when someone signs in"
                );
            }
        });
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut jobs = if args.with_worker {
        runtime.spawn_jobs(&shutdown_rx)?
    } else {
        tracing::info!(
            "background jobs do not run in this process. Run `myctx worker` as well, or start with --with-worker"
        );
        JoinSet::new()
    };
    let Runtime {
        config,
        pools,
        enabled_users,
        blobs,
        oauth,
        files,
        sync,
    } = runtime;

    let app = build_app(ServerComponents {
        config: config.clone(),
        pools: pools.clone(),
        oauth,
        files,
        blobs,
        sources: sync.map(|sync| SourcesHandle { sync }),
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
        enabled_users = enabled_users.len(),
        sources_enabled = config.sources.enabled,
        "myctx listening"
    );

    let drain = Arc::new(Notify::new());
    let server = axum::serve(listener, app).with_graceful_shutdown(drain.clone().notified_owned());
    let (served, outcome) = tokio::join!(server.into_future(), async {
        let outcome = until_stopped(shutdown_signal(), &mut jobs).await;
        drain.notify_one();
        outcome
    });

    shutdown_tx.send_replace(true);
    finish_jobs(jobs).await;

    tracing::info!("draining database pools");
    pools.close().await;
    served.context("HTTP server exited with error")?;
    outcome
}

fn gc_blobs_report_has_failures(report: &GcBlobsReport) -> bool {
    report.totals.failed > 0
        || report
            .stores
            .iter()
            .any(|s| s.tmp_orphans.as_ref().is_some_and(|t| t.failed > 0))
}

async fn run_prune_loop(
    oauth: Arc<OAuthState>,
    pool: sqlx::PgPool,
    interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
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
                if let Err(err) = sqlx::query("SELECT mcp.prune_links()").execute(&pool).await {
                    tracing::warn!(error = %err, "failed to prune expired links and drafts");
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
                            "expired auth row prune completed with errors"
                        );
                    }
                }
            }
        }
    }
}

async fn cmd_gc(args: &GcArgs) -> Result<()> {
    if !args.daily {
        return collect_garbage(args).await;
    }
    repeat_daily(async || collect_garbage(args).await, shutdown_signal()).await
}

/// A pass always ends before the program does. In the middle of one, a file can be away from its place.
async fn repeat_daily(
    pass: impl AsyncFn() -> Result<()>,
    stop: impl Future<Output = ()> + Send + 'static,
) -> Result<()> {
    // It listens during a pass too, or the signal would end the program at once.
    let mut stop = tokio::spawn(stop);
    loop {
        let hours = match pass().await {
            Ok(()) => 24,
            Err(error) => {
                tracing::error!(error = %format_args!("{error:#}"), "gc failed, trying again in an hour");
                1
            }
        };
        tokio::select! {
            stopped = &mut stop => return stopped.context("cannot wait for the signal to stop"),
            () = tokio::time::sleep(Duration::from_secs(hours * 3600)) => {}
        }
    }
}

/// The trash goes first, because its files still use their contents. If that fails, the contents wait.
async fn collect_garbage(args: &GcArgs) -> Result<()> {
    if args.only != Some(GcStep::Contents) {
        let url = resolve_owner_database_url(args.contents.db.database_url.as_deref())?;
        let pool = connect_same_version(&url).await?;
        let report = if args.contents.dry_run {
            overdue(&pool).await.map(|due| {
                format!(
                    "Would remove from the trash: {} records and {} earlier versions of others. Nothing else uses {} of their stored contents ({} bytes).",
                    due.records, due.versions, due.contents, due.bytes
                )
            })
        } else {
            empty_trash(&pool).await.map(|removed| {
                format!(
                    "Removed from the trash: {} records and {} earlier versions of others.",
                    removed.records, removed.versions
                )
            })
        };
        pool.close().await;
        println!("{}", report?);
    }
    if args.only != Some(GcStep::Trash) {
        cmd_gc_blobs(&args.contents).await?;
    }
    Ok(())
}

async fn cmd_gc_blobs(args: &GcBlobsArgs) -> Result<()> {
    let url = resolve_owner_database_url(args.db.database_url.as_deref())?;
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

    connect_same_version(&url).await?.close().await;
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
        anyhow::bail!(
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
    let url = resolve_owner_database_url(args.db.database_url.as_deref())?;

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
    config.secrets.drop_private_keys();

    let pool = connect_same_version(&url).await?;
    let report = run_migrate_blobs(&registry, &config, &pool, opts).await;
    pool.close().await;

    let report = report?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    if report.failed > 0 {
        anyhow::bail!(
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
            "`s3-qualify` only supports S3 stores (for local stores run `myctx local-qualify --store {store_name}`)"
        )
    })?;
    let client = S3Client::new(
        &stores::s3_connection(&bundle.store),
        &stores::s3_credentials(&bundle.credentials),
    )
    .with_context(|| {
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
            "endpoint": bundle.store.canonical_endpoint(),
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
        anyhow::bail!(
            "local-qualify failed for store {:?} at {}",
            bundle.store_name,
            bundle.blob_dir.display()
        );
    }
    Ok(())
}

fn cmd_backup_manifest(args: BackupManifestArgs) -> Result<()> {
    if args.config.is_none() && std::env::var_os("MYCTX_CONFIG_TOML").is_some() {
        anyhow::bail!(
            "backup-manifest needs a file to back up. Save MYCTX_CONFIG_TOML to a private file and pass its path with --config"
        );
    }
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
        None => Config::configured_bind_addr()
            .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 8090))),
    };

    let url = format!("http://{target}/healthz");
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()
        .context("failed to construct healthcheck HTTP client")?;
    let resp = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("healthcheck request to {url} failed"))?;

    if !resp.status().is_success() {
        anyhow::bail!("healthcheck returned HTTP {}", resp.status());
    }
    Ok(())
}

async fn cmd_doctor() -> Result<()> {
    let report = run_doctor().await;
    print!("{}", report.format_report());
    if !report.all_passed() {
        anyhow::bail!("doctor found {} failing check(s)", report.failed_count());
    }
    Ok(())
}

#[expect(
    clippy::print_stderr,
    reason = "command output for the operator, stdout stays machine-readable"
)]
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
                let outcome =
                    run_keys_init_recover_existing(&stores::key_setup(&bundle), id_path).await?;
                if outcome.marker_created {
                    eprintln!(
                        "Recovered interrupted init for store {:?}: committed missing .myctx-store (store_id={}).",
                        outcome.store_name, outcome.store_id
                    );
                } else {
                    eprintln!(
                        "Verified existing store {:?}: .myctx-store matches keys/gen-1.age (store_id={}, initial_store_name={:?}).",
                        outcome.store_name, outcome.store_id, outcome.initial_store_name
                    );
                }
                eprintln!(
                    "NOTE: Reconstructed commitment is trust-on-first-use operator output; never silently replace existing trusted pins in config.toml.\n"
                );
                print!(
                    "{}",
                    render_keys_recover_existing_snippet(
                        &outcome,
                        &bundle.target.encryption().recipients
                    )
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
            let outcome = run_keys_init_encrypted(
                &stores::key_setup(&bundle),
                verify_identities.as_ref(),
                force,
            )
            .await?;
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
                render_keys_init_snippet(&outcome, &bundle.target.encryption().recipients)
            );
            Ok(())
        }
        KeysAction::Inspect { gen_id, identity } => {
            let bundle = Config::load_encrypted_store_for_inspect(&store_name)?;
            let outcome = run_keys_inspect(&stores::key_setup(&bundle), gen_id, &identity).await?;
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
                render_keys_inspect_snippet(&outcome, &bundle.target.encryption().recipients)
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
                &stores::maintenance(&bundle)?,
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
                let outcome = run_keys_rotate_gen_init_encrypted(
                    &stores::maintenance(&bundle)?,
                    verify_identities.as_ref(),
                )
                .await?;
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
                print!("{}", render_keys_update_hint(&outcome));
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
                    "missing age private identities for store {:?} (set MYCTX_STORE_{}_IDENTITIES_FILE or MYCTX_BLOBS_IDENTITIES_FILE)",
                    bundle.store_name,
                    bundle.store_name.env_suffix()
                )
            })?;
            let opened = stores::open_encrypted_store(&bundle, &identities).await?;
            // Drop and zeroize raw age private identities immediately after opening store.
            drop(identities);

            let db_url = resolve_owner_database_url(rotate_args.database_url.as_deref())?;
            let pool = connect_same_version(&db_url).await?;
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
                anyhow::bail!(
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
            let db_url = resolve_owner_database_url(drain_args.db.database_url.as_deref())?;
            let pool = connect_same_version(&db_url).await?;
            let report = run_keys_drain_uploads(&bundle, &pool, gen_filter).await;
            pool.close().await;

            let report = report?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            // Checked first: these uploads are already `aborted`, so another run skips them.
            if report.s3_cleanup_errors > 0 {
                anyhow::bail!(
                    "keys drain-uploads failed {} S3 cleanup request(s) in store {:?} and will not retry them; remove the data at the keys in the warnings above by hand",
                    report.s3_cleanup_errors,
                    report.store_name
                );
            }
            if report.remaining_non_terminal > 0 {
                anyhow::bail!(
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
    let db_url = resolve_owner_database_url(args.db.database_url.as_deref())?;

    if let Some(ref raw_store) = args.target.store {
        let store_name = StoreName::parse_strict(raw_store)
            .map_err(|e| anyhow::anyhow!("invalid --store {raw_store:?}: {e}"))?;
        let mut bundle = Config::load_encrypted_store_for_cli(&store_name, true)?;
        let identities = bundle.identities.take().with_context(|| {
            format!(
                "missing age private identities for store {:?} (set MYCTX_STORE_{}_IDENTITIES_FILE or MYCTX_BLOBS_IDENTITIES_FILE)",
                bundle.store_name,
                bundle.store_name.env_suffix()
            )
        })?;
        let store = stores::open_encrypted_store(&bundle, &identities).await?;
        // Drop and zeroize raw age private identities immediately after opening store.
        drop(identities);

        let pool = connect_same_version(&db_url).await?;
        let report = run_verify_blobs_encrypted(&store, &pool, opts).await;
        pool.close().await;

        let report = report?;
        println!("{}", serde_json::to_string_pretty(&report)?);
        if report.failed > 0 {
            anyhow::bail!(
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
    let opened = stores::open_encrypted_stores(&config).await?;
    config.secrets.drop_private_keys();

    let pool = connect_same_version(&db_url).await?;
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
        anyhow::bail!(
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
            &stores::maintenance(&bundle)?,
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

#[expect(
    clippy::print_stderr,
    reason = "command output for the operator, stdout stays machine-readable"
)]
async fn cmd_sync_sources(args: SyncSourcesArgs) -> Result<()> {
    init_tracing();

    let mut config = Config::load_from_env()?;
    config.verify_runtime_prereqs()?;
    let (pools, _enabled_users) = connect_database(&config).await?;

    let blobs: Arc<dyn BlobStore> = Arc::new(stores::open_registry(&config).await?);
    // Drop and zeroize all raw age private identities immediately after eager boot validation.
    config.secrets.drop_private_keys();
    let config = Arc::new(config);
    let engine = SourceSyncEngine::new(config.clone(), pools.clone(), blobs);

    let mut failed = 0usize;
    if let Some(source_id) = args.source {
        let outcome = engine.sync_source_by_id(source_id).await?;
        println!(
            "Synced {} ({}): {} imported, {} attachment(s), {} fetched, {} filtered",
            outcome.source_name,
            outcome.owner_role,
            outcome.imported_documents,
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
                    anyhow::bail!("user {:?} not found in mcp.users_ro", raw.trim());
                };
                Some(u.user_id)
            }
            None => None,
        };
        let (results, not_loaded) = engine.sync_all_enabled(user_filter).await?;
        failed += not_loaded;
        if not_loaded > 0 {
            eprintln!("[FAIL] {not_loaded} source(s) could not be loaded, see the log");
        } else if results.is_empty() {
            println!("No enabled email sources found.");
        }
        results.into_iter().for_each(|(src, res)| match res {
            Ok(outcome) => println!(
                "[OK]   {} ({}): {} imported, {} attachment(s), {} fetched, {} filtered",
                outcome.source_name,
                outcome.owner_role,
                outcome.imported_documents,
                outcome.attached_files,
                outcome.fetched_messages,
                outcome.skipped_filtered
            ),
            Err(err) => {
                failed += 1;
                eprintln!("[FAIL] {} ({}): {err}", src.name, src.owner_user_id);
            }
        });
    }

    pools.close().await;
    if failed > 0 {
        anyhow::bail!("{failed} email source sync(s) failed");
    }
    Ok(())
}

async fn cmd_upsert_source(args: UpsertSourceArgs) -> Result<()> {
    if !args.password_stdin {
        anyhow::bail!("--password-stdin is required");
    }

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
    std::io::stdin()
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
        .validate_and_normalize(config.sources.max_initial_messages)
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
    let existing = list_user_sources(&Connections::new(pools.clone()), &caller)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .into_iter()
        .find(|s| s.name.eq_ignore_ascii_case(name.as_str()));

    let owner = SourceOwner {
        id: owner_user_id,
        username: &owner_role,
    };
    let (record, created) = if let Some(prev) = existing {
        let Some(prev_imap) = prev.imap_config() else {
            pools.close().await;
            anyhow::bail!(
                "source {:?} already exists as a non-IMAP connector ({})",
                prev.name,
                prev.kind.as_str()
            );
        };
        imap_cfg.sender_rules = prev_imap.sender_rules.clone();
        imap_cfg.only_matching_rules = prev_imap.only_matching_rules;
        imap_cfg.max_initial_messages = prev_imap.max_initial_messages;
        imap_cfg.poll_interval = prev_imap.poll_interval;
        let cfg_enum = SourceConfig::Imap(imap_cfg);
        let updated = update_source_tx(
            pools
                .begin_write_tx(&caller)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?,
            pools.keys(),
            owner,
            prev.id,
            SourceChange {
                name,
                config: cfg_enum,
                credentials: CredentialUpdate::Replace(creds),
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
            &pools,
            &caller,
            owner,
            config.sources.max_sources_per_user,
            SourceChange {
                name,
                config: SourceConfig::Imap(imap_cfg),
                credentials: CredentialUpdate::Replace(creds),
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

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "cannot listen for Ctrl-C");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(err) => tracing::error!(error = %err, "cannot listen for SIGTERM"),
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
#[path = "main_tests.rs"]
mod tests;
