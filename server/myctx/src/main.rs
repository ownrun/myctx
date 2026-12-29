//! Which command runs, and what does it print?
//!
//! Never knows: Requests and SQL.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{ArgAction, Args, Parser, Subcommand};
use myctx_admin::blobs::{
    BackupManifestArgs, KeysArgs, LocalQualifyArgs, MigrateBlobsArgs, RecoverBlobArgs,
    S3QualifyArgs, VerifyBlobsArgs, cmd_backup_manifest, cmd_keys, cmd_local_qualify,
    cmd_migrate_blobs, cmd_recover_blob, cmd_s3_qualify, cmd_verify_blobs,
};
use myctx_admin::database::{
    self, DatabaseUrlArg, MigrateArgs, RevertArgs, SearchLanguagesArgs, connect,
    resolve_owner_database_url,
};
use myctx_admin::database_key::{KeyArgs, cmd_key};
use myctx_admin::embeddings::{EmbeddingsArgs, cmd_embeddings};
use myctx_admin::gc::{GcArgs, GcBlobsArgs, cmd_gc, cmd_gc_blobs};
use myctx_admin::provision::{BootstrapArgs, cmd_bootstrap};
use myctx_admin::users::{OwnershipArgs, UsersArgs, run_ownership_cmd, run_users_cmd};
use myctx_server::{ImapSource, UpsertedSource, run_doctor};
use tracing_subscriber::EnvFilter;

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
                print!("{}", myctx_schema::SETUP_SQL);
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
        Command::Serve(args) => {
            init_tracing();
            let wait_for_db = args.startup.wait_for_db();
            myctx_server::serve(wait_for_db, args.with_worker, shutdown_signal()).await
        }
        Command::Worker(startup) => {
            init_tracing();
            myctx_server::worker(startup.wait_for_db(), shutdown_signal()).await
        }
        Command::Db(command) | Command::LegacyDb(command) => command.run().await,
        Command::Embeddings(args) => {
            with_owner_pool(args.database.database_url.as_deref(), async |pool| {
                myctx_schema::check_version(pool).await?;
                cmd_embeddings(pool, &args).await
            })
            .await
        }
        Command::SearchLanguages(args) => {
            with_owner_pool(args.database_url.as_deref(), async |pool| {
                myctx_schema::check_version(pool).await?;
                database::cmd_search_languages(pool, &args).await
            })
            .await
        }
        Command::Users(args) => run_users_cmd(args).await,
        Command::Ownership(args) => run_ownership_cmd(args).await,
        Command::Gc(args) => cmd_gc(&args, shutdown_signal()).await,
        Command::GcBlobs(args) => cmd_gc_blobs(&args).await,
        Command::MigrateBlobs(args) => cmd_migrate_blobs(args).await,
        Command::S3Qualify(args) => cmd_s3_qualify(args).await,
        Command::LocalQualify(args) => cmd_local_qualify(args),
        Command::BackupManifest(args) => cmd_backup_manifest(args),
        Command::Healthcheck { addr } => myctx_server::healthcheck(addr).await,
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
    fn wait_for_db(&self) -> Duration {
        Duration::from_secs(self.wait_for_db_secs.into())
    }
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
async fn cmd_sync_sources(args: SyncSourcesArgs) -> Result<()> {
    init_tracing();

    let mut failed = 0usize;
    if let Some(source_id) = args.source {
        let outcome = myctx_server::sync_source(source_id).await?;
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
        let (results, not_loaded) = myctx_server::sync_sources(args.user.as_deref()).await?;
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

    if failed > 0 {
        anyhow::bail!("{failed} email source sync(s) failed");
    }
    Ok(())
}

async fn cmd_upsert_source(args: UpsertSourceArgs) -> Result<()> {
    if !args.password_stdin {
        anyhow::bail!("--password-stdin is required");
    }

    let UpsertedSource {
        record,
        owner_role,
        created,
    } = myctx_server::upsert_source(
        ImapSource {
            user: args.user,
            name: args.name,
            host: args.host,
            port: args.port,
            tls_mode: args.tls_mode,
            username: args.username,
            folders: args.folders,
            tags: args.tags,
            sync_mode: args.sync_mode,
            save_attachments: args.save_attachments,
            no_test: args.no_test,
        },
        std::io::stdin(),
    )
    .await?;
    let (host, port) = record
        .imap_config()
        .map_or(("", 0), |c| (c.host.as_str(), c.port));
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
