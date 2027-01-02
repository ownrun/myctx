//! Which command runs, and what does it print?
//!
//! Never knows: Requests and SQL.
//!
//! It logs the signal that stops the server.

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{ArgAction, Args, Parser, Subcommand};
use myctx_admin::blobs::{
    BackupManifestArgs, KeysArgs, LocalQualifyArgs, MigrateBlobsArgs, RecoverBlobArgs,
    S3QualifyArgs, VerifyBlobsArgs, cmd_backup_manifest, cmd_keys, cmd_local_qualify,
    cmd_migrate_blobs, cmd_recover_blob, cmd_s3_qualify, cmd_verify_blobs,
};
use myctx_admin::database::{DbCommand, SearchLanguagesArgs, run_search_languages_cmd};
use myctx_admin::embeddings::{EmbeddingsArgs, run_embeddings_cmd};
use myctx_admin::gc::{GcArgs, GcBlobsArgs, cmd_gc, cmd_gc_blobs};
use myctx_admin::ownership::{OwnershipArgs, run_ownership_cmd};
use myctx_admin::users::{UsersArgs, run_users_cmd};
use myctx_server::{ImapConnectedAccount, UpsertedConnectedAccount, run_doctor};
use myctx_types::{ConnectedAccountUuid, ImapTlsMode, SyncMode};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "myctx",
    version,
    about = "Self-hosted MCP server for private and shared notes and files",
    after_help = "Set MYCTX_DATABASE_URL or MYCTX_DATABASE_URL_FILE for owner commands. Services use server.db_url unless you set one of these overrides."
)]
struct Cli {
    /// File with the main age key for secrets.encrypted. Use /dev/stdin to read a pipe.
    #[arg(long, global = true, value_name = "PATH")]
    key_file: Option<PathBuf>,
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
    /// The settings are in the file that MYCTX_CONFIG names, or /etc/myctx/config.toml.
    /// Where you cannot give the server a file, put the whole text into MYCTX_CONFIG_TOML.
    /// The server does not start if both variables are set.
    Serve(ServeArgs),
    /// Run the background jobs: index files and embeddings, sync connected accounts and clean up expired data
    ///
    /// Uses the settings of the server. Only the optional private unlock address opens a port.
    Worker(WorkerArgs),
    /// Print the public recipient of this installation after its first start with unlock_listen
    TransportKey,
    /// Initialize PostgreSQL, manage migrations and check the database
    #[command(subcommand)]
    Db(DbCommand),
    // Old scripts and released integrations use the same commands at the root.
    #[command(flatten)]
    LegacyDb(DbCommand),
    /// Show or set the search languages (must run as DB owner `myctx_owner`; `--set` reindexes every document)
    SearchLanguages(SearchLanguagesArgs),
    /// Show or change user and circle enrollment for hosted embeddings (database owner only)
    Embeddings(EmbeddingsArgs),
    /// Manage SQL user accounts, identities, invites, merges, and session revocations (must run as `myctx_owner`)
    Users(UsersArgs),
    /// Inspect and transfer circle/document ownership and locate orphaned resources (must run as `myctx_owner`)
    Ownership(OwnershipArgs),
    /// Empty the trash of what is overdue, then delete stored contents that nothing uses (as `myctx_runtime`)
    ///
    /// The worker already does this daily. Nobody can restore what it removes.
    Gc(GcArgs),
    /// Collect unused files across local and S3 stores as `myctx_runtime`
    ///
    /// The second step of `myctx gc` alone. The trash stays as it is.
    GcBlobs(GcBlobsArgs),
    /// Copy blobs between configured stores (`local`, `local_enc`, S3) without deleting source blobs (must run as `myctx_owner`)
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
    /// Read the contents in encrypted stores and check them against the database, and note missing ones in the audit log (must run as DB owner `myctx_owner`)
    VerifyBlobs(VerifyBlobsArgs),
    /// Decrypt an LCB2 blob offline from disk or directly from an encrypted store (zero Postgres dependency)
    RecoverBlob(RecoverBlobArgs),
    /// Sync the enabled connected accounts once
    #[command(aliases = ["sync-plugins", "sync-sources"])]
    SyncConnectedAccounts(SyncConnectedAccountsArgs),
    /// Connect a mailbox for a user, or change it (password read strictly from stdin)
    #[command(aliases = ["upsert-plugin", "upsert-source"])]
    UpsertConnectedAccount(UpsertConnectedAccountArgs),
}

fn hide_legacy_db_command(command: clap::Command) -> clap::Command {
    if DbCommand::has_subcommand(command.get_name()) {
        command.hide(true)
    } else {
        command
    }
}

#[derive(Args)]
struct UpsertConnectedAccountArgs {
    /// Username owning this connected account (must be enabled in `context.users`)
    #[arg(long)]
    user: String,
    /// Human-friendly connected account name (upsert key per user, case-insensitive)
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
    tls_mode: ImapTlsMode,
    /// IMAP login username / email address
    #[arg(long)]
    username: String,
    /// Required flag: read IMAP password from stdin (never passed via CLI arguments)
    #[arg(long, required = true)]
    password_stdin: bool,
    /// IMAP folder(s) to associate with this connected account (repeatable; defaults to `["INBOX"]`)
    #[arg(long = "folder")]
    folders: Vec<String>,
    /// Default tag(s) for imported emails (repeatable; defaults to `["email"]`)
    #[arg(long = "tag")]
    tags: Vec<String>,
    /// Sync mode: `manual` (default - on-demand search/read/import only) or `auto`
    #[arg(long, default_value = "manual")]
    sync_mode: SyncMode,
    /// Whether to save safe PDF & image attachments into `context.record_versions`
    #[arg(long, default_value_t = true, action = ArgAction::Set)]
    save_attachments: bool,
    /// Skip the pre-save live IMAP connectivity & login test
    #[arg(long)]
    no_test: bool,
}

#[derive(Args)]
struct SyncConnectedAccountsArgs {
    /// Only the connected accounts of this user, by name or ID
    #[arg(long, conflicts_with = "connected_account")]
    user: Option<String>,
    /// Only the connected account with this ID
    #[arg(long, aliases = ["plugin", "source"], conflicts_with = "user")]
    connected_account: Option<ConnectedAccountUuid>,
}

#[tokio::main]
async fn main() -> Result<()> {
    #[cfg(unix)]
    disable_core_dumps()?;
    // Reject the retired option before clap can repeat an address in a diagnostic.
    anyhow::ensure!(
        !std::env::args_os()
            .skip(1)
            .take_while(|arg| arg != "--")
            .any(|arg| arg == "--database-url"
                || arg.as_encoded_bytes().starts_with(b"--database-url=")),
        "--database-url was removed. Set MYCTX_DATABASE_URL or MYCTX_DATABASE_URL_FILE"
    );
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error)
            if error.kind() == clap::error::ErrorKind::MissingRequiredArgument
                && std::env::args_os().any(|arg| arg == "recover-blob")
                && std::env::args_os().any(|arg| {
                    arg == "--key-file" || arg.as_encoded_bytes().starts_with(b"--key-file=")
                })
                && !std::env::args_os().any(|arg| {
                    arg == "--store" || arg.as_encoded_bytes().starts_with(b"--store=")
                }) =>
        {
            anyhow::bail!(
                "recover-blob now takes the store generation in --gen-file. Use --key-file only for the main key with --store"
            )
        }
        Err(error) => error.exit(),
    };
    if matches!(cli.command, Command::UpsertConnectedAccount(_))
        && let Some(path) = &cli.key_file
    {
        anyhow::ensure!(
            ![
                Path::new("/dev/stdin"),
                Path::new("/dev/fd/0"),
                Path::new("/proc/self/fd/0")
            ]
            .contains(&path.as_path()),
            "--password-stdin needs standard input. Give --key-file a separate file"
        );
    }
    if !matches!(cli.command, Command::Serve(_) | Command::Worker(_)) {
        init_command_tracing();
        if let Some(path) = cli.key_file.as_deref()
            && !matches!(cli.command, Command::BackupManifest(_))
        {
            return myctx_admin::with_key_file(path, Box::pin(run(cli.command, None))).await;
        }
    }
    run(cli.command, cli.key_file.as_deref()).await
}

async fn run(command: Command, key_file: Option<&Path>) -> Result<()> {
    match command {
        Command::Serve(args) => {
            init_tracing();
            let wait_for_db = args.startup.wait_for_db();
            myctx_server::serve(wait_for_db, args.with_worker, key_file, shutdown_signal()).await
        }
        Command::Worker(args) => {
            init_tracing();
            myctx_server::worker(
                args.startup.wait_for_db(),
                key_file,
                args.unlock_listen,
                shutdown_signal(),
            )
            .await
        }
        Command::TransportKey => {
            println!("{}", myctx_server::transport_key()?);
            Ok(())
        }
        Command::Db(command) | Command::LegacyDb(command) => {
            command.run(&myctx_server::connectors()).await
        }
        Command::Embeddings(args) => run_embeddings_cmd(args).await,
        Command::SearchLanguages(args) => run_search_languages_cmd(args).await,
        Command::Users(args) => run_users_cmd(args, &myctx_server::connectors()).await,
        Command::Ownership(args) => run_ownership_cmd(args).await,
        Command::Gc(args) => cmd_gc(&args).await,
        Command::GcBlobs(args) => cmd_gc_blobs(&args).await,
        Command::MigrateBlobs(args) => cmd_migrate_blobs(args).await,
        Command::S3Qualify(args) => cmd_s3_qualify(args).await,
        Command::LocalQualify(args) => cmd_local_qualify(args),
        Command::BackupManifest(args) => cmd_backup_manifest(args, key_file),
        Command::Healthcheck { addr } => myctx_server::healthcheck(addr).await,
        Command::Doctor => cmd_doctor().await,
        Command::Keys(args) => cmd_keys(args).await,
        Command::VerifyBlobs(args) => cmd_verify_blobs(args).await,
        Command::RecoverBlob(args) => cmd_recover_blob(args).await,
        Command::SyncConnectedAccounts(args) => cmd_sync_connected_accounts(args).await,
        Command::UpsertConnectedAccount(args) => cmd_upsert_connected_account(args).await,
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
    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,sqlx=warn"));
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
struct WorkerArgs {
    #[command(flatten)]
    startup: StartupArgs,
    /// Private address for this worker to wait for the main key, separate from the server
    #[arg(long, conflicts_with = "key_file")]
    unlock_listen: Option<SocketAddr>,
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

async fn cmd_sync_connected_accounts(args: SyncConnectedAccountsArgs) -> Result<()> {
    let mut failed = 0usize;
    if let Some(connected_account_id) = args.connected_account {
        let outcome =
            myctx_server::sync_connected_account(connected_account_id, shutdown_signal()).await?;
        println!(
            "Synced {} ({}): {} imported, {} attachment(s), {} fetched, {} filtered",
            outcome.connected_account_name,
            outcome.owner_role,
            outcome.imported_documents,
            outcome.attached_files,
            outcome.fetched_messages,
            outcome.skipped_filtered
        );
    } else {
        let (results, not_loaded) =
            myctx_server::sync_connected_accounts(args.user.as_deref(), shutdown_signal()).await?;
        failed += not_loaded;
        if not_loaded > 0 {
            writeln!(
                std::io::stderr(),
                "[FAIL] {not_loaded} connected account(s) could not be loaded, see the log"
            )?;
        } else if results.is_empty() {
            println!("No enabled connected accounts to sync.");
        }
        results.into_iter().try_for_each(|(src, res)| match res {
            Ok(outcome) => writeln!(
                std::io::stdout(),
                "[OK]   {} ({}): {} imported, {} attachment(s), {} fetched, {} filtered",
                outcome.connected_account_name,
                outcome.owner_role,
                outcome.imported_documents,
                outcome.attached_files,
                outcome.fetched_messages,
                outcome.skipped_filtered
            ),
            Err(err) => {
                failed += 1;
                writeln!(
                    std::io::stderr(),
                    "[FAIL] {} ({}): {err:#}",
                    src.name,
                    src.owner_user_id
                )
            }
        })?;
    }

    if failed > 0 {
        anyhow::bail!("the sync of {failed} connected account(s) failed");
    }
    Ok(())
}

async fn cmd_upsert_connected_account(args: UpsertConnectedAccountArgs) -> Result<()> {
    let UpsertedConnectedAccount {
        record,
        owner_role,
        created,
    } = myctx_server::upsert_connected_account(
        ImapConnectedAccount {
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
    println!(
        "{}",
        serde_json::json!({
            "id": record.id,
            "owner_user_id": record.owner_user_id,
            "owner_role": owner_role.as_str(),
            "name": record.name,
            "kind": record.kind.as_str(),
            "host": record.settings.saved["host"],
            "port": record.settings.saved["port"],
            "sync_mode": record.settings.sync_mode.as_str(),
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
