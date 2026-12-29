//! The key for sensitive texts and logins, which the database holds sealed for the server key and the recovery key.
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use myctx_config::load_server_key;
use myctx_keyfiles::{AgeRecipient, ParsedIdentities};
use myctx_sealing::{DatabaseKey, SealedKey, SealedKeyInfo, new_identity};
use secrecy::ExposeSecret as _;
use sqlx::{PgExecutor, PgPool};

use super::database::{DatabaseUrlArg, connect_same_version, resolve_owner_database_url};

#[derive(Debug, Clone, Default, Args)]
pub struct RecoveryRecipientArg {
    /// The public part (age1pq...) of the recovery key. `myctx db key new` makes one. Whoever has the private part
    /// can open every sensitive record without the server, so keep it offline.
    #[arg(long, env = "MYCTX_RECOVERY_RECIPIENT")]
    recovery_recipient: Option<String>,
}

impl RecoveryRecipientArg {
    fn parse(&self) -> Result<Option<AgeRecipient>> {
        self.recovery_recipient
            .as_deref()
            .map(str::trim)
            .filter(|raw| !raw.is_empty())
            .map(|raw| {
                AgeRecipient::try_new_pq(raw)
                    .context("invalid --recovery-recipient or MYCTX_RECOVERY_RECIPIENT")
            })
            .transpose()
    }
}

#[derive(Debug, Clone, Args)]
pub struct KeyArgs {
    #[command(subcommand)]
    action: KeyAction,
}

#[derive(Debug, Clone, Subcommand)]
enum KeyAction {
    /// Print a new private key with its public part. Make one for the server and one for the recovery
    New,
    /// Show the key of the database and which keys open it. Needs the server key
    Show(DatabaseUrlArg),
    /// Check that a recovery key opens the key of the database. Do this once a year
    Test {
        #[command(flatten)]
        database: DatabaseUrlArg,
        /// File with the private recovery key that only you can read
        #[arg(long)]
        recovery_key_file: PathBuf,
    },
    /// Seal the key of the database for the present server key and a recovery key, after one of them was replaced
    ///
    /// Texts and logins stay as they are. Restart the server afterwards. This does not lock out someone who has opened the
    /// key of the database with a stolen key: they can open every copy of the database, also later ones.
    Reseal {
        #[command(flatten)]
        database: DatabaseUrlArg,
        #[command(flatten)]
        recovery: RecoveryRecipientArg,
        /// File with the old server key, if it was replaced
        #[arg(long)]
        old_server_key_file: Option<PathBuf>,
        /// File with the private recovery key, if the old server key is lost. Nothing shows then whether someone has
        /// replaced the key in the database
        #[arg(long, conflicts_with = "old_server_key_file")]
        recovery_key_file: Option<PathBuf>,
    },
}

fn server_identities() -> Result<ParsedIdentities> {
    find_server_identities()?.context("missing MYCTX_SERVER_KEY_FILE or MYCTX_SERVER_KEY")
}

fn find_server_identities() -> Result<Option<ParsedIdentities>> {
    load_server_key()?
        .map(|key| ParsedIdentities::parse(key.expose_secret(), false))
        .transpose()
        .context("invalid MYCTX_SERVER_KEY_FILE or MYCTX_SERVER_KEY")
}

fn read_identities(file: &Path) -> Result<ParsedIdentities> {
    ParsedIdentities::parse(
        ParsedIdentities::read_secret_file(file)?.expose_secret(),
        false,
    )
}

fn recipients(server: &ParsedIdentities, recovery: AgeRecipient) -> Result<Vec<AgeRecipient>> {
    let mut all = server.recipients()?;
    anyhow::ensure!(
        !all.contains(&recovery),
        "the recovery key is the server key. Make another one with `myctx db key new`"
    );
    all.push(recovery);
    Ok(all)
}

async fn sealed_key(db: impl PgExecutor<'_>) -> Result<Option<SealedKey>> {
    let row: Option<(Vec<u8>, Vec<u8>)> =
        sqlx::query_as("SELECT sealed, proof FROM mcp.database_key")
            .fetch_optional(db)
            .await?;
    Ok(row.map(|(sealed, proof)| SealedKey { sealed, proof }))
}

/// A new key for a database without one, if there are a server key and a recovery key. Otherwise the key that the
/// database has, if the server key opens it.
pub(super) async fn keys_for_upgrade(
    pool: &PgPool,
    recovery: &RecoveryRecipientArg,
) -> Result<(Option<(SealedKey, DatabaseKey)>, Option<DatabaseKey>)> {
    let may_have_one: bool =
        sqlx::query_scalar("SELECT to_regclass('mcp.database_key') IS NOT NULL")
            .fetch_one(pool)
            .await?;
    let server = find_server_identities()?;
    if may_have_one && let Some(present) = sealed_key(pool).await? {
        // `reseal` needs a database of this version, so this must not stop the migration.
        let opened = server.map(|server| present.open(&server));
        if matches!(opened, Some(Err(_))) {
            println!(
                "Warning: this server key does not open the key of the database, so the server will not start with it. Use the right one, or replace it with `myctx db key reseal`."
            );
        }
        let key = opened.and_then(Result::ok).map(|(key, _)| key);
        return Ok((None, key));
    }
    match (server, recovery.parse()?) {
        (Some(server), Some(recovery)) => {
            let new_key = SealedKey::generate(&recipients(&server, recovery)?, &server)?;
            Ok((Some(new_key), None))
        }
        (None, Some(_)) => {
            anyhow::bail!(
                "a recovery key alone is not enough. Set MYCTX_SERVER_KEY_FILE or MYCTX_SERVER_KEY too"
            )
        }
        (server, None) => {
            if server.is_some() {
                println!(
                    "There is no recovery key, so sensitive records and connected services stay off. Set MYCTX_RECOVERY_RECIPIENT and run this again to turn them on."
                );
            }
            Ok((None, None))
        }
    }
}

fn describe(key: &DatabaseKey, info: &SealedKeyInfo) {
    println!(
        "Key {}, made at {}. It opens with:",
        key.id(),
        info.created_at
    );
    info.recipients
        .iter()
        .for_each(|recipient| println!("  {recipient}"));
}

fn open_with_recovery_key(
    sealed: &SealedKey,
    recovery: &ParsedIdentities,
) -> Result<(DatabaseKey, SealedKeyInfo)> {
    let (key, info) = sealed
        .open_with_recovery_key(recovery)
        .context("this recovery key does not open the key of the database")?;
    // The recovery key is the last one. See `recipients`.
    let expected = info.recipients.last().context("no recovery key")?;
    anyhow::ensure!(
        recovery.recipients()?.contains(expected),
        "this is the server key, not the recovery key"
    );
    Ok((key, info))
}

async fn open(database: &DatabaseUrlArg) -> Result<(PgPool, SealedKey)> {
    let url = resolve_owner_database_url(database.database_url.as_deref())?;
    let pool = connect_same_version(&url).await?;
    let sealed = sealed_key(&pool)
        .await?
        .context("this database has no key yet. `myctx db migrate` makes one")?;
    Ok((pool, sealed))
}

pub async fn cmd_key(args: KeyArgs) -> Result<()> {
    match args.action {
        KeyAction::New => {
            let (private, public) = new_identity()?;
            println!("# public key: {public}\n{}", private.expose_secret());
        }
        KeyAction::Show(database) => {
            let server = server_identities()?;
            let (_pool, sealed) = open(&database).await?;
            let (key, info) = sealed.open(&server)?;
            describe(&key, &info);
        }
        KeyAction::Test {
            database,
            recovery_key_file,
        } => {
            let recovery = read_identities(&recovery_key_file)?;
            let (_pool, sealed) = open(&database).await?;
            let (key, info) = open_with_recovery_key(&sealed, &recovery)?;
            println!("This recovery key works.");
            describe(&key, &info);
        }
        KeyAction::Reseal {
            database,
            recovery,
            old_server_key_file,
            recovery_key_file,
        } => {
            let server = server_identities()?;
            let recovery = recovery
                .parse()?
                .context("missing --recovery-recipient or MYCTX_RECOVERY_RECIPIENT")?;
            let (pool, sealed) = open(&database).await?;
            let opens = match (&recovery_key_file, &old_server_key_file) {
                (Some(file), _) => {
                    let old_recovery = read_identities(file)?;
                    open_with_recovery_key(&sealed, &old_recovery)?;
                    old_recovery
                }
                (None, old_server) => {
                    let old = old_server.as_deref().map(read_identities).transpose()?;
                    let old = match old {
                        Some(old) => old,
                        None => server_identities()?,
                    };
                    // This fails if someone has replaced the key in the database.
                    sealed.open(&old).context(
                        "this server key does not open the key of the database. Name the old one with --old-server-key-file, or the recovery key with --recovery-key-file",
                    )?;
                    old
                }
            };
            let resealed = sealed.reseal(&opens, &recipients(&server, recovery)?, &server)?;
            let (key, info) = resealed.open(&server)?;
            let changed = sqlx::query(
                "UPDATE mcp.database_key SET sealed = $1, proof = $2, updated_at = now() WHERE sealed = $3",
            )
            .bind(&resealed.sealed)
            .bind(&resealed.proof)
            .bind(&sealed.sealed)
            .execute(&pool)
            .await?;
            anyhow::ensure!(
                changed.rows_affected() == 1,
                "the key changed at the same time. Try again"
            );
            describe(&key, &info);
        }
    }
    Ok(())
}
