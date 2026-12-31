//! The key for sensitive texts and logins, which the database holds sealed for the main key and the restore key.
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use myctx_age_keys::{AgeIdentities, AgeRecipient, ClassicalKeys, new_identity};
use myctx_config::{load_main_key, refuse_old_name};
use myctx_sealing::{DataKey, OpenedKey, SealedKey, SealedKeyError};
use sqlx::{PgExecutor, PgPool};

use crate::database::{DatabaseUrlArg, connect_same_version, resolve_owner_database_url};
use crate::key_file::read_identities;

#[derive(Debug, Clone, Default, Args)]
pub struct RestoreRecipientArg {
    /// The public part (age1pq...) of the restore key. `myctx db key new` makes one. Whoever has the private part
    /// can open every sensitive record without the server, so keep it offline.
    // Someone can put the private key there by mistake.
    #[arg(long, env = "MYCTX_RESTORE_RECIPIENT", hide_env_values = true)]
    restore_recipient: Option<String>,
}

impl RestoreRecipientArg {
    fn parse(&self) -> Result<Option<AgeRecipient>> {
        let given = self.restore_recipient.as_deref().map(str::trim);
        let Some(raw) = given.filter(|raw| !raw.is_empty()) else {
            refuse_old_name(
                "MYCTX_RECOVERY_RECIPIENT",
                "MYCTX_RESTORE_RECIPIENT",
                &[""],
                |name| std::env::var(name).ok(),
            )?;
            return Ok(None);
        };
        AgeRecipient::try_new_pq(raw)
            .context("invalid --restore-recipient or MYCTX_RESTORE_RECIPIENT")
            .map(Some)
    }
}

#[derive(Debug, Clone, Args)]
pub struct KeyArgs {
    #[command(subcommand)]
    action: KeyAction,
}

#[derive(Debug, Clone, Subcommand)]
enum KeyAction {
    /// Print a new private key with its public part. Make one as the main key and one as the restore key
    New,
    /// Show which keys open the data key. Needs the main key
    Show(DatabaseUrlArg),
    /// Check that a restore key opens the data key. Do this once a year
    Test {
        #[command(flatten)]
        database: DatabaseUrlArg,
        /// File with the private restore key that only you can read
        #[arg(long)]
        restore_key_file: PathBuf,
    },
    /// Seal the data key for the present main key and a restore key, after one of them was replaced
    ///
    /// Texts and logins stay as they are. Restart the server afterwards. This does not lock out someone who has opened the
    /// data key with a stolen key: they can open every copy of the database, also later ones.
    Reseal {
        #[command(flatten)]
        database: DatabaseUrlArg,
        #[command(flatten)]
        restore: RestoreRecipientArg,
        /// File with the old main key, if it was replaced
        #[arg(long)]
        old_main_key_file: Option<PathBuf>,
        /// File with the private restore key, if the old main key is lost. Nothing shows then whether someone has
        /// replaced the key in the database
        #[arg(long, conflicts_with = "old_main_key_file")]
        restore_key_file: Option<PathBuf>,
    },
}

fn main_identities() -> Result<AgeIdentities> {
    load_main_key()?.context("missing MYCTX_MAIN_KEY_FILE or MYCTX_MAIN_KEY")
}

async fn sealed_key(db: impl PgExecutor<'_>) -> Result<Option<SealedKey>> {
    let row: Option<(Vec<u8>, Vec<u8>)> =
        sqlx::query_as("SELECT sealed, proof FROM mcp.database_key")
            .fetch_optional(db)
            .await?;
    Ok(row.map(|(sealed, proof)| SealedKey { sealed, proof }))
}

/// A new key for a database without one, if there are a main key and a restore key. Otherwise the key that the
/// database has, if the main key opens it.
pub(super) async fn keys_for_upgrade(
    pool: &PgPool,
    restore: &RestoreRecipientArg,
) -> Result<(Option<(SealedKey, DataKey)>, Option<DataKey>)> {
    let may_have_one: bool =
        sqlx::query_scalar("SELECT to_regclass('mcp.database_key') IS NOT NULL")
            .fetch_one(pool)
            .await?;
    let main = load_main_key()?;
    if may_have_one && let Some(present) = sealed_key(pool).await? {
        // `reseal` needs a database of this version, so this must not stop the migration.
        let opened = main.map(|main| present.open(&main));
        if matches!(opened, Some(Err(_))) {
            println!(
                "Warning: this main key does not open the data key, so the server will not start with it. Use the right one, or replace it with `myctx db key reseal`."
            );
        }
        let key = opened.and_then(Result::ok).map(|opened| opened.key);
        return Ok((None, key));
    }
    match (main, restore.parse()?) {
        (Some(main), Some(restore)) => {
            let new_key = SealedKey::generate(&main, &restore)?;
            Ok((Some(new_key), None))
        }
        (None, Some(_)) => {
            anyhow::bail!(
                "a restore key alone is not enough. Set MYCTX_MAIN_KEY_FILE or MYCTX_MAIN_KEY too"
            )
        }
        (main, None) => {
            if main.is_some() {
                println!(
                    "There is no restore key, so sensitive records and connected services stay off. Set MYCTX_RESTORE_RECIPIENT and run this again to turn them on."
                );
            }
            Ok((None, None))
        }
    }
}

fn describe(opened: &OpenedKey) {
    println!(
        "Key {}, made at {}. It opens with:",
        opened.key.id(),
        opened.created_at
    );
    opened
        .recipients
        .iter()
        .for_each(|recipient| println!("  {recipient}"));
}

fn open_with_restore_key(sealed: &SealedKey, restore: &AgeIdentities) -> Result<OpenedKey> {
    sealed
        .open_with_restore_key(restore)
        .map_err(|err| match err {
            SealedKeyError::NotRestoreKey => err.into(),
            err => anyhow::Error::new(err).context("this restore key does not open the data key"),
        })
}

async fn open(database: &DatabaseUrlArg) -> Result<(PgPool, SealedKey)> {
    let url = resolve_owner_database_url(database.database_url.as_ref())?;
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
            println!("# public key: {public}\n{}", private.as_ref().expose());
        }
        KeyAction::Show(database) => {
            let main = main_identities()?;
            let (_pool, sealed) = open(&database).await?;
            describe(&sealed.open(&main)?);
        }
        KeyAction::Test {
            database,
            restore_key_file,
        } => {
            let restore = read_identities(
                "--restore-key-file",
                &restore_key_file,
                ClassicalKeys::Refused,
            )?;
            let (_pool, sealed) = open(&database).await?;
            let opened = open_with_restore_key(&sealed, &restore)?;
            println!("This restore key works.");
            describe(&opened);
        }
        KeyAction::Reseal {
            database,
            restore,
            old_main_key_file,
            restore_key_file,
        } => {
            let main = main_identities()?;
            let restore = restore
                .parse()?
                .context("missing --restore-recipient or MYCTX_RESTORE_RECIPIENT")?;
            let (pool, sealed) = open(&database).await?;
            let old_restore = restore_key_file
                .map(|file| read_identities("--restore-key-file", &file, ClassicalKeys::Refused))
                .transpose()?;
            let old_main = old_main_key_file
                .map(|file| read_identities("--old-main-key-file", &file, ClassicalKeys::Refused))
                .transpose()?;
            let opened = if let Some(old_restore) = &old_restore {
                open_with_restore_key(&sealed, old_restore)?
            } else {
                let old = old_main.as_ref().unwrap_or(&main);
                // This fails if someone has replaced the key in the database.
                sealed.open(old).context(
                    "this main key does not open the data key. Name the old one with --old-main-key-file, or the restore key with --restore-key-file",
                )?
            };
            let (resealed, opened) = opened.reseal(&main, &restore)?;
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
            describe(&opened);
        }
    }
    Ok(())
}
