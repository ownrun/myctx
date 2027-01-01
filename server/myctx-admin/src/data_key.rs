//! The key for sensitive texts and logins, which the database holds sealed for the main key and the restore key.
use std::fs::File;
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use myctx_age_keys::{AgeIdentities, AgeRecipient, ClassicalKeys, new_identity};
use myctx_config::{load_main_key, missing_main_key_file, refuse_old_name};
use myctx_connector_host::Connectors;
use myctx_schema::{UpgradeKey, allow_all_keys, allow_only_key, check_version};
use myctx_sealing::Keys;
use myctx_sealing::{OpenedKey, SealedKey, SealedKeyError};
use myctx_secret::SecretText;
use sqlx::{Executor as _, PgExecutor, PgPool};
use tempfile::NamedTempFile;

use crate::database::{
    DatabaseUrlArg, connect_same_version, owner_pool_options, resolve_owner_database_url,
};
use crate::key_file::read_identities;
use crate::owner::{OwnerTx, assert_owner, begin_owner_tx};

mod encrypt_again;
use encrypt_again::{encrypt_again, lock_alone};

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
    /// data key with a stolen key: they can open every copy of the database, also later ones. `replace-data-key` does.
    Reseal {
        #[command(flatten)]
        database: DatabaseUrlArg,
        #[command(flatten)]
        restore: RestoreRecipientArg,
        #[command(flatten)]
        old: OldKeyArg,
    },
    /// Make a new data key and encrypt all sensitive texts and logins again, after somebody else had one of the keys
    ///
    /// Stop the server and the worker first, and make a new main key. If the restore key leaked, make a new one too. If
    /// this stops before the end, nothing has changed. Copies and backups from before still open with the old keys.
    ReplaceDataKey {
        #[command(flatten)]
        database: DatabaseUrlArg,
        #[command(flatten)]
        restore: RestoreRecipientArg,
        #[command(flatten)]
        old: OldKeyArg,
    },
}

/// What opens the present data key if the main key is a new one.
#[derive(Debug, Clone, Args)]
struct OldKeyArg {
    /// File with the old main key, if it was replaced
    #[arg(long)]
    old_main_key_file: Option<PathBuf>,
    /// File with the private restore key, if the old main key is lost. Nothing shows then whether someone has
    /// replaced the key in the database
    #[arg(long, conflicts_with = "old_main_key_file")]
    restore_key_file: Option<PathBuf>,
}

impl OldKeyArg {
    fn open(&self, sealed: &SealedKey, main: &AgeIdentities) -> Result<OpenedKey> {
        if let Some(file) = &self.restore_key_file {
            let restore = read_identities("--restore-key-file", file, ClassicalKeys::Refused)?;
            return open_with_restore_key(sealed, &restore);
        }
        let old = self
            .old_main_key_file
            .as_ref()
            .map(|file| read_identities("--old-main-key-file", file, ClassicalKeys::Refused))
            .transpose()?;
        // This fails if someone has replaced the key in the database.
        sealed.open(old.as_ref().unwrap_or(main)).context(
            "this main key does not open the data key. Name the old one with --old-main-key-file, or the restore key with --restore-key-file",
        )
    }
}

/// Otherwise the data key would silently open with one key less.
fn require_restore_key(restore: Option<&AgeRecipient>, opened: &OpenedKey) -> Result<()> {
    anyhow::ensure!(
        restore.is_some() || opened.restore_key().is_none(),
        "missing --restore-recipient or MYCTX_RESTORE_RECIPIENT"
    );
    Ok(())
}

const NO_KEY: &str = "this database has no key yet. `myctx db migrate` makes one";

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

/// A new private key, as the settings for a file with a key take it.
fn new_key_file() -> Result<SecretText> {
    let (private, public) = new_identity()?;
    Ok(format!("# public key: {public}\n{}\n", private.as_ref().expose()).into())
}

/// Several setup jobs can run at the same time. The first key that gets the name counts for all of them, and nobody
/// reads half of a file.
fn make_main_key(file: &Path) -> Result<()> {
    let folder = file
        .parent()
        .filter(|folder| !folder.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // Only its owner can read it.
    let mut new = NamedTempFile::new_in(folder)?;
    new.write_all(new_key_file()?.expose().as_bytes())?;
    new.as_file().sync_all()?;
    match new.persist_noclobber(file) {
        Ok(_) => println!("Made the main key in {}.", file.display()),
        Err(err) if err.error.kind() == ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err.error.into()),
    }
    // The database gets a data key that only this file opens, so the file must not be lost with the power. The job that
    // made the file may not have come so far yet.
    File::open(folder)?.sync_all()?;
    Ok(())
}

/// A new key for a database without one, if there is a main key. It also makes that one if the settings name a file
/// for it. Otherwise the key that the database has, if the main key opens it.
pub(super) async fn key_for_upgrade(
    pool: &PgPool,
    restore: &RestoreRecipientArg,
) -> Result<Option<UpgradeKey>> {
    let may_have_one: bool =
        sqlx::query_scalar("SELECT to_regclass('mcp.database_key') IS NOT NULL")
            .fetch_one(pool)
            .await?;
    let present = if may_have_one {
        sealed_key(pool).await?
    } else {
        None
    };
    if let Some(file) = missing_main_key_file()? {
        let path = file.display();
        anyhow::ensure!(
            present.is_none(),
            "the main key is missing: there is no file {path}. The database has a data key that only this main key or the restore key opens, so no new one was made. Put the file back, or set the key as MYCTX_MAIN_KEY (before: MYCTX_SERVER_KEY). If it is lost, see docs/operations/secrets.md"
        );
        make_main_key(&file).with_context(|| format!("cannot make the main key in {path}"))?;
    }
    let main = load_main_key()?;
    if let Some(present) = present {
        // `reseal` needs a database of this version, so this must not stop the migration.
        let opened = main.map(|main| present.open(&main));
        if matches!(opened, Some(Err(_))) {
            println!(
                "Warning: this main key does not open the data key, so the server will not start with it. Use the right one, or replace it with `myctx db key reseal`."
            );
        }
        let opened = opened.and_then(Result::ok);
        return Ok(opened.map(|opened| UpgradeKey::Present(opened.key)));
    }
    let restore = restore.parse()?;
    let Some(main) = main else {
        anyhow::ensure!(
            restore.is_none(),
            "a restore key alone is not enough. Set MYCTX_MAIN_KEY_FILE or MYCTX_MAIN_KEY too"
        );
        return Ok(None);
    };
    let (sealed, _) = SealedKey::generate(&main, restore.as_ref())?;
    Ok(Some(UpgradeKey::New(sealed)))
}

/// Seal the data key for the first restore key too. To replace a restore key, people also need a new main key, so that
/// is `myctx db key reseal`.
///
/// The migration is done, so what is wrong with the keys is a warning. Otherwise nobody could start the new version.
/// `made_key` says that this job wanted to save a new data key.
pub(super) async fn add_restore_key(
    pool: &PgPool,
    restore: &RestoreRecipientArg,
    made_key: bool,
) -> Result<()> {
    let mut tx = OwnerTx::begin(pool).await?;
    // Another setup job can do the same.
    sqlx::query("SELECT FROM mcp.database_key FOR UPDATE")
        .execute(&mut *tx)
        .await?;
    let Some(sealed) = sealed_key(&mut *tx).await? else {
        return Ok(());
    };
    let restore = match restore.parse() {
        Ok(restore) => restore,
        Err(err) => {
            println!("Warning: {err:#}. No restore key was added.");
            return Ok(());
        }
    };
    let Some(main) = load_main_key()? else {
        if restore.is_some() {
            println!(
                "Warning: without the main key, the restore key was neither checked nor added."
            );
        }
        return Ok(());
    };
    let Ok(opened) = sealed.open(&main) else {
        // For a key that was there before, `key_for_upgrade` has said it.
        if made_key {
            println!(
                "Warning: another setup job with another main key has made the data key, so the server will not start with this one. Give all jobs and the server the same main key."
            );
        }
        return Ok(());
    };
    if let Some(present) = opened.restore_key() {
        if restore.is_some_and(|restore| restore != *present) {
            println!(
                "Warning: MYCTX_RESTORE_RECIPIENT is another restore key than the one that opens the data key, {present}. The new one opens nothing yet. To replace the restore key, use `myctx db key reseal`, see docs/operations/secrets.md."
            );
        }
        return Ok(());
    }
    let Some(restore) = restore else {
        println!(
            "There is no restore key yet. Connected services work, and nothing can become sensitive. Make a restore key with `myctx db key new`, set its public part as MYCTX_RESTORE_RECIPIENT and run this again."
        );
        return Ok(());
    };
    let resealed = match opened.reseal(&main, Some(&restore)) {
        Ok((resealed, _)) => resealed,
        Err(err) => {
            println!("Warning: {err}. No restore key was added.");
            return Ok(());
        }
    };
    replace_sealed_key(&mut *tx, &sealed, &resealed).await?;
    tx.commit().await?;
    println!(
        "The restore key opens the data key now. Restart the server, then documents and files can become sensitive."
    );
    Ok(())
}

async fn replace_sealed_key(
    db: impl PgExecutor<'_>,
    old: &SealedKey,
    new: &SealedKey,
) -> Result<()> {
    let changed = sqlx::query(
        "UPDATE mcp.database_key SET sealed = $1, proof = $2, updated_at = now() WHERE sealed = $3",
    )
    .bind(&new.sealed)
    .bind(&new.proof)
    .bind(&old.sealed)
    .execute(db)
    .await?;
    anyhow::ensure!(
        changed.rows_affected() == 1,
        "the key changed at the same time. Try again"
    );
    Ok(())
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
    if opened.restore_key().is_none() {
        println!("There is no restore key.");
    }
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
    let sealed = sealed_key(&pool).await?.context(NO_KEY)?;
    Ok((pool, sealed))
}

/// `connectors` say to which server a login goes.
pub async fn cmd_key(args: KeyArgs, connectors: &Connectors) -> Result<()> {
    match args.action {
        KeyAction::New => {
            print!("{}", new_key_file()?.expose());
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
            old,
        } => {
            let main = main_identities()?;
            let restore = restore.parse()?;
            let (pool, sealed) = open(&database).await?;
            let opened = old.open(&sealed, &main)?;
            require_restore_key(restore.as_ref(), &opened)?;
            // Otherwise somebody could put back the row for the old restore key, and the server would accept it.
            anyhow::ensure!(
                opened.restore_key().is_none()
                    || opened.restore_key() == restore.as_ref()
                    || !opened.opens_with(&main)?,
                "another restore key also needs a new main key. Make one with `myctx db key new` first, and name the old one with --old-main-key-file"
            );
            let (resealed, opened) = opened.reseal(&main, restore.as_ref())?;
            replace_sealed_key(&pool, &sealed, &resealed).await?;
            describe(&opened);
        }
        KeyAction::ReplaceDataKey {
            database,
            restore,
            old,
        } => replace_data_key(&database, restore.parse()?.as_ref(), &old, connectors).await?,
    }
    Ok(())
}

/// All of it is one transaction, so after an interruption the old keys still open everything.
async fn replace_data_key(
    database: &DatabaseUrlArg,
    restore: Option<&AgeRecipient>,
    old: &OldKeyArg,
    connectors: &Connectors,
) -> Result<()> {
    let main = main_identities()?;
    let url = resolve_owner_database_url(database.database_url.as_ref())?;
    // A single connection, because any other one of the owner stops this.
    let pool = owner_pool_options()
        .max_connections(1)
        .connect(url.as_ref().expose())
        .await
        .context("failed to connect to PostgreSQL")?;
    assert_owner(&pool).await?;
    check_version(&pool).await?;
    let mut tx = begin_owner_tx(&pool, "new data key").await?;
    lock_alone(&mut tx).await?;
    let sealed = sealed_key(&mut *tx).await?.context(NO_KEY)?;
    let opened = old.open(&sealed, &main)?;
    require_restore_key(restore, &opened)?;
    // Then the row from before does not open any more if somebody puts it back.
    anyhow::ensure!(
        !opened.opens_with(&main)?,
        "this main key opens the present data key. Make a new one with `myctx db key new` first, and name the old one with --old-main-key-file"
    );
    anyhow::ensure!(
        restore.is_none_or(|restore| opened.recipients.first() != Some(restore)),
        "this restore key is the old main key. Make a new one with `myctx db key new`"
    );

    let (new_sealed, new) = SealedKey::generate(&main, restore)?;
    let id = new.key.id();
    let (from, to) = (Keys::from(opened), Keys::from(new));
    allow_all_keys(&mut tx).await?;
    let done = encrypt_again(&mut tx, connectors, &from, &to).await?;
    // They last only minutes, and can hold a description too.
    tx.execute("DELETE FROM mcp.file_links").await?;
    replace_sealed_key(&mut *tx, &sealed, &new_sealed).await?;
    let opens = encrypt_again(&mut tx, connectors, &to, &to).await?;
    anyhow::ensure!(
        done == opens,
        "not everything opens with the new data key. Nothing was changed"
    );
    allow_only_key(&mut tx, id)
        .await
        .context("not everything was encrypted again. Nothing was changed")?;
    let now = new_sealed.open(&main)?;
    tx.commit().await.context(
        "the connection was lost while saving, so either key can be the right one now. Keep the old and the new main key, and ask `myctx db key show` with each of them",
    )?;
    pool.close().await;
    println!(
        "Encrypted again: {} texts, {} logins, {} uploads and {} moved mails. Upload and download links ended.",
        done.texts, done.logins, done.uploads, done.mail_changes
    );
    describe(&now);
    println!(
        "If one of these keys leaked, replace it too. Start the server with the new main key, make a new backup, test it, and only then delete the old ones."
    );
    Ok(())
}
