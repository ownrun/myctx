//! Manage the database key and move a legacy key without changing the encrypted values.
use std::fs::File;
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::builder::TypedValueParser as _;
use clap::{Args, Subcommand};
use myctx_age_keys::{AgeIdentities, ClassicalKeys, new_identity};
use myctx_config::{Config, KeySource, read_secret_file};
use myctx_connector_host::Connectors;
use myctx_schema::{UpgradeKey, allow_all_keys, allow_only_key, check_version};
use myctx_sealing::{DataKey, Keys, OpenedKey, SealedKey};
use myctx_secret::SecretText;
use myctx_types::DatabaseKey;
use sqlx::{Executor as _, PgPool};
use tempfile::NamedTempFile;

use crate::database::{
    connect, connect_same_version, owner_pool_options, resolve_owner_database_url,
};
use crate::owner::{OwnerTx, assert_owner, begin_owner_tx};

mod encrypt_again;
use crate::data_key::encrypt_again::{encrypt_again, lock_alone};

#[derive(Debug, Clone, Args)]
pub struct KeyArgs {
    #[command(subcommand)]
    action: KeyAction,
}

#[derive(Debug, Clone, Subcommand)]
enum KeyAction {
    /// Print a new post-quantum age private key with its public part
    New,
    /// Print a new database key. Save an offline copy before using it
    NewDataKey,
    /// Show the saved database key ID and the status of the proof
    Show,
    /// Print the old sealed database key for the move to server.database_key
    Export(OldKeyArg),
    /// Test the old restore key without printing the database key
    Test {
        #[arg(long)]
        restore_key_file: PathBuf,
    },
    /// Prove an offline copy and allow sensitive records after restart
    ///
    /// For an encrypted database key, use --key-file with the copy of the main key
    /// kept outside the server. The server cannot tell where the file came from.
    Prove {
        /// The offline copy for a plain config. For an encrypted key use --key-file instead
        #[arg(long)]
        database_key_file: Option<PathBuf>,
    },
    /// Remove the legacy sealed copy after proving a copy of the database key
    RemoveSealed,
    /// Stop the server and worker first. Put the new key above the old one in server.database_key
    ReplaceDataKey,
    #[command(hide = true)]
    Reseal {
        #[command(flatten)]
        old: OldKeyArg,
        // Accept the retired spelling to give the move instructions without echoing the value.
        #[arg(long, value_parser = clap::builder::StringValueParser::new().map(SecretText::from))]
        restore_recipient: Option<SecretText>,
    },
}

#[derive(Debug, Clone, Default, Args)]
pub struct OldKeyArg {
    /// For the move from a database with a sealed key, the old main key
    #[arg(long)]
    old_main_key_file: Option<PathBuf>,
    /// For the same move if the old main key is lost, the private restore key
    #[arg(long, conflicts_with = "old_main_key_file")]
    restore_key_file: Option<PathBuf>,
}

impl OldKeyArg {
    fn supplied(&self) -> bool {
        self.old_main_key_file.is_some() || self.restore_key_file.is_some()
    }

    fn read(&self) -> Result<OldKey> {
        let read = |path: &Path, option: &str| {
            read_secret_file(path)
                .map_err(anyhow::Error::from)
                .and_then(|text| Ok(AgeIdentities::parse(&text, ClassicalKeys::Refused)?))
                .with_context(|| format!("cannot use the file in {option}"))
        };
        if let Some(path) = &self.restore_key_file {
            return Ok(OldKey::Restore(read(path, "--restore-key-file")?));
        }
        let file = self
            .old_main_key_file
            .as_deref()
            .context("use --old-main-key-file or --restore-key-file to open the old sealed key")?;
        Ok(OldKey::Main(read(file, "--old-main-key-file")?))
    }

    fn open(&self, sealed: &SealedKey) -> Result<OpenedKey> {
        self.read()?.open(sealed)
    }
}

enum OldKey {
    Main(AgeIdentities),
    Restore(AgeIdentities),
}

impl OldKey {
    fn open(&self, sealed: &SealedKey) -> Result<OpenedKey> {
        match self {
            Self::Main(key) => Ok(sealed.open(key)?),
            Self::Restore(key) => Ok(sealed.open_with_restore_key(key)?),
        }
    }
}

const MOVE: &str = "run myctx db key export with --old-main-key-file or --restore-key-file, set server.database_key and run the upgrade with the same option";
const NO_KEY: &str = "no database key ID yet. Start the server with server.database_key first";

async fn sealed_key(pool: &PgPool) -> Result<Option<SealedKey>> {
    let row: Option<(Vec<u8>, Vec<u8>)> =
        sqlx::query_as("SELECT sealed, proof FROM mcp.database_key")
            .fetch_optional(pool)
            .await?;
    Ok(row.map(|(sealed, proof)| SealedKey { sealed, proof }))
}

/// Publish a whole private file without overwriting another job's result. Read the winner back.
fn move_to_file(old: &Path, key: &DatabaseKey) -> Result<DatabaseKey> {
    let folder = old
        .parent()
        .context("missing folder for MYCTX_MAIN_KEY_FILE")?;
    let file = old.with_file_name("database_key");
    let original = old.metadata()?;
    anyhow::ensure!(
        original.is_file(),
        "the old main key must be a regular file"
    );
    let new = NamedTempFile::new_in(folder)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        anyhow::ensure!(
            original.uid() == new.as_file().metadata()?.uid() && original.mode() & 0o077 == 0,
            "the old main key must be private and belong to the user running the upgrade"
        );
        new.as_file()
            .set_permissions(std::fs::Permissions::from_mode(original.mode() & 0o700))?;
    }
    publish(new, folder, &file, key)?;
    let found = file.symlink_metadata()?;
    anyhow::ensure!(found.is_file(), "database_key must be a regular file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        anyhow::ensure!(
            found.uid() == original.uid() && found.mode() & 0o777 == original.mode() & 0o777,
            "database_key must have the owner and permissions of the old main key"
        );
    }
    Ok(DatabaseKey::parse(&read_secret_file(&file)?)?)
}

fn publish(mut new: NamedTempFile, folder: &Path, file: &Path, key: &DatabaseKey) -> Result<()> {
    key.encode().expose_to(|text| writeln!(new, "{text}"))?;
    new.as_file().sync_all()?;
    match new.persist_noclobber(file) {
        Ok(_) => {}
        Err(err) if err.error.kind() == ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err.error.into()),
    }
    File::open(folder)?.sync_all()?;
    Ok(())
}

fn check_creation_target(file: &Path) -> Result<()> {
    anyhow::ensure!(
        file.is_absolute(),
        "--create-database-key-file needs an absolute path"
    );
    anyhow::ensure!(
        std::env::var_os("MYCTX_MAIN_KEY").is_none_or(|key| key.is_empty()),
        "unset MYCTX_MAIN_KEY and supply the old key with --old-main-key-file for a move"
    );
    if let Some(source) = Config::active_database_key_source()? {
        anyhow::ensure!(
            source
                .file_path()
                .is_some_and(|path| path.as_os_str() == file.as_os_str()),
            "--create-database-key-file conflicts with server.database_key"
        );
    }
    Ok(())
}

/// A manual import can read from a pipe. The destination belongs to the job, like its temporary file.
fn import_key_file(file: &Path, key: &DatabaseKey) -> Result<DatabaseKey> {
    let folder = file
        .parent()
        .context("missing folder for the database key")?;
    let new = NamedTempFile::new_in(folder)?;
    #[cfg(unix)]
    let owner = {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        new.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
        new.as_file().metadata()?.uid()
    };
    if !file.try_exists()? {
        publish(new, folder, file, key)?;
    }
    let found = file.symlink_metadata()?;
    anyhow::ensure!(found.is_file(), "expected a regular database key file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        anyhow::ensure!(
            found.uid() == owner && matches!(found.mode() & 0o777, 0o400 | 0o600),
            "the database key file must be private and belong to the user running the upgrade"
        );
    }
    Ok(DatabaseKey::parse(&read_secret_file(file)?)?)
}

fn initial_key(file: &Path, empty: bool) -> Result<DatabaseKey> {
    if !file.try_exists()? {
        anyhow::ensure!(
            empty,
            "the database is not empty and the database key file is missing. Restore the file or omit --create-database-key-file for a keyless installation"
        );
        let folder = file
            .parent()
            .context("missing folder for the database key")?;
        publish(
            NamedTempFile::new_in(folder)?,
            folder,
            file,
            &DatabaseKey::generate(),
        )?;
    }
    anyhow::ensure!(
        file.symlink_metadata()?.is_file(),
        "expected a regular database key file"
    );
    Ok(DatabaseKey::parse(&read_secret_file(file)?)?)
}

/// Ordinary migrations do not read the settings or any key. A legacy row needs a verified move.
pub(crate) async fn key_for_upgrade(
    pool: &PgPool,
    old: &OldKeyArg,
    create: Option<&Path>,
) -> Result<Option<UpgradeKey>> {
    if let Some(file) = create {
        check_creation_target(file)?;
    }
    let (table, ids): (bool, bool) = sqlx::query_as(
        "SELECT to_regclass('mcp.database_key') IS NOT NULL, to_regclass('mcp.database_key_id') IS NOT NULL",
    )
    .fetch_one(pool)
    .await?;
    let registered = if ids {
        sqlx::query_as::<_, (Vec<u8>, bool)>("SELECT key_id, legacy FROM mcp.database_key_id")
            .fetch_optional(pool)
            .await?
    } else {
        None
    };
    if let Some(file) = create.filter(|_| old.supplied()) {
        // An explicit move must never fall through to fresh setup, even on an empty database.
        let sealed = if table { sealed_key(pool).await? } else { None }
            .context("no old sealed database key to import")?;
        let opened = old
            .open(&sealed)
            .context("cannot open the old sealed database key")?;
        if let Some((saved, legacy)) = registered {
            anyhow::ensure!(
                legacy && opened.key.id().as_bytes() == saved,
                "the old sealed key is no longer the registered database key"
            );
        }
        let key = import_key_file(file, opened.database_key())?;
        return Ok(Some(UpgradeKey::checked(sealed, opened, &key)?));
    }
    if let Some((saved, _)) = registered {
        if let Some(file) = create {
            let key = initial_key(file, false)?;
            anyhow::ensure!(
                DataKey::new(&key)?.id().as_bytes() == saved,
                "the database key file does not match this database"
            );
        }
        return Ok(None);
    }
    let sealed = if table { sealed_key(pool).await? } else { None };
    let Some(sealed) = sealed else {
        if let Some(file) = create {
            // setup.sql installs roles and extensions but no relations or application schemas.
            // Even a keyless database with only the migration history is an existing installation.
            let empty = sqlx::query_scalar::<_, bool>(
                "SELECT NOT EXISTS (SELECT FROM pg_namespace WHERE nspname !~ '^pg_'
                                     AND nspname NOT IN ('information_schema', 'public'))
                    AND NOT EXISTS (SELECT FROM pg_class WHERE relnamespace = 'public'::regnamespace)",
            )
            .fetch_one(pool)
            .await?;
            initial_key(file, empty)?;
        }
        return Ok(None);
    };
    let (source, encrypted) = Config::database_key_source()?.unwrap_or_default();
    let path = Config::old_main_key_file()?;
    let auto = path.as_ref().is_some_and(|old| {
        source.as_ref().is_none_or(|source| {
            source.file_path().is_some_and(|path| {
                path.as_os_str() == old.with_file_name("database_key").as_os_str()
            })
        })
    });
    let (opened, key) = if let Some(source) = source
        && (!auto || encrypted || old.supplied())
    {
        let opened = old.open(&sealed).context(MOVE)?;
        (opened, DatabaseKey::parse(&source.read()?)?)
    } else {
        anyhow::ensure!(
            !encrypted
                && !old.supplied()
                && std::env::var_os("MYCTX_MAIN_KEY").is_none_or(|v| v.is_empty()),
            MOVE
        );
        let path = path.context(MOVE)?;
        let args = OldKeyArg {
            old_main_key_file: Some(path.clone()),
            restore_key_file: None,
        };
        let opened = args.open(&sealed).context(MOVE)?;
        let key = move_to_file(&path, opened.database_key()).context(MOVE)?;
        (opened, key)
    };
    Ok(Some(UpgradeKey::checked(sealed, opened, &key)?))
}

async fn open_legacy(old: &OldKeyArg) -> Result<OpenedKey> {
    let old = old.read()?;
    // Export must also work before the upgrade, when the current version check would fail.
    let pool = connect(&resolve_owner_database_url()?).await?;
    let sealed = sealed_key(&pool).await?.context("no old sealed key")?;
    old.open(&sealed)
}

fn required_source() -> Result<KeySource> {
    Config::active_database_key_source()?.context("set server.database_key first")
}

fn proved_key(copy: Option<&Path>) -> Result<DataKey> {
    let source = required_source()?;
    let configured = DatabaseKey::parse(&source.read()?)?;
    if source.was_encrypted() {
        anyhow::ensure!(
            copy.is_none(),
            "use only --key-file for an encrypted database key"
        );
    } else {
        let file = copy.context("give an offline copy with --database-key-file")?;
        #[cfg(unix)]
        if let Some(path) = source.file_path() {
            use std::os::unix::fs::MetadataExt as _;

            let original = path.metadata()?;
            let supplied = file.metadata()?;
            anyhow::ensure!(
                (original.dev(), original.ino()) != (supplied.dev(), supplied.ino()),
                "give a separate copy of the database key"
            );
        }
        let copy = DatabaseKey::parse(&read_secret_file(file)?)?;
        anyhow::ensure!(
            copy == configured,
            "the copy does not match server.database_key"
        );
    }
    Ok(DataKey::new(&configured)?)
}

async fn prove(copy: Option<&Path>) -> Result<()> {
    let key = proved_key(copy)?;
    let pool = connect_same_version(&resolve_owner_database_url()?).await?;
    let result = sqlx::query(
        "UPDATE mcp.database_key_id SET copy_proved = true, sensitive = true WHERE key_id = $1",
    )
    .bind(key.id().as_bytes())
    .execute(&pool)
    .await?;
    anyhow::ensure!(
        result.rows_affected() == 1,
        "the database has no matching key ID. Check server.database_key and start the server first"
    );
    if copy.is_none() {
        println!(
            "Use the copy of the main key kept outside the server. This check cannot tell where the file came from."
        );
    }
    println!("Copy proved. Restart the server and worker to enable sensitive records.");
    Ok(())
}

async fn remove_sealed() -> Result<()> {
    let pool = connect_same_version(&resolve_owner_database_url()?).await?;
    let mut tx = OwnerTx::begin(&pool).await?;
    let result = sqlx::query("UPDATE mcp.database_key_id SET legacy = false WHERE copy_proved")
        .execute(&mut *tx)
        .await?;
    anyhow::ensure!(result.rows_affected() == 1, "run myctx db key prove first");
    tx.execute("DELETE FROM mcp.database_key").await?;
    tx.commit().await?;
    println!("No sealed key remains. Keep the old keys for earlier backups.");
    Ok(())
}

fn replacement(text: &SecretText) -> Result<(DataKey, DataKey)> {
    text.expose_to(|text| {
        let mut lines = text.lines();
        let (Some(new), Some(old), None) = (lines.next(), lines.next(), lines.next()) else {
            anyhow::bail!(
                "server.database_key must hold two lines, new key first and old key second"
            );
        };
        let new = DataKey::new(&DatabaseKey::parse(&new.into())?)?;
        let old = DataKey::new(&DatabaseKey::parse(&old.into())?)?;
        anyhow::ensure!(new.id() != old.id(), "give two different database keys");
        Ok((new, old))
    })
}

async fn show() -> Result<()> {
    let pool = connect_same_version(&resolve_owner_database_url()?).await?;
    let (id, proved, enabled): (Vec<u8>, bool, bool) =
        sqlx::query_as("SELECT key_id, copy_proved, sensitive FROM mcp.database_key_id")
            .fetch_optional(&pool)
            .await?
            .context(NO_KEY)?;
    println!(
        "Database key {}. Copy proved: {proved}. Sensitive records: {enabled}.",
        hex::encode(&id)
    );
    if let Some(source) = Config::active_database_key_source()? {
        let text = source.read()?;
        if text.expose().lines().count() == 2 {
            let (new, old) = replacement(&text)?;
            if new.id().as_bytes() == id {
                println!("The first key is in use.");
            } else if old.id().as_bytes() == id {
                println!("The second key is in use.");
            } else {
                anyhow::bail!("neither key matches the database");
            }
        } else {
            let key = DataKey::new(&DatabaseKey::parse(&text)?)?;
            anyhow::ensure!(
                key.id().as_bytes() == id,
                "server.database_key does not match this database"
            );
        }
    }
    Ok(())
}

/// Only the commands that generate or export a key print its private part.
pub async fn cmd_key(args: KeyArgs, connectors: &Connectors) -> Result<()> {
    match args.action {
        KeyAction::New => {
            let (private, public) = new_identity()?;
            println!("# public key: {public}\n{}", private.as_ref().expose());
        }
        KeyAction::NewDataKey => println!("{}", DatabaseKey::generate().encode().expose()),
        KeyAction::Show => show().await?,
        KeyAction::Export(old) => {
            let opened = open_legacy(&old).await?;
            println!("{}", opened.database_key().encode().expose());
        }
        KeyAction::Test { restore_key_file } => {
            let opened = open_legacy(&OldKeyArg {
                restore_key_file: Some(restore_key_file),
                old_main_key_file: None,
            })
            .await?;
            println!("The restore key opens database key {}.", opened.key.id());
        }
        KeyAction::Prove { database_key_file } => prove(database_key_file.as_deref()).await?,
        KeyAction::RemoveSealed => remove_sealed().await?,
        KeyAction::ReplaceDataKey => replace_data_key(connectors).await?,
        KeyAction::Reseal { .. } => {
            anyhow::bail!("use myctx db key export and set server.database_key")
        }
    }
    Ok(())
}

/// All of it is one transaction, so after an interruption the old key still opens everything.
async fn replace_data_key(connectors: &Connectors) -> Result<()> {
    let (new, old) = replacement(&required_source()?.read()?)?;
    let url = resolve_owner_database_url()?;
    let pool = owner_pool_options()
        .max_connections(1)
        .connect(url.as_ref().expose())
        .await
        .map_err(|_secret| anyhow::anyhow!("cannot connect as myctx_owner"))?;
    assert_owner(&pool).await?;
    check_version(&pool).await?;
    let mut tx = begin_owner_tx(&pool, "new data key").await?;
    lock_alone(&mut tx).await?;
    let id = new.id();
    let changed = sqlx::query(
        "UPDATE mcp.database_key_id SET key_id = $1, copy_proved = false, legacy = false,
             sensitive = mcp.has_sensitive_records()
         WHERE key_id = $2",
    )
    .bind(id.as_bytes())
    .bind(old.id().as_bytes())
    .execute(&mut *tx)
    .await?;
    anyhow::ensure!(
        changed.rows_affected() == 1,
        "the second key must match the current database key"
    );
    let from = Keys::registered(old, true, false);
    let to = Keys::registered(new, true, false);
    allow_all_keys(&mut tx).await?;
    let done = encrypt_again(&mut tx, connectors, &from, &to).await?;
    tx.execute("DELETE FROM mcp.file_links").await?;
    let opens = encrypt_again(&mut tx, connectors, &to, &to).await?;
    anyhow::ensure!(
        done == opens,
        "not everything opens with the new database key. Nothing was changed"
    );
    allow_only_key(&mut tx, id)
        .await
        .context("not everything was encrypted again. Nothing was changed")?;
    tx.commit().await.context(
        "connection lost while saving. Keep both keys and run myctx db key show to see which one is in use",
    )?;
    pool.close().await;
    println!(
        "Encrypted again: {} texts, {} logins, {} uploads and {} moved mails. Upload and download links ended.",
        done.texts, done.logins, done.uploads, done.mail_changes
    );
    if done.mail_lists > 0 {
        println!(
            "Mail lists encrypted again: {}. Open requests to move mails to the trash ended.",
            done.mail_lists
        );
    }
    println!("Keep only the new key in server.database_key, prove its copy and make a new backup.");
    Ok(())
}
