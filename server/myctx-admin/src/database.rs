use std::collections::HashMap;
use std::fs;
use std::sync::LazyLock;

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use myctx_config::{OldSourcesKey, load_old_secrets_key, load_old_sources_key};
use myctx_connector_host::{Connectors, LoginBinding};
use myctx_schema::{
    MIGRATOR, OldLogin, SETUP_SQL, SecretField, Secrets, applied_migrations, check_access,
    check_version, up_migrations,
};
use myctx_sealing::{DataKey, SealedValue};
use myctx_secret::SecretText;
pub use myctx_transactions::options::DatabaseUrl;
use myctx_types::{ConnectedAccountUuid, UserId};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};
use zeroize::Zeroizing;

use super::data_key::{KeyArgs, RestoreRecipientArg, add_restore_key, cmd_key, keys_for_upgrade};
use super::old_login::OldLogin as OpenOldLogin;
use super::provision::{BootstrapArgs, cmd_bootstrap};
use super::secret_fields::SecretCipher;
use crate::owner::assert_owner;

#[derive(Subcommand)]
pub enum DbCommand {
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
    /// Make, show, test, reseal or replace the key for sensitive records and logins
    Key(KeyArgs),
    /// Check database setup and exit nonzero on missing roles, missing users table or identity issues
    Check(DatabaseUrlArg),
}

impl DbCommand {
    /// `connected_accounts` say to which server an old login goes.
    pub async fn run(self, connected_accounts: &Connectors) -> Result<()> {
        match self {
            Self::Bootstrap(args) => cmd_bootstrap(args, connected_accounts).await,
            Self::SetupSql => {
                print!("{SETUP_SQL}");
                Ok(())
            }
            Self::Migrate(args) => {
                with_owner_pool(args.database.database_url.as_ref(), async |pool| {
                    cmd_migrate(pool, &args.keys, connected_accounts).await
                })
                .await
            }
            Self::Key(args) => cmd_key(args, connected_accounts).await,
            Self::Status(arg) => with_owner_pool(arg.database_url.as_ref(), cmd_status).await,
            Self::Check(arg) => with_owner_pool(arg.database_url.as_ref(), cmd_check).await,
            Self::Revert(args) => {
                with_owner_pool(args.database_url.as_ref(), async |pool| {
                    cmd_revert(pool, &args).await
                })
                .await
            }
        }
    }
}

#[derive(Debug, Clone, Args)]
pub struct DatabaseUrlArg {
    /// PostgreSQL owner (`context`) connection URL (defaults to DATABASE_URL or DATABASE_URL_FILE)
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    pub(crate) database_url: Option<SecretText>,
}

#[derive(Debug, Clone, Default, Args)]
pub struct UpgradeKeyArgs {
    /// File with the key of the secret fields that older versions had. The upgrade adds them to
    /// the text of their documents and needs the key once (defaults to MYCTX_SECRETS_KEY_FILE or MYCTX_SECRETS_KEY)
    #[arg(long)]
    secrets_key_file: Option<String>,
    /// File with the key of the logins of connected services that older versions had. The upgrade encrypts them with the
    /// data key and needs the old key once (defaults to MYCTX_SOURCES_KEY_FILE or MYCTX_SOURCES_KEY)
    #[arg(long)]
    sources_key_file: Option<String>,
    #[command(flatten)]
    restore: RestoreRecipientArg,
}

#[derive(Debug, Clone, Args)]
pub struct MigrateArgs {
    #[command(flatten)]
    database: DatabaseUrlArg,
    #[command(flatten)]
    keys: UpgradeKeyArgs,
}

#[derive(Debug, Clone, Args)]
pub struct SearchLanguagesArgs {
    /// PostgreSQL owner (`context`) connection URL (defaults to DATABASE_URL or DATABASE_URL_FILE)
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    pub database_url: Option<SecretText>,
    /// Replace the search languages with this comma-separated list of PostgreSQL text search
    /// configurations and reindex every document (pass an empty value for unstemmed matching only)
    #[arg(long, value_delimiter = ',')]
    pub set: Option<Vec<String>>,
}

#[derive(Debug, Clone, Args)]
pub struct RevertArgs {
    /// PostgreSQL owner (`context`) connection URL (defaults to DATABASE_URL or DATABASE_URL_FILE)
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    pub database_url: Option<SecretText>,
    /// Number of most-recently applied migrations to revert (default: 1; conflicts with --to)
    #[arg(long, conflicts_with = "to")]
    pub steps: Option<usize>,
    /// Target migration version to revert down to (keeps this version applied; 0 reverts all; conflicts with --steps)
    #[arg(long, conflicts_with = "steps")]
    pub to: Option<i64>,
    /// Print planned reversions without modifying the database
    #[arg(long)]
    pub dry_run: bool,
    /// Confirm execution (required to modify the database; take a pg_dump backup first)
    #[arg(long)]
    pub yes: bool,
}

/// Resolve an owner database URL from an explicit CLI option, `DATABASE_URL`, or `DATABASE_URL_FILE`.
pub(super) fn resolve_owner_database_url(explicit: Option<&SecretText>) -> Result<DatabaseUrl> {
    if let Some(raw) = explicit.map(SecretText::expose)
        && !raw.trim().is_empty()
    {
        return DatabaseUrl::try_new(raw.trim().into())
            .context("cannot use --database-url or DATABASE_URL");
    }
    if let Ok(path) = std::env::var("DATABASE_URL_FILE")
        && !path.trim().is_empty()
    {
        let contents = fs::read_to_string(path.trim())
            .map(Zeroizing::new)
            .with_context(|| format!("failed to read DATABASE_URL_FILE at {}", path.trim()))?;
        let trimmed = contents.trim();
        if trimmed.is_empty() {
            anyhow::bail!("DATABASE_URL_FILE at {} is empty", path.trim());
        }
        return DatabaseUrl::try_new(trimmed.into())
            .with_context(|| format!("cannot use DATABASE_URL_FILE at {}", path.trim()));
    }
    if let Ok(raw) = std::env::var("DATABASE_URL").map(Zeroizing::new)
        && !raw.trim().is_empty()
    {
        return DatabaseUrl::try_new(raw.trim().into()).context("cannot use DATABASE_URL");
    }
    anyhow::bail!("missing --database-url, DATABASE_URL, or DATABASE_URL_FILE")
}

pub async fn connect(url: &DatabaseUrl) -> Result<PgPool> {
    let pool = owner_pool_options()
        .connect(url.as_ref().expose())
        .await
        .context("failed to connect to PostgreSQL")?;
    assert_owner(&pool).await?;
    Ok(pool)
}

/// Connect for work on the data. Refuses the database of another version, because that version may
/// keep its data elsewhere. `gc-blobs` would then delete files that are in use.
pub(super) async fn connect_same_version(url: &DatabaseUrl) -> Result<PgPool> {
    let pool = connect(url).await?;
    check_version(&pool).await?;
    Ok(pool)
}

pub(super) async fn with_owner_pool(
    database_url: Option<&SecretText>,
    run: impl AsyncFnOnce(&PgPool) -> Result<()>,
) -> Result<()> {
    let url = resolve_owner_database_url(database_url)?;
    let pool = connect(&url).await?;
    let result = run(&pool).await;
    pool.close().await;
    result
}

pub(super) fn owner_pool_options() -> PgPoolOptions {
    PgPoolOptions::new()
        .max_connections(4)
        // Pin `public` ahead of `"$user"` (`context`) so sqlx's unqualified `_sqlx_migrations`
        // always resolves to `public._sqlx_migrations` and never creates a shadowing
        // `context._sqlx_migrations` once schema `context` exists.
        .after_connect(|conn, _meta| {
            Box::pin(async move {
                sqlx::query("SET search_path = public, context")
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
}

pub async fn cmd_migrate(
    pool: &PgPool,
    keys: &UpgradeKeyArgs,
    connected_accounts: &Connectors,
) -> Result<()> {
    // Read the key only for a field. Later upgrades must not fail because the key is gone.
    let cipher = LazyLock::new(|| {
        let key = load_old_secrets_key(keys.secrets_key_file.as_deref())?;
        anyhow::Ok(key.map(SecretCipher::new))
    });
    let open_field = |field: &SecretField| {
        let cipher = match &*cipher {
            Ok(Some(cipher)) => cipher,
            Ok(None) => anyhow::bail!(
                "this version keeps secret fields in the text of their documents, and needs their key once. Run the command again with the key that the server used until now, in MYCTX_SECRETS_KEY_FILE, MYCTX_SECRETS_KEY or --secrets-key-file"
            ),
            Err(error) => anyhow::bail!("{error:#}"),
        };
        // A text stays as it is, without the quotes of JSON.
        let text = match cipher.open(field.document, &field.name, &field.value)? {
            serde_json::Value::String(text) => text,
            value => value.to_string(),
        };
        anyhow::ensure!(
            !text.contains('\0'),
            "the value has a NUL character, which a text in PostgreSQL cannot hold. Save the field without it in the version you are upgrading from"
        );
        Ok(text)
    };
    let sources_key = LazyLock::new(|| load_old_sources_key(keys.sources_key_file.as_deref()));
    let seal_login = |key: &DataKey, old: &OldLogin| {
        let old_key = match &*sources_key {
            Ok(Some(old_key)) => old_key,
            Ok(None) => anyhow::bail!(
                "this version encrypts logins with another key, and needs the old one once. Run the command again with the key that the server used until now, in MYCTX_SOURCES_KEY_FILE, MYCTX_SOURCES_KEY or --sources-key-file"
            ),
            Err(error) => anyhow::bail!("{error:#}"),
        };
        reseal_login(key, old_key, old, connected_accounts)
    };
    let (new_key, data_key) = keys_for_upgrade(pool, &keys.restore).await?;
    let made_key = new_key.is_some();
    let secrets = Secrets {
        open_field: Some(&open_field),
        seal_login: Some(&seal_login),
        new_key,
        data_key,
    };
    myctx_schema::migrate(pool.acquire().await?.detach(), &secrets).await?;
    println!("Migrations and access rules are up to date.");
    add_restore_key(pool, &keys.restore, made_key).await?;
    cmd_status(pool).await
}

fn reseal_login(
    key: &DataKey,
    old_key: &OldSourcesKey,
    old: &OldLogin,
    connected_accounts: &Connectors,
) -> Result<SealedValue> {
    let source = ConnectedAccountUuid::try_from(old.id)?;
    let endpoint = connected_accounts
        .read_settings(old.kind.parse()?, old.config.clone())?
        .endpoint;
    let old_endpoint = endpoint.to_string();
    let login = OpenOldLogin {
        source,
        owner: &old.aad_owner,
        endpoint: &old_endpoint,
        version: old.key_version,
        ciphertext: &old.credentials_enc,
        nonce: &old.credentials_nonce,
    }
    .open(old_key)?;
    let binding = LoginBinding::new(source, UserId::try_from(old.owner_user_id)?, &endpoint);
    Ok(key.seal_login(&binding.place(), &login)?)
}

pub async fn run_search_languages_cmd(args: SearchLanguagesArgs) -> Result<()> {
    with_owner_pool(args.database_url.as_ref(), async |pool| {
        check_version(pool).await?;
        cmd_search_languages(pool, &args).await
    })
    .await
}

/// Show the deployment's search languages, or with `--set` replace them and reindex every document.
pub async fn cmd_search_languages(pool: &PgPool, args: &SearchLanguagesArgs) -> Result<()> {
    if let Some(set) = &args.set {
        let names: Vec<String> = set
            .iter()
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty())
            .collect();
        let documents: i64 = sqlx::query_scalar(
            "SELECT context.search_set_languages($1::text[]::regconfig[])",
        )
        .bind(&names)
        .fetch_one(pool)
        .await
        .context(
            "failed to set search languages (each must be an existing text search configuration)",
        )?;
        sqlx::query("ANALYZE context.search_vocab")
            .execute(pool)
            .await
            .context("failed to analyze context.search_vocab")?;
        println!("Reindexed {documents} documents.");
    }

    let current: Vec<String> = sqlx::query_scalar(
        "SELECT u.cfg::text
         FROM context.search_settings s
         CROSS JOIN LATERAL unnest(s.languages) WITH ORDINALITY AS u(cfg, ord)
         ORDER BY u.ord",
    )
    .fetch_all(pool)
    .await
    .context("failed to read context.search_settings")?;
    if current.is_empty() {
        println!("Search languages: (none, unstemmed matching only)");
    } else {
        println!("Search languages: {}", current.join(", "));
    }

    if args.set.is_none() {
        let available: Vec<String> = sqlx::query_scalar(
            "SELECT c.oid::regconfig::text
             FROM pg_catalog.pg_ts_config c
             WHERE c.cfgname <> 'simple'
             ORDER BY 1",
        )
        .fetch_all(pool)
        .await
        .context("failed to list text search configurations")?;
        println!(
            "Available text search configurations: {}",
            available.join(", ")
        );
    }
    Ok(())
}

async fn cmd_status(pool: &PgPool) -> Result<()> {
    let applied: HashMap<i64, bool> = applied_migrations(pool)
        .await?
        .into_iter()
        .map(|m| (m.version, m.success))
        .collect();

    up_migrations().for_each(|m| {
        let state = match applied.get(&m.version) {
            Some(true) => "applied",
            Some(false) => "FAILED",
            None => "pending",
        };
        println!("{:<8} {}  {}", state, m.version, m.description);
    });
    Ok(())
}

/// Compute `(target_version, versions_to_revert_desc)` from ascending applied versions.
pub(super) fn plan_revert(
    applied_versions_asc: &[i64],
    steps: Option<usize>,
    to: Option<i64>,
) -> Result<(i64, Vec<i64>)> {
    if steps.is_some() && to.is_some() {
        anyhow::bail!("--steps and --to are mutually exclusive");
    }
    if let Some(0) = steps {
        anyhow::bail!("--steps must be >= 1");
    }
    if let Some(target) = to
        && target < 0
    {
        anyhow::bail!("--to must be >= 0");
    }
    if applied_versions_asc.is_empty() {
        return Ok((0, Vec::new()));
    }

    if let Some(target) = to {
        if target > 0 && !applied_versions_asc.contains(&target) {
            anyhow::bail!(
                "target version {target} is not in applied migrations (pass 0 to revert all, or an applied version from `myctx db status`)"
            );
        }
        let to_revert: Vec<i64> = applied_versions_asc
            .iter()
            .copied()
            .filter(|&v| v > target)
            .rev()
            .collect();
        return Ok((target, to_revert));
    }

    let count = steps.unwrap_or(1);
    if count >= applied_versions_asc.len() {
        let to_revert: Vec<i64> = applied_versions_asc.iter().copied().rev().collect();
        Ok((0, to_revert))
    } else {
        let keep_len = applied_versions_asc.len() - count;
        let target = applied_versions_asc[keep_len - 1];
        let to_revert: Vec<i64> = applied_versions_asc[keep_len..]
            .iter()
            .copied()
            .rev()
            .collect();
        Ok((target, to_revert))
    }
}

pub async fn cmd_revert(pool: &PgPool, args: &RevertArgs) -> Result<()> {
    assert_owner(pool).await?;

    let applied_versions = applied_migrations(pool)
        .await?
        .into_iter()
        .map(|m| {
            anyhow::ensure!(
                m.success,
                "cannot revert while migration {} is recorded as FAILED in _sqlx_migrations; resolve it manually first",
                m.version
            );
            Ok(m.version)
        })
        .collect::<Result<Vec<_>>>()?;

    let (target, to_revert) = plan_revert(&applied_versions, args.steps, args.to)?;
    if to_revert.is_empty() {
        println!("Nothing to revert.");
        return Ok(());
    }

    let down_by_version: HashMap<i64, &sqlx::migrate::Migration> = MIGRATOR
        .iter()
        .filter(|m| m.migration_type.is_down_migration())
        .map(|m| (m.version, m))
        .collect();

    to_revert.iter().try_for_each(|&ver| {
        if !down_by_version.contains_key(&ver) {
            anyhow::bail!(
                "cannot revert migration {ver}: no paired .down.sql migration is embedded in this binary"
            );
        }
        anyhow::Ok(())
    })?;

    println!("Planned migration reversions (newest first):");
    to_revert.iter().for_each(|&ver| {
        if let Some(m) = down_by_version.get(&ver) {
            println!("  revert  {}  {}", m.version, m.description);
        }
    });

    if args.dry_run {
        println!("Dry run: no changes made (target version: {target}).");
        return Ok(());
    }

    if !args.yes {
        anyhow::bail!(
            "Refusing to revert without --yes. Take a pg_dump backup first, then re-run with --yes."
        );
    }

    myctx_schema::revert(pool.acquire().await?.detach(), target).await?;
    println!(
        "Reverted {} migration(s) down to version {target}. Now nobody but the owner has access. Run `myctx db migrate` of the version you go back to.",
        to_revert.len()
    );
    cmd_status(pool).await
}

pub(super) async fn cmd_check(pool: &PgPool) -> Result<()> {
    let row = sqlx::query(
        "SELECT current_user::text AS usr, current_database()::text AS db, version() AS ver",
    )
    .fetch_one(pool)
    .await?;
    println!("User:     {}", row.get::<String, _>("usr"));
    println!("Database: {}", row.get::<String, _>("db"));
    println!("Version:  {}", row.get::<String, _>("ver"));

    let version = check_version(pool).await;
    match &version {
        Ok(()) => println!("Schema:   OK (the migrations and access rules of this version)"),
        Err(error) => println!("Schema:   {error:#}"),
    }
    // Another version has other tables and rights.
    let healthy = version.is_ok() && {
        let access = check_access(pool).await;
        match &access {
            Ok(()) => println!("Access:   OK (roles and rights, row-level security is on)"),
            Err(error) => println!("Access:   {error:#}"),
        }
        access.is_ok()
    };

    let tables = sqlx::query(
        "SELECT table_schema, table_name, table_type FROM information_schema.tables
         WHERE table_schema IN ('context', 'mcp', 'ingest')
         ORDER BY table_type, table_schema, table_name",
    )
    .fetch_all(pool)
    .await?;
    if tables.is_empty() {
        println!("Objects:  (none yet - run `myctx db migrate`)");
    } else {
        println!("Objects:");
        tables.into_iter().for_each(|t| {
            let table_type: String = t.get("table_type");
            let kind = match table_type.as_str() {
                "BASE TABLE" => "table",
                "VIEW" => "view ",
                other => other,
            };
            println!(
                "  [{kind}] {}.{}",
                t.get::<String, _>("table_schema"),
                t.get::<String, _>("table_name")
            );
        });
    }
    if !healthy {
        anyhow::bail!("Database check failed");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fmt::Debug;

    use clap::Command;

    use super::*;
    use crate::users::{OwnershipArgs, UsersArgs};

    const URL: &str = "postgresql://context:secret@db.example.com/context";

    fn read<T: Args>(command: &[&str]) -> Result<T> {
        let line = ["myctx", "--database-url", URL].iter().chain(command);
        let matches = T::augment_args(Command::new("myctx")).try_get_matches_from(line)?;
        Ok(T::from_arg_matches(&matches)?)
    }

    fn check_hidden(args: &impl Debug) {
        let text = format!("{args:?}");
        assert!(
            text.contains("REDACTED") && !text.contains("secret@"),
            "{text}"
        );
    }

    #[test]
    fn no_text_shows_the_password_of_the_database() -> Result<()> {
        let arg: DatabaseUrlArg = read(&[])?;
        let url = resolve_owner_database_url(arg.database_url.as_ref())?;
        assert_eq!(url.as_ref().expose(), URL);
        check_hidden(&url);
        check_hidden(&arg);
        check_hidden(&read::<SearchLanguagesArgs>(&[])?);
        check_hidden(&read::<RevertArgs>(&[])?);
        check_hidden(&read::<UsersArgs>(&["list"])?);
        check_hidden(&read::<OwnershipArgs>(&["orphans"])?);
        Ok(())
    }
}
