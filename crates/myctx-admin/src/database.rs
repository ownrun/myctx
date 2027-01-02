use std::collections::{BTreeMap, HashMap};

use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use myctx_connector_host::Connectors;
use myctx_database::options::DatabaseLogin;
pub use myctx_database::options::DatabaseUrl;
use myctx_schema::{
    MIGRATOR, SETUP_SQL, applied_migrations, check_access, check_version, refuse_old_database,
    up_migrations,
};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};

use crate::data_key::{KeyArgs, OldKeyArg, cmd_key, key_for_upgrade};
use crate::database::provision::{BootstrapArgs, cmd_bootstrap};
use crate::owner::assert_owner;

mod maintenance;
mod provision;

#[derive(Subcommand)]
pub enum DbCommand {
    /// Inspect or pause maintenance, reconcile one target or coordinate a backup.
    #[command(subcommand)]
    Maintenance(maintenance::Command),
    /// Prepare a dedicated PostgreSQL database, migrate it and verify it, then exit.
    ///
    /// Run as a one-shot job on a dedicated PostgreSQL 18 cluster with an existing
    /// context database. If the login as its owner myctx_owner works, only migrate
    /// and check. If it is refused, first set up the database as postgres. That
    /// needs an empty database owned by postgres.
    ///
    /// Supply CONTEXT_OWNER_PASSWORD, MYCTX_MCP_PASSWORD and, for the first
    /// setup, POSTGRES_PASSWORD through the environment or matching _FILE variables.
    /// Use distinct random URL-safe values (at least 24 characters each).
    /// Never give the server the administrator or owner credentials.
    Bootstrap(BootstrapArgs),
    /// Apply all pending sqlx migrations (must run as DB owner `myctx_owner`)
    ///
    /// Take a backup first. A database from before v0.2.0 is refused: upgrade it to v0.2.0 first.
    Migrate(MigrateArgs),
    /// Revert applied sqlx migrations (must run as DB owner `myctx_owner`; requires --yes)
    Revert(RevertArgs),
    /// Print the SQL that an administrator runs to prepare an empty database
    #[command(alias = "roles-sql")]
    SetupSql,
    /// Show applied and pending sqlx migrations
    Status,
    /// Make, show, prove, export or replace the key for sensitive records and logins
    Key(KeyArgs),
    /// Check the version, the roles, their rights and the access rules. Exits nonzero if something is wrong
    Check,
}

impl DbCommand {
    /// `connected_accounts` say to which server a login goes.
    pub async fn run(self, connected_accounts: &Connectors) -> Result<()> {
        match self {
            Self::Maintenance(cmd) => maintenance::run(cmd).await,
            Self::Bootstrap(args) => cmd_bootstrap(args).await,
            Self::SetupSql => {
                print!("{SETUP_SQL}");
                Ok(())
            }
            Self::Migrate(args) => {
                with_owner_pool(async |pool| cmd_migrate(pool, &args).await).await
            }
            Self::Key(args) => cmd_key(args, connected_accounts).await,
            Self::Status => with_owner_pool(cmd_status).await,
            Self::Check => with_owner_pool(cmd_check).await,
            Self::Revert(args) => with_owner_pool(async |pool| cmd_revert(pool, &args).await).await,
        }
    }
}

#[derive(Debug, Clone, Default, Args)]
pub struct MigrateArgs {
    #[command(flatten)]
    old: OldKeyArg,
    /// Save a private database key here without replacing an existing file
    ///
    /// With --old-main-key-file or --restore-key-file, import only the existing sealed key.
    /// Otherwise generate a key only on an empty database. Later runs check the file again.
    #[arg(long)]
    create_database_key_file: Option<std::path::PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub struct SearchLanguagesArgs {
    /// Replace the search languages with this comma-separated list of PostgreSQL text search
    /// configurations and reindex every document (pass an empty value for unstemmed matching only)
    #[arg(long, value_delimiter = ',')]
    pub set: Option<Vec<String>>,
}

#[derive(Debug, Clone, Args)]
pub struct RevertArgs {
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

/// Owner commands never fall back to the service login in the config.
pub(super) fn resolve_owner_database_url() -> Result<DatabaseUrl> {
    myctx_config::database_url_override(DatabaseUrl::try_new)?.context(
        "set MYCTX_DATABASE_URL or MYCTX_DATABASE_URL_FILE for the database owner myctx_owner",
    )
}

/// Configured stores belong to the database reached by the service.
pub(super) async fn check_store_database(
    url: &DatabaseUrl,
    original: Option<&myctx_secret::SecretText>,
) -> Result<()> {
    let original =
        original.context("server.db_url is required to check the database for these stores")?;
    let original = DatabaseUrl::try_new(original.clone())
        .map_err(|_secret| anyhow::anyhow!("invalid server.db_url"))?;
    url.check_destination(&original, DatabaseLogin::Owner)
        .await
        .context("checking MYCTX_DATABASE_URL or MYCTX_DATABASE_URL_FILE against server.db_url")
}

pub async fn connect(url: &DatabaseUrl) -> Result<PgPool> {
    let pool = owner_pool_options()
        .connect(url.as_ref().expose())
        .await
        .map_err(|_secret| {
            anyhow::anyhow!(
                "cannot connect as myctx_owner using MYCTX_DATABASE_URL or MYCTX_DATABASE_URL_FILE"
            )
        })?;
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

pub(super) async fn with_owner_pool(run: impl AsyncFnOnce(&PgPool) -> Result<()>) -> Result<()> {
    let url = resolve_owner_database_url()?;
    let pool = connect(&url).await?;
    let result = run(&pool).await;
    pool.close().await;
    result
}

pub(super) fn owner_pool_options() -> PgPoolOptions {
    PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(std::time::Duration::from_secs(5))
        // Pin `public` ahead of `"$user"` so sqlx's unqualified `_sqlx_migrations`
        // always resolves to `public._sqlx_migrations` and never creates a shadowing
        // `context._sqlx_migrations` once schema `context` exists.
        .after_connect(|conn, _meta| {
            Box::pin(async move {
                DatabaseLogin::Owner.check(conn).await?;
                sqlx::query("SET search_path = public, context")
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
}

async fn refuse_old_roles(conn: &mut sqlx::PgConnection) -> Result<()> {
    let found: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname IN ('context', 'myctx_mcp', 'myctx_user'))",
    ).fetch_one(conn).await?;
    anyhow::ensure!(
        !found,
        "Found old database roles. Stop all clients and follow docs/decisions/0026-clean-up-in-the-worker.md section 6.2 before setup"
    );
    Ok(())
}

pub async fn cmd_migrate(pool: &PgPool, args: &MigrateArgs) -> Result<()> {
    let mut conn = pool.acquire().await?.detach();
    // This comes first, because the next step can make a file with a database key.
    refuse_old_roles(&mut conn).await?;
    refuse_old_database(&mut conn).await?;
    let key = key_for_upgrade(pool, &args.old, args.create_database_key_file.as_deref()).await?;
    myctx_schema::migrate(conn, key.as_ref()).await?;
    println!("Migrations and access rules are up to date.");
    cmd_status(pool).await
}

pub async fn run_search_languages_cmd(args: SearchLanguagesArgs) -> Result<()> {
    with_owner_pool(async |pool| {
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
    let mut applied: BTreeMap<i64, bool> = applied_migrations(pool)
        .await?
        .into_iter()
        .map(|m| (m.version, m.success))
        .collect();
    let state = |success| if success { "applied" } else { "FAILED" };

    up_migrations().for_each(|m| {
        let state = applied.remove(&m.version).map_or("pending", state);
        println!("{state:<8} {}  {}", m.version, m.description);
    });
    applied.into_iter().for_each(|(version, success)| {
        println!(
            "{:<8} {version}  (this version of myctx does not know it)",
            state(success)
        );
    });
    Ok(())
}

/// Compute `(target_version, versions_to_revert_desc)` from ascending applied versions.
fn plan_revert(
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

    myctx_schema::revert(pool.acquire().await?.detach(), &to_revert).await?;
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
    use super::*;

    #[test]
    fn database_url_hides_the_password() -> Result<()> {
        let url =
            DatabaseUrl::try_new("postgresql://myctx_owner:secret@db.example.com/context".into())?;
        let text = format!("{url:?}");
        assert!(text.contains("REDACTED") && !text.contains("secret@"));
        Ok(())
    }

    #[test]
    fn plan_revert_calculates_target_and_validates_inputs() -> Result<()> {
        let applied = vec![101, 102, 103];

        assert_eq!(plan_revert(&applied, None, None)?, (102, vec![103]));
        assert_eq!(plan_revert(&applied, Some(2), None)?, (101, vec![103, 102]));
        assert_eq!(
            plan_revert(&applied, Some(3), None)?,
            (0, vec![103, 102, 101])
        );
        assert_eq!(
            plan_revert(&applied, Some(99), None)?,
            (0, vec![103, 102, 101])
        );
        assert_eq!(
            plan_revert(&applied, None, Some(101))?,
            (101, vec![103, 102])
        );
        assert_eq!(plan_revert(&applied, None, Some(103))?, (103, Vec::new()));
        assert_eq!(
            plan_revert(&applied, None, Some(0))?,
            (0, vec![103, 102, 101])
        );
        assert_eq!(plan_revert(&[], None, None)?, (0, Vec::new()));
        assert_eq!(plan_revert(&[], None, Some(0))?, (0, Vec::new()));

        assert!(plan_revert(&applied, Some(0), None).is_err());
        assert!(plan_revert(&applied, None, Some(-1)).is_err());
        assert!(plan_revert(&applied, None, Some(999)).is_err());
        assert!(plan_revert(&[], None, Some(999)).is_err());
        assert!(plan_revert(&applied, Some(1), Some(101)).is_err());
        Ok(())
    }
}
