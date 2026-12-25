use std::collections::HashMap;
use std::fs;

use anyhow::{Context, Result};
use clap::Args;
use myctx_core::config::{Config, load_secrets_key_from_env};
use myctx_files::assert_db_owner_context;
use myctx_store::secrets::{self, SecretCipher};
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection as _, PgPool, Row};
use uuid::Uuid;

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../postgres/migrations");

/// Static 4-role PostgreSQL 18 cluster bootstrap SQL (`server/myctx/sql/roles.sql`).
pub const ROLES_SQL: &str = include_str!("../../sql/roles.sql");

#[derive(Debug, Clone, Args)]
pub struct DatabaseUrlArg {
    /// PostgreSQL owner (`context`) connection URL (defaults to DATABASE_URL or DATABASE_URL_FILE)
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    pub database_url: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct SearchLanguagesArgs {
    /// PostgreSQL owner (`context`) connection URL (defaults to DATABASE_URL or DATABASE_URL_FILE)
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    pub database_url: Option<String>,
    /// Replace the search languages with this comma-separated list of PostgreSQL text search
    /// configurations and reindex every document (pass an empty value for unstemmed matching only)
    #[arg(long, value_delimiter = ',')]
    pub set: Option<Vec<String>>,
}

#[derive(Debug, Clone, Args)]
pub struct RevertArgs {
    /// PostgreSQL owner (`context`) connection URL (defaults to DATABASE_URL or DATABASE_URL_FILE)
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    pub database_url: Option<String>,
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

/// Normalize a PostgreSQL DSN so the same connection string works in both `libpq`/`psql` and
/// `sqlx`:
/// 1. Strips `sslrootcert=system` (used by `libpq`, rejected by `sqlx` + `rustls-webpki`).
/// 2. Rewrites Unix-socket peer URLs of the form `postgres(ql)://<user>[:<pass>]@/<db>?...host=/...`
///    into `postgres(ql):///<db>?user=<user>&...` because `url::Url` rejects userinfo with an empty host.
pub fn normalize_database_url(raw: &str) -> String {
    myctx_core::config::normalize_database_url(raw)
}

/// Resolve an owner database URL from an explicit CLI option, `DATABASE_URL`, or `DATABASE_URL_FILE`.
pub fn resolve_owner_database_url(explicit: Option<&str>) -> Result<String> {
    if let Some(raw) = explicit
        && !raw.trim().is_empty()
    {
        return Ok(normalize_database_url(raw.trim()));
    }
    if let Ok(path) = std::env::var("DATABASE_URL_FILE")
        && !path.trim().is_empty()
    {
        let contents = fs::read_to_string(path.trim())
            .with_context(|| format!("failed to read DATABASE_URL_FILE at {}", path.trim()))?;
        let trimmed = contents.trim();
        if trimmed.is_empty() {
            anyhow::bail!("DATABASE_URL_FILE at {} is empty", path.trim());
        }
        return Ok(normalize_database_url(trimmed));
    }
    if let Ok(raw) = std::env::var("DATABASE_URL")
        && !raw.trim().is_empty()
    {
        return Ok(normalize_database_url(raw.trim()));
    }
    anyhow::bail!("missing --database-url, DATABASE_URL, or DATABASE_URL_FILE")
}

pub async fn connect(database_url: &str) -> Result<PgPool> {
    let url = normalize_database_url(database_url);
    let pool = owner_pool_options()
        .connect(&url)
        .await
        .context("failed to connect to PostgreSQL")?;
    assert_owner_role(&pool).await?;
    Ok(pool)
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

/// Require a login as `context` and return its name for the audit log.
pub async fn assert_owner_role(pool: &PgPool) -> Result<String> {
    assert_db_owner_context(pool).await?;
    Ok("context".to_string())
}

pub async fn cmd_migrate(pool: &PgPool) -> Result<()> {
    // sqlx locks only the migrations. Overlapping jobs would fail in the grants after them.
    // Closing the connection releases the lock, also after an error.
    let mut lock = pool.acquire().await?.detach();
    sqlx::query("SELECT pg_advisory_lock(hashtextextended('myctx.migrate', 0))")
        .execute(&mut lock)
        .await
        .context("failed to wait for another migration")?;
    MIGRATOR
        .run(pool)
        .await
        .context("failed to apply sqlx migrations")?;
    // pgvector may have been installed after the schema was migrated.
    sqlx::query("SELECT context.enable_native_embeddings()")
        .execute(pool)
        .await
        .context("failed to enable native embedding storage")?;
    // The roles may have been created after the schema was migrated.
    sqlx::query("SELECT context.grant_static_roles()")
        .execute(pool)
        .await
        .context("failed to apply object grants")?;
    lock.close().await?;
    println!("Migrations are up to date.");
    cmd_status(pool).await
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

pub async fn cmd_status(pool: &PgPool) -> Result<()> {
    let applied_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = '_sqlx_migrations')",
    )
    .fetch_one(pool)
    .await?;

    let applied: HashMap<i64, bool> = if applied_exists {
        sqlx::query("SELECT version, success FROM public._sqlx_migrations ORDER BY version")
            .fetch_all(pool)
            .await?
            .into_iter()
            .map(|r| (r.get::<i64, _>("version"), r.get::<bool, _>("success")))
            .collect()
    } else {
        HashMap::new()
    };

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

/// Refuse a database whose applied migrations are not exactly the ones of this binary.
pub async fn check_schema_version(pool: &PgPool) -> Result<()> {
    let mut applied: HashMap<i64, (Vec<u8>, bool)> =
        sqlx::query_as("SELECT version, checksum, success FROM public._sqlx_migrations")
            .fetch_all(pool)
            .await
            .context(
                "cannot read the schema version. Run `myctx db migrate` as the database owner",
            )?
            .into_iter()
            .map(|(version, checksum, success)| (version, (checksum, success)))
            .collect();
    if let Some(missing) = up_migrations().find(|m| {
        !matches!(applied.remove(&m.version), Some((checksum, true)) if checksum == *m.checksum)
    }) {
        anyhow::bail!(
            "migration {} of this myctx version is missing, failed or differs in the database. Run `myctx db migrate` as the database owner",
            missing.version
        );
    }
    if let Some(unknown) = applied.keys().max() {
        anyhow::bail!(
            "the database has migration {unknown}, which this myctx version does not know. Start the version that applied it, or undo that upgrade first"
        );
    }
    Ok(())
}

/// Refuse to run with another secrets key than before, or with values that are not encrypted.
pub async fn check_secret_key(config: &Config, pool: &PgPool) -> Result<()> {
    let key = config.secrets.parse_secrets_key()?;
    if key.is_none() && config.server.allow_secrets {
        anyhow::bail!(
            "server.allow_secrets = true requires MYCTX_SECRETS_KEY_FILE or MYCTX_SECRETS_KEY"
        );
    }
    secrets::check_encryption(pool, key.map(|key| SecretCipher::new(&key)).as_ref()).await
}

pub async fn cmd_encrypt_secrets(pool: &PgPool) -> Result<()> {
    check_schema_version(pool).await?;
    let cipher = SecretCipher::new(&*load_secrets_key_from_env()?);
    let count = secrets::encrypt_existing(pool, &cipher).await?;
    println!(
        "Encrypted {count} secret values with key {}.",
        cipher.key_id()
    );
    Ok(())
}

/// Iterator over embedded forward migrations only (excludes paired `.down.sql` entries).
pub fn up_migrations() -> impl Iterator<Item = &'static sqlx::migrate::Migration> {
    MIGRATOR
        .iter()
        .filter(|m| m.migration_type.is_up_migration())
}

/// Compute `(target_version, versions_to_revert_desc)` from ascending applied versions.
pub fn plan_revert(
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
    let _owner = assert_owner_role(pool).await?;

    let applied_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = '_sqlx_migrations')",
    )
    .fetch_one(pool)
    .await?;

    if !applied_exists {
        println!("Nothing to revert (_sqlx_migrations table does not exist).");
        return Ok(());
    }

    let rows =
        sqlx::query("SELECT version, success FROM public._sqlx_migrations ORDER BY version ASC")
            .fetch_all(pool)
            .await?;

    let applied_versions = rows.into_iter().map(|row| {
        let ver: i64 = row.get("version");
        let ok: bool = row.get("success");
        if !ok {
            anyhow::bail!(
                "cannot revert while migration {ver} is recorded as FAILED in _sqlx_migrations; resolve it manually first"
            );
        }
        Ok(ver)
    }).collect::<Result<Vec<_>>>()?;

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

    MIGRATOR
        .undo(pool, target)
        .await
        .context("failed to revert sqlx migrations")?;
    println!(
        "Reverted {} migration(s) down to version {target}.",
        to_revert.len()
    );
    cmd_status(pool).await
}

pub async fn cmd_check(pool: &PgPool) -> Result<()> {
    let row = sqlx::query(
        "SELECT current_user::text AS usr, current_database()::text AS db, version() AS ver",
    )
    .fetch_one(pool)
    .await?;
    println!("User:     {}", row.get::<String, _>("usr"));
    println!("Database: {}", row.get::<String, _>("db"));
    println!("Version:  {}", row.get::<String, _>("ver"));

    let roles: Vec<String> = sqlx::query_scalar(
        "SELECT rolname::text
         FROM pg_catalog.pg_roles
         WHERE rolname IN ('context', 'myctx_user', 'myctx_vault', 'myctx_mcp')
         ORDER BY rolname",
    )
    .fetch_all(pool)
    .await?;
    let expected_roles = ["context", "myctx_mcp", "myctx_user", "myctx_vault"];
    let missing: Vec<&str> = expected_roles
        .iter()
        .copied()
        .filter(|r| !roles.iter().any(|present| present == r))
        .collect();
    if missing.is_empty() {
        println!("Roles:    OK (all 4 static roles present)");
    } else {
        println!(
            "Roles:    MISSING [{}] (run: myctx db roles-sql | psql -U postgres -d context -v ON_ERROR_STOP=1, then myctx db migrate)",
            missing.join(", ")
        );
    }

    let tables = sqlx::query(
        "SELECT table_schema, table_name, table_type FROM information_schema.tables
         WHERE table_schema IN ('context', 'vault', 'mcp', 'ingest')
         ORDER BY table_type, table_schema, table_name",
    )
    .fetch_all(pool)
    .await?;

    let mut has_users_table = false;
    let mut has_user_directory = false;
    let mut has_users_ro = false;
    tables.iter().for_each(|t| {
        let schema: String = t.get("table_schema");
        let name: String = t.get("table_name");
        if schema == "context" && name == "users" {
            has_users_table = true;
        } else if schema == "context" && name == "user_directory" {
            has_user_directory = true;
        } else if schema == "mcp" && name == "users_ro" {
            has_users_ro = true;
        }
    });

    let mut identity_issues = Vec::new();
    if has_users_table {
        if !has_user_directory {
            identity_issues.push("missing view context.user_directory".to_string());
        }
        if !has_users_ro {
            identity_issues.push("missing view mcp.users_ro".to_string());
        }

        if has_user_directory && missing.is_empty() {
            for role_name in ["myctx_user", "myctx_vault"] {
                let privs = sqlx::query(
                    "SELECT
                       pg_catalog.has_table_privilege($1, 'context.user_directory', 'SELECT') AS can_select,
                       pg_catalog.has_table_privilege($1, 'context.user_directory', 'INSERT') AS can_insert,
                       pg_catalog.has_table_privilege($1, 'context.user_directory', 'UPDATE') AS can_update,
                       pg_catalog.has_table_privilege($1, 'context.user_directory', 'DELETE') AS can_delete",
                )
                .bind(role_name)
                .fetch_one(pool)
                .await?;
                let can_select: bool = privs.get("can_select");
                let can_write = privs.get::<bool, _>("can_insert")
                    || privs.get::<bool, _>("can_update")
                    || privs.get::<bool, _>("can_delete");
                if !can_select || can_write {
                    identity_issues.push(format!(
                        "{role_name} must have SELECT ONLY on context.user_directory (select={can_select}, write={can_write})"
                    ));
                }
            }
        }

        // Verify `myctx.user_id` GUC & `context.acting_user_id()` fail closed on unset/empty/invalid values.
        let mut probe_tx = pool.begin_with("BEGIN TRANSACTION READ ONLY").await?;
        for bad_guc in ["", "not-a-uuid"] {
            sqlx::query("SELECT pg_catalog.set_config('myctx.user_id', $1, true)")
                .bind(bad_guc)
                .execute(&mut *probe_tx)
                .await?;
            let uid: Option<Uuid> = sqlx::query_scalar("SELECT context.acting_user_id()")
                .fetch_one(&mut *probe_tx)
                .await?;
            let uname: Option<String> = sqlx::query_scalar("SELECT context.acting_user()")
                .fetch_one(&mut *probe_tx)
                .await?;
            if uid.is_some() || uname.is_some() {
                identity_issues.push(format!(
                    "myctx.user_id={bad_guc:?} did not fail closed (uid={uid:?}, user={uname:?})"
                ));
            }
            if has_user_directory {
                let dir_cnt: i64 =
                    sqlx::query_scalar("SELECT count(*)::bigint FROM context.user_directory")
                        .fetch_one(&mut *probe_tx)
                        .await?;
                if dir_cnt != 0 {
                    identity_issues.push(format!(
                        "context.user_directory returned {dir_cnt} row(s) with myctx.user_id={bad_guc:?}"
                    ));
                }
            }
        }
        if let Err(err) = probe_tx.rollback().await {
            tracing::warn!(error = %err, "probe transaction rollback failed");
        }
    } else {
        identity_issues.push("missing table context.users".to_string());
    }

    if identity_issues.is_empty() {
        println!(
            "Identity: OK (myctx.user_id fail-closed, context.user_directory & mcp.users_ro verified)"
        );
    } else {
        println!("Identity: ISSUES [{}]", identity_issues.join("; "));
    }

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
    if !missing.is_empty() || !identity_issues.is_empty() {
        anyhow::bail!("Database check failed");
    }
    Ok(())
}
