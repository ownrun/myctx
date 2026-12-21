//! CLI and SQL contracts on a disposable PostgreSQL 18 service without pgvector.

use std::env;
use std::fs;
use std::ops::AsyncFnOnce;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, ensure};
use futures_util::FutureExt as _;
use myctx_postgres_tests::{TestDatabase, replace_db_and_creds, with_database};
use percent_encoding::percent_decode_str;
use sqlx::migrate::Migration;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, Executor, PgConnection};
use tokio::sync::Mutex;
use url::Url;
use uuid::Uuid;

async fn isolated(run: impl AsyncFnOnce(&TestDatabase) -> Result<()>) -> Result<()> {
    // Roles are cluster-wide, even if the caller omits --test-threads=1.
    static ROLES: Mutex<()> = Mutex::const_new(());
    let _guard = ROLES.lock().await;
    let url = env::var("MYCTX_TEST_ADMIN_URL")
        .context("Set MYCTX_TEST_ADMIN_URL to a fresh disposable PostgreSQL 18 service")?;
    let maintenance = replace_db_and_creds(&url, None, None, "postgres")?;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&maintenance)
        .await?;
    let existing: Vec<String> = sqlx::query_scalar(
        "SELECT rolname::text FROM pg_roles WHERE rolname IN ('context','myctx_user','myctx_vault','myctx_mcp')",
    ).fetch_all(&pool).await?;
    ensure!(
        existing.is_empty(),
        "Test cluster already has myctx roles: {existing:?}"
    );
    let password = Uuid::now_v7().simple().to_string();
    pool.execute(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE context LOGIN PASSWORD '{password}'"
    )))
    .await?;
    let result = AssertUnwindSafe(with_database(&pool, &url, &password, run))
        .catch_unwind()
        .await;
    pool.execute("DROP ROLE IF EXISTS myctx_mcp, myctx_vault, myctx_user, context")
        .await?;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

#[tokio::test]
async fn transactional_sql() -> Result<()> {
    let mut suites = fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests"))?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    suites.retain(|path| path.extension().is_some_and(|ext| ext == "sql"));
    suites.sort();
    ensure!(!suites.is_empty(), "No transactional SQL suites found");

    isolated(async |db| {
        db.admin.execute(myctx::ROLES_SQL).await?;
        let owner = myctx::connect(&db.owner_url).await?;
        myctx::cmd_migrate(&owner).await?;
        owner.close().await;

        let url = Url::parse(&env::var("MYCTX_TEST_ADMIN_URL")?)?;
        for suite in suites {
            let output = Command::new("psql")
                .env_clear()
                .env("PATH", env::var_os("PATH").context("PATH")?)
                .env("PGHOST", url.host_str().context("expected a TCP host")?)
                .env("PGPORT", url.port().unwrap_or(5432).to_string())
                .env(
                    "PGUSER",
                    percent_decode_str(url.username()).decode_utf8()?.as_ref(),
                )
                .env(
                    "PGPASSWORD",
                    percent_decode_str(url.password().unwrap_or_default())
                        .decode_utf8()?
                        .as_ref(),
                )
                .env("PGDATABASE", &db.name)
                .args(["-X", "-v", "ON_ERROR_STOP=1", "-f"])
                .arg(&suite)
                .output()
                .with_context(|| format!("running psql on {}", suite.display()))?;
            ensure!(
                output.status.success(),
                "{}: {}",
                suite.display(),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        Ok(())
    })
    .await
}

// A nested Cargo invocation inherits the test package's metadata. Build scripts
// track these values, so passing them through invalidates shared dependencies.
fn workspace_cargo() -> Command {
    let mut cargo = Command::new(env!("CARGO"));
    for (key, _) in env::vars_os() {
        let name = key.to_string_lossy();
        if name.starts_with("CARGO_PKG_")
            || name.starts_with("CARGO_MANIFEST_")
            || name == "OUT_DIR"
        {
            cargo.env_remove(key);
        }
    }
    cargo
}

#[test]
fn cli_build_does_not_inherit_test_package_metadata() {
    let cargo = workspace_cargo();
    for key in [
        "CARGO_MANIFEST_DIR",
        "CARGO_PKG_NAME",
        "CARGO_PKG_VERSION_MAJOR",
    ] {
        assert!(
            cargo
                .get_envs()
                .any(|(k, value)| k == key && value.is_none()),
            "{key}"
        );
    }
}

// Cargo only provides CARGO_BIN_EXE for binaries in the same package. Ask Cargo
// for the actual executable, including custom target directories and profiles.
fn build_cli() -> Result<PathBuf> {
    let build = workspace_cargo()
        .args([
            "build",
            "--locked",
            "-p",
            "myctx",
            "--bin",
            "myctx",
            "--message-format=json-render-diagnostics",
        ])
        .stderr(std::process::Stdio::inherit())
        .output()?;
    ensure!(build.status.success(), "building myctx failed");
    for line in build
        .stdout
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
    {
        let msg: serde_json::Value = serde_json::from_slice(line)?;
        if msg["target"]["name"] == "myctx"
            && let Some(path) = msg["executable"].as_str()
        {
            return Ok(path.into());
        }
    }
    anyhow::bail!("Cargo did not report a myctx executable")
}

fn cli(bin: &Path, db: &TestDatabase, args: &[&str], error: Option<&str>) -> Result<String> {
    let result = Command::new(bin)
        .env_clear()
        .env("PATH", env::var_os("PATH").context("PATH")?)
        .env("DATABASE_URL", &db.owner_url)
        .args(args)
        .output()?;
    let output = format!(
        "{}{}",
        String::from_utf8(result.stdout)?,
        String::from_utf8(result.stderr)?
    );
    ensure!(
        result.status.success() == error.is_none(),
        "{args:?}: {output}"
    );
    if let Some(expected) = error {
        ensure!(
            output.contains(expected),
            "{args:?}: expected {expected}, got {output}"
        );
    }
    Ok(output)
}

#[tokio::test]
async fn cli_lifecycle() -> Result<()> {
    let bin = build_cli()?;
    isolated(async |db| {
        let run = |args: &[&str]| cli(&bin, db, args, None);
        let check_failure = |reason: &str| -> Result<()> {
            let message = cli(&bin, db, &["db", "check"], Some(reason))?;
            ensure!(message.contains("Database check failed"), "{message}");
            Ok(())
        };
        check_failure("missing table context.users")?;
        run(&["db", "migrate"])?;
        let status = run(&["db", "status"])?;
        assert_eq!(status, run(&["status"])?);
        assert_eq!(
            status.lines().filter(|l| l.starts_with("applied ")).count(),
            myctx::up_migrations().count()
        );

        let roles = run(&["db", "roles-sql"])?;
        let mut tx = db.admin.begin().await?;
        tx.execute(sqlx::AssertSqlSafe(roles.as_str())).await?;
        tx.rollback().await?;
        check_failure("MISSING [")?;
        for _ in 0..2 {
            db.admin
                .execute(sqlx::AssertSqlSafe(roles.as_str()))
                .await?;
        }
        run(&["db", "check"])?;
        db.admin
            .execute("ALTER VIEW mcp.users_ro RENAME TO missing_users_ro")
            .await?;
        check_failure("missing view mcp.users_ro")?;
        db.admin
            .execute("ALTER VIEW mcp.missing_users_ro RENAME TO users_ro")
            .await?;
        run(&["db", "check"])?;

        run(&["db", "revert", "--dry-run"])?;
        cli(
            &bin,
            db,
            &["db", "revert", "--steps", "1"],
            Some("Refusing to revert without --yes"),
        )?;
        assert_eq!(run(&["db", "status"])?, status);
        let barrier = myctx::MIGRATOR
            .iter()
            .filter(|m| irreversible(m))
            .map(|m| m.version)
            .max()
            .unwrap_or(0);
        if myctx::up_migrations().any(|m| m.version > barrier) {
            run(&["db", "revert", "--to", &barrier.to_string(), "--yes"])?;
            assert_ne!(run(&["db", "status"])?, status);
            run(&["db", "migrate"])?;
            run(&["db", "check"])?;
            assert_eq!(run(&["db", "status"])?, status);
        }
        Ok(())
    })
    .await
}

fn irreversible(m: &Migration) -> bool {
    m.migration_type.is_down_migration()
        && m.sql
            .as_ref()
            .split_whitespace()
            .collect::<String>()
            .contains("ERRCODE='0A000'")
}

async fn apply(conn: &mut PgConnection, m: &Migration) -> sqlx::Result<()> {
    let mut tx = conn.begin().await?;
    tx.execute(sqlx::AssertSqlSafe(m.sql.as_ref())).await?;
    tx.commit().await
}

async fn replay(conn: &mut PgConnection, run: &[(&Migration, &Migration)]) -> Result<()> {
    for (_, down) in run.iter().rev() {
        apply(conn, down)
            .await
            .with_context(|| format!("revert {}", down.version))?;
    }
    for (up, _) in run {
        apply(conn, up)
            .await
            .with_context(|| format!("reapply {}", up.version))?;
    }
    Ok(())
}

#[tokio::test]
async fn migration_reversibility() -> Result<()> {
    isolated(async |db| {
        db.admin.execute(myctx::ROLES_SQL).await?;
        let mut conn = PgConnection::connect(&db.owner_url).await?;
        let mut run = Vec::new();
        for up in myctx::up_migrations() {
            let down = myctx::MIGRATOR
                .iter()
                .find(|m| m.version == up.version && m.migration_type.is_down_migration())
                .with_context(|| format!("missing down migration {}", up.version))?;
            let barrier = irreversible(down);
            if barrier {
                replay(&mut conn, &run).await?;
                run.clear();
            }
            apply(&mut conn, up)
                .await
                .with_context(|| format!("apply {}", up.version))?;
            if barrier {
                let err = apply(&mut conn, down)
                    .await
                    .err()
                    .with_context(|| format!("irreversible migration {} reverted", down.version))?;
                ensure!(
                    err.as_database_error().and_then(|e| e.code()).as_deref() == Some("0A000"),
                    "revert {}: {err}",
                    down.version
                );
            } else {
                run.push((up, down));
            }
        }
        replay(&mut conn, &run).await
    })
    .await
}
