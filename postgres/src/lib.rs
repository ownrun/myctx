use std::ops::AsyncFnOnce;
use std::panic::AssertUnwindSafe;

use anyhow::{Context, Result};
use futures_util::FutureExt as _;
use myctx_config::normalize_database_url;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Executor, PgPool, Postgres, Transaction};
use tokio::sync::Mutex;
use url::Url;
use uuid::Uuid;

pub struct TestDatabase {
    pub name: String,
    pub admin: PgPool,
    pub owner_url: String,
}

// Start with the same extensions for migrations, restores and application tests.
// Keep cleanup outside the unwind boundary, including failures during setup.
async fn with_database(
    pool: &PgPool,
    url: &str,
    password: &str,
    run: impl AsyncFnOnce(&TestDatabase) -> Result<()>,
) -> Result<()> {
    let name = format!("lc_e2e_{}", Uuid::now_v7().simple());
    pool.execute(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE {name} OWNER context"
    )))
    .await?;

    let outcome = AssertUnwindSafe(async {
        let admin_url = replace_db_and_creds(url, None, None, &name)?;
        let admin = PgPoolOptions::new()
            .max_connections(4)
            .connect(&admin_url)
            .await?;
        admin
            .execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
            .await?;
        admin
            .execute("CREATE EXTENSION IF NOT EXISTS unaccent")
            .await?;
        let owner_url = replace_db_and_creds(url, Some("context"), Some(password), &name)?;
        let db = TestDatabase {
            name: name.clone(),
            admin,
            owner_url,
        };
        let result = Box::pin(run(&db)).await;
        db.admin.close().await;
        result
    })
    .catch_unwind()
    .await;
    let cleanup = pool
        .execute(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE {name} WITH (FORCE)"
        )))
        .await;
    outcome.unwrap_or_else(|panic| std::panic::resume_unwind(panic))?;
    cleanup?;
    Ok(())
}

pub fn replace_db_and_creds(
    base_url: &str,
    user: Option<&str>,
    password: Option<&str>,
    database: &str,
) -> Result<String> {
    let normalized = normalize_database_url(base_url);
    let mut url = Url::parse(&normalized).context("invalid MYCTX_TEST_ADMIN_URL")?;
    if let Some(u) = user {
        url.set_username(u)
            .map_err(|_| anyhow::anyhow!("failed to set username on DB URL"))?;
    }
    if let Some(pw) = password {
        url.set_password(Some(pw))
            .map_err(|_| anyhow::anyhow!("failed to set password on DB URL"))?;
    }
    url.set_path(&format!("/{database}"));
    Ok(url.to_string())
}

static ROLE_BOOTSTRAP_LOCK: Mutex<()> = Mutex::const_new(());

pub async fn isolated(run: impl AsyncFnOnce(&TestDatabase) -> Result<()>) -> Result<()> {
    // Roles are cluster-wide, even if the caller omits --test-threads=1.
    let _guard = ROLE_BOOTSTRAP_LOCK.lock().await;
    let url = std::env::var("MYCTX_TEST_ADMIN_URL")
        .context("Set MYCTX_TEST_ADMIN_URL to a fresh disposable PostgreSQL 18 service")?;
    let maintenance = replace_db_and_creds(&url, None, None, "postgres")?;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&maintenance)
        .await?;
    let existing: Vec<String> = sqlx::query_scalar(
        "SELECT rolname::text FROM pg_roles WHERE rolname IN ('context','myctx_user','myctx_vault','myctx_mcp')",
    ).fetch_all(&pool).await?;
    anyhow::ensure!(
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

fn check_prerequisite(available: bool, required: bool, name: &str, setting: &str) -> Result<bool> {
    anyhow::ensure!(available || !required, "{name} requires {setting}");
    Ok(available)
}

fn live_prerequisite(available: bool, name: &str, setting: &str) -> Result<bool> {
    let required = std::env::var_os("GITHUB_ACTIONS").is_some();
    if !check_prerequisite(available, required, name, setting)? {
        eprintln!("SKIPPED {name}: set {setting} to run this test.");
    }
    Ok(available)
}

fn test_admin_url(name: &str) -> Result<Option<String>> {
    let url = std::env::var("MYCTX_TEST_ADMIN_URL")
        .ok()
        .filter(|v| !v.trim().is_empty());
    live_prerequisite(url.is_some(), name, "MYCTX_TEST_ADMIN_URL")?;
    Ok(url)
}

pub fn pgvector_enabled(name: &str) -> Result<bool> {
    live_prerequisite(
        std::env::var("MYCTX_TEST_PGVECTOR").as_deref() == Ok("1"),
        name,
        "MYCTX_TEST_PGVECTOR=1",
    )
}

#[test]
fn missing_live_prerequisites_are_errors_in_ci() -> Result<()> {
    for setting in ["MYCTX_TEST_ADMIN_URL", "MYCTX_TEST_PGVECTOR=1"] {
        let result = check_prerequisite(false, true, "test", setting);
        assert!(result.is_err_and(|err| err.to_string().contains(setting)));
        assert!(!check_prerequisite(false, false, "test", setting)?);
        assert!(check_prerequisite(true, true, "test", setting)?);
    }
    Ok(())
}

pub async fn with_test_database(
    test_name: &str,
    run: impl AsyncFnOnce(&TestDatabase) -> Result<()>,
) -> Result<()> {
    let Some(url) = test_admin_url(test_name)? else {
        return Ok(());
    };
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let maintenance = replace_db_and_creds(&url, None, None, "postgres")?;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&maintenance)
        .await?;
    ensure_context_role(&pool).await?;
    with_database(&pool, &url, "context", run).await
}

async fn ensure_context_role(admin_pool: &PgPool) -> Result<()> {
    let _guard = ROLE_BOOTSTRAP_LOCK.lock().await;
    let context_exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'context')")
            .fetch_one(admin_pool)
            .await?;
    if !context_exists {
        admin_pool
            .execute("CREATE ROLE context LOGIN PASSWORD 'context'")
            .await?;
    }
    Ok(())
}

pub async fn begin_role_tx<'a>(
    pool: &'a PgPool,
    role: &str,
    user_id: impl std::fmt::Display,
) -> Result<Transaction<'a, Postgres>> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "SELECT
           pg_catalog.set_config('role', $1, true),
           pg_catalog.set_config('myctx.user_id', $2, true),
           pg_catalog.set_config('myctx.scopes', 'console:full', true),
           pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
    )
    .bind(role)
    .bind(user_id.to_string())
    .execute(&mut *tx)
    .await?;
    Ok(tx)
}

const ROLES_SQL: &str = include_str!("../../server/myctx/sql/roles.sql");

impl TestDatabase {
    pub async fn prepare(&self) -> Result<String> {
        let migrations = sqlx::migrate::Migrator::new(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations"),
        )
        .await?;
        let proxy_pw = "myctx_mcp_e2e_pw";
        {
            let mut conn = self.admin.acquire().await?;
            conn.execute("SET ROLE context").await?;
            for m in migrations
                .iter()
                .filter(|m| m.migration_type.is_up_migration())
            {
                conn.execute(sqlx::AssertSqlSafe(m.sql.as_ref()))
                    .await
                    .with_context(|| {
                        format!("failed applying {} ({})", m.version, m.description)
                    })?;
            }
            conn.execute("RESET ROLE").await?;
        }

        {
            let _guard = ROLE_BOOTSTRAP_LOCK.lock().await;
            self.admin
                .execute(ROLES_SQL)
                .await
                .context("failed applying myctx::ROLES_SQL")?;
            self.admin
                .execute(sqlx::AssertSqlSafe(format!(
                    "ALTER ROLE myctx_mcp PASSWORD '{proxy_pw}' CONNECTION LIMIT 100"
                )))
                .await?;
        }

        replace_db_and_creds(
            &self.owner_url,
            Some("myctx_mcp"),
            Some(proxy_pw),
            &self.name,
        )
    }
}

pub async fn enroll_embeddings(admin: &PgPool, user_id: Uuid) -> Result<()> {
    admin
        .execute("CREATE EXTENSION vector; SET LOCAL ROLE context; SELECT context.enable_native_embeddings()")
        .await?;
    sqlx::query("INSERT INTO context.embedding_users(user_id,include_files) VALUES ($1,true)")
        .bind(user_id)
        .execute(admin)
        .await?;
    Ok(())
}
