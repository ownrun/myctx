use std::ops::AsyncFnOnce;
use std::panic::AssertUnwindSafe;

use anyhow::{Context, Result};
use futures_util::FutureExt as _;
use myctx_config::normalize_database_url;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Executor, PgPool, Postgres, Transaction};
use tokio::sync::{Mutex, Semaphore};
use url::Url;
use uuid::Uuid;

#[derive(Clone)]
pub struct TestDatabase {
    cluster: PgPool,
    admin_url: String,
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
            cluster: pool.clone(),
            admin_url,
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
    finish(
        outcome,
        cleanup.map(|_| ()).context("dropping test database"),
    )
}

fn finish(outcome: std::thread::Result<Result<()>>, cleanup: Result<()>) -> Result<()> {
    match outcome {
        Ok(Ok(())) => cleanup,
        Ok(Err(error)) => match cleanup {
            Ok(()) => Err(error),
            Err(other) => Err(error.context(format!("cleanup also failed: {other:#}"))),
        },
        Err(panic) => {
            if let Err(error) = cleanup {
                eprintln!("cleanup also failed: {error:#}");
            }
            std::panic::resume_unwind(panic)
        }
    }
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

// Bound the combined admin, owner and application pools on a stock PostgreSQL service.
const DATABASE_SLOTS: u32 = 4;
static SLOTS: Semaphore = Semaphore::const_new(DATABASE_SLOTS as usize);

struct Roles {
    active: usize,
    owner: String,
    proxy: Option<String>,
}

static ROLES: Mutex<Roles> = Mutex::const_new(Roles {
    active: 0,
    owner: String::new(),
    proxy: None,
});

/// Use a private database and share cluster roles with overlapping fixtures.
pub async fn isolated(run: impl AsyncFnOnce(&TestDatabase) -> Result<()>) -> Result<()> {
    let _slot = SLOTS.acquire().await?;
    with_roles(run).await
}

/// Migration and bootstrap tests need a cluster with no other myctx roles.
pub async fn exclusive(run: impl AsyncFnOnce(&TestDatabase) -> Result<()>) -> Result<()> {
    let _slots = SLOTS.acquire_many(DATABASE_SLOTS).await?;
    with_roles(run).await
}

async fn with_roles(run: impl AsyncFnOnce(&TestDatabase) -> Result<()>) -> Result<()> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let url = std::env::var("MYCTX_TEST_ADMIN_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .context("Set MYCTX_TEST_ADMIN_URL to a fresh disposable PostgreSQL 18 service")?;
    let maintenance = replace_db_and_creds(&url, None, None, "postgres")?;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&maintenance)
        .await?;
    let password = {
        let mut roles = ROLES.lock().await;
        if roles.active == 0 {
            roles.owner = create_owner(&pool).await?;
            roles.proxy = None;
        }
        roles.active += 1;
        roles.owner.clone()
    };
    let result = AssertUnwindSafe(with_database(&pool, &url, &password, run))
        .catch_unwind()
        .await;
    let mut roles = ROLES.lock().await;
    roles.active -= 1;
    let cleanup = if roles.active == 0 {
        pool.execute("DROP ROLE IF EXISTS myctx_mcp, myctx_vault, myctx_user, context")
            .await
            .map(|_| ())
            .context("dropping test roles")
    } else {
        Ok(())
    };
    finish(result, cleanup)
}

async fn create_owner(pool: &PgPool) -> Result<String> {
    let existing: Vec<String> = sqlx::query_scalar(
        "SELECT rolname::text FROM pg_roles WHERE rolname IN ('context','myctx_user','myctx_vault','myctx_mcp')",
    ).fetch_all(pool).await?;
    anyhow::ensure!(
        existing.is_empty(),
        "Test cluster already has myctx roles: {existing:?}"
    );
    let password = Uuid::now_v7().simple().to_string();
    pool.execute(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE context LOGIN PASSWORD '{password}'"
    )))
    .await?;
    Ok(password)
}

pub fn irreversible(m: &sqlx::migrate::Migration) -> bool {
    m.migration_type.is_down_migration()
        && m.sql
            .as_ref()
            .split_whitespace()
            .collect::<String>()
            .contains("ERRCODE='0A000'")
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
    // A restore needs a second database under the same cluster roles.
    pub async fn with_sibling(
        &self,
        run: impl AsyncFnOnce(&TestDatabase) -> Result<()>,
    ) -> Result<()> {
        let owner = Url::parse(&self.owner_url)?;
        let password = owner.password().context("missing test owner password")?;
        with_database(&self.cluster, &self.admin_url, password, run).await
    }

    pub async fn create_user(&self, name: &str) -> Result<Uuid> {
        Ok(
            sqlx::query_scalar("INSERT INTO context.users (username) VALUES ($1) RETURNING id")
                .bind(name)
                .fetch_one(&self.admin)
                .await?,
        )
    }

    pub async fn prepare(&self) -> Result<String> {
        let migrations = sqlx::migrate::Migrator::new(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations"),
        )
        .await?;
        let owner = PgPoolOptions::new()
            .max_connections(1)
            .connect(&self.owner_url)
            .await?;
        migrations.run(&owner).await?;
        owner.close().await;

        // roles.sql grants access in each database but also updates cluster-wide settings.
        let mut roles = ROLES.lock().await;
        self.admin.execute(ROLES_SQL).await?;
        if roles.proxy.is_none() {
            let password = Uuid::now_v7().simple().to_string();
            self.admin
                .execute(sqlx::AssertSqlSafe(format!(
                    "ALTER ROLE myctx_mcp PASSWORD '{password}' CONNECTION LIMIT 100"
                )))
                .await?;
            roles.proxy = Some(password);
        }
        replace_db_and_creds(
            &self.owner_url,
            Some("myctx_mcp"),
            roles.proxy.as_deref(),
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
