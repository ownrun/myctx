use std::ops::AsyncFnOnce;
use std::panic::AssertUnwindSafe;

use anyhow::{Context, Result};
use futures_util::FutureExt as _;
use myctx::config::normalize_database_url;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Executor, PgPool};
use url::Url;
use uuid::Uuid;

pub struct TestDatabase {
    pub name: String,
    pub admin: PgPool,
    pub owner_url: String,
}

// Start with the same extensions for migrations, restores and application tests.
// Keep cleanup outside the unwind boundary, including failures during setup.
pub async fn with_database(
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
