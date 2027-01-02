//! What is left of a test database after an error or a cancelled test.

use std::env;

use anyhow::{Context, Result};
use myctx_test_database::{exclusive, replace_db_and_creds};
use sqlx::{Connection, Executor, PgConnection};

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn error_drops_test_database() -> Result<()> {
    let mut name = String::new();
    let outcome = exclusive(async |db| {
        name.clone_from(&db.name);
        Err(std::io::Error::from(std::io::ErrorKind::Interrupted).into())
    })
    .await;
    let Err(error) = outcome else {
        anyhow::bail!("the fixture discarded the test error");
    };
    assert_eq!(
        error.downcast::<std::io::Error>()?.kind(),
        std::io::ErrorKind::Interrupted
    );
    assert!(!name.is_empty());
    let mut conn = maintenance().await?;
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM pg_database WHERE datname = $1)")
            .bind(name)
            .fetch_one(&mut conn)
            .await?;
    assert!(!exists);
    Ok(())
}

async fn maintenance() -> Result<PgConnection> {
    let url = replace_db_and_creds(&env::var("MYCTX_TEST_ADMIN_URL")?, None, None, "postgres")?;
    Ok(PgConnection::connect(&url).await?)
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn cleanup_failure_preserves_test_error() -> Result<()> {
    let result = exclusive(async |db| {
        // Dropping the database here forces the fixture's own DROP to fail.
        db.admin.close().await;
        maintenance()
            .await?
            .execute(sqlx::AssertSqlSafe(format!("DROP DATABASE {}", db.name)))
            .await?;
        anyhow::bail!("original test error")
    })
    .await;
    let error = result.err().context("expected test and cleanup errors")?;
    assert_eq!(error.root_cause().to_string(), "original test error");
    assert!(error.to_string().contains("dropping test database"));
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn cancelled_fixture_releases_databases_and_roles() -> Result<()> {
    let (ready, names) = tokio::sync::oneshot::channel();
    let cancelled = exclusive(async |db| {
        db.prepare().await?;
        db.with_sibling(async |other| {
            ready
                .send(vec![db.name.clone(), other.name.clone()])
                .map_err(|_closed| anyhow::anyhow!("fixture receiver closed"))?;
            std::future::pending().await
        })
        .await
    });
    let names = tokio::select! {
        names = names => names?,
        result = cancelled => anyhow::bail!("fixture returned before cancellation: {result:?}"),
    };

    // Acquiring all slots waits for any cancelled fixtures to finish cleanup.
    exclusive(async |db| {
        let leaked: Vec<String> =
            sqlx::query_scalar("SELECT datname::text FROM pg_database WHERE datname = ANY($1)")
                .bind(&names)
                .fetch_all(&db.admin)
                .await?;
        assert!(leaked.is_empty(), "leftover databases: {leaked:?}");
        let proxy: bool = sqlx::query_scalar("SELECT to_regrole('myctx_runtime') IS NOT NULL")
            .fetch_one(&db.admin)
            .await?;
        assert!(!proxy, "leftover proxy role");
        Ok(())
    })
    .await
}
