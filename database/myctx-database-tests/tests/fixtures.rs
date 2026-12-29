use std::time::Duration;

use anyhow::{Context, Result};
use myctx_database_tests::{exclusive, isolated};
use sqlx::{Connection, Executor, PgConnection, PgPool};

#[tokio::test]
async fn prepared_database_tracks_migrations_and_releases_roles() -> Result<()> {
    isolated(async |db| {
        let proxy_url = db.prepare().await?;
        let applied: i64 =
            sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE success")
                .fetch_one(&db.admin)
                .await?;
        assert_eq!(applied as usize, myctx_database::up_migrations().count());
        // A second fixture must be able to finish while the first is still live.
        let nested = isolated(async |other| {
            assert_ne!(db.name, other.name);
            other.prepare().await?;
            Ok(())
        });
        tokio::time::timeout(Duration::from_secs(60), nested).await??;
        PgConnection::connect(&proxy_url).await?.close().await?;
        db.with_sibling(async |other| {
            assert_ne!(db.name, other.name);
            Ok(())
        })
        .await
    })
    .await?;
    exclusive(async |_| Ok(())).await
}

#[tokio::test]
async fn server_requires_its_exact_schema() -> Result<()> {
    isolated(async |db| {
        let proxy = PgPool::connect(&db.prepare().await?).await?;
        myctx_database::check_version(&proxy).await?;
        let newest = "(SELECT max(version) FROM public._sqlx_migrations)";
        for change in [
            "UPDATE public._sqlx_migrations SET success = false WHERE version =",
            "UPDATE public._sqlx_migrations SET success = true, checksum = 'other' WHERE version =",
            "DELETE FROM public._sqlx_migrations WHERE version =",
        ] {
            db.admin
                .execute(sqlx::AssertSqlSafe(format!("{change} {newest}")))
                .await?;
            let error = myctx_database::check_version(&proxy)
                .await
                .err()
                .context("accepted another schema")?;
            assert!(
                error.to_string().contains("db migrate"),
                "{change}: {error:#}"
            );
        }
        Ok(())
    })
    .await?;
    isolated(async |db| {
        let proxy = PgPool::connect(&db.prepare().await?).await?;
        db.admin
            .execute("COMMENT ON SCHEMA context IS 'access rules of another version'")
            .await?;
        let error = myctx_database::check_version(&proxy)
            .await
            .err()
            .context("accepted other rules")?;
        assert!(error.to_string().contains("access rules"), "{error:#}");
        Ok(())
    })
    .await?;
    isolated(async |db| {
        let proxy = PgPool::connect(&db.prepare().await?).await?;
        db.admin
            .execute(
                "INSERT INTO public._sqlx_migrations
                 SELECT version + 1, description, installed_on, success, checksum, execution_time
                 FROM public._sqlx_migrations ORDER BY version DESC LIMIT 1",
            )
            .await?;
        let error = myctx_database::check_version(&proxy)
            .await
            .err()
            .context("accepted another schema")?;
        assert!(error.to_string().contains("does not know"), "{error:#}");
        // The server may read only what this check needs.
        for denied in [
            "SELECT description FROM public._sqlx_migrations",
            "DELETE FROM public._sqlx_migrations",
        ] {
            let error = proxy.execute(denied).await.err().context(denied)?;
            assert_eq!(
                error.as_database_error().and_then(|e| e.code()).as_deref(),
                Some("42501")
            );
        }
        Ok(())
    })
    .await
}
