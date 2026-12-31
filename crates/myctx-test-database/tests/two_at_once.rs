//! In a file of its own: next to a test that waits for all databases, the second one here would wait behind it until the time is over.

use std::time::Duration;

use anyhow::Result;
use myctx_test_database::{exclusive, isolated};
use sqlx::{Connection, PgConnection};

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn prepared_database_tracks_migrations_and_releases_roles() -> Result<()> {
    isolated(async |db| {
        let proxy_url = db.prepare().await?;
        let applied: i64 =
            sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE success")
                .fetch_one(&db.admin)
                .await?;
        assert_eq!(applied as usize, myctx_schema::up_migrations().count());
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
