use std::time::Duration;

use anyhow::Result;
use myctx_test_database::{exclusive, isolated};
use sqlx::{Connection, PgConnection};

#[tokio::test]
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

/// The server opens the key before it checks the version, so it must get as far as the message about that.
#[tokio::test]
async fn a_database_from_before_the_data_key_gives_no_key() -> Result<()> {
    isolated(async |db| {
        // It has no tables yet.
        db.with_sibling(async |empty| {
            let keys = myctx_schema::open_data_key(&empty.admin, None).await?;
            assert!(keys.id().is_none());
            Ok(())
        })
        .await
    })
    .await
}
