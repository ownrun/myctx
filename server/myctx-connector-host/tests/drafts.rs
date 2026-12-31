use std::time::Duration;

use anyhow::Result;
use myctx_db::db::DbPools;
use myctx_plugin_host::{Connections, PluginDraft, Plugins};
use myctx_schema_tests::isolated;
use myctx_types::UserId;
use sqlx::PgPool;

async fn connect(url: &str) -> Result<DbPools> {
    let pool = PgPool::connect(url).await?;
    let timeout = Duration::from_secs(5);
    Ok(DbPools::from_pools(pool.clone(), pool, timeout, timeout))
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn only_the_owner_can_consume_a_draft_once_across_replicas() -> Result<()> {
    isolated(async |db| {
        let url = db.prepare().await?;
        let pools = [connect(&url).await?, connect(&url).await?];
        let [first, second] = pools
            .clone()
            .map(|pools| Connections::new(pools, Plugins::new([])));
        let owner = UserId::from_non_nil(db.create_user("alice").await?)?;
        let other = UserId::from_non_nil(db.create_user("bob").await?)?;
        let (draft, _) = PluginDraft {
            name: Some("Shared draft".into()),
            ..Default::default()
        }
        .mint(&first, owner)
        .await?;
        assert!(
            PluginDraft::consume(&second, other, &draft)
                .await?
                .is_none()
        );
        let (a, b) = tokio::try_join!(
            PluginDraft::consume(&second, owner, &draft),
            PluginDraft::consume(&first, owner, &draft)
        )?;
        assert_ne!(a.is_some(), b.is_some());
        assert_eq!(
            a.or(b).and_then(|x| x.name).as_deref(),
            Some("Shared draft")
        );

        let [first, second] = pools;
        first.close().await;
        second.close().await;
        Ok(())
    })
    .await
}
