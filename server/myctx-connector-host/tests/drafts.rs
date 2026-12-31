use std::time::Duration;

use anyhow::Result;
use myctx_connector_host::{ConnectedAccountDraft, Connections, Connectors};
use myctx_schema_tests::isolated;
use myctx_transactions::Keys;
use myctx_transactions::db::DbPools;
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
            .map(|pools| Connections::new(pools, Keys::default(), Connectors::new([])));
        let owner = UserId::from_non_nil(db.create_user("alice").await?)?;
        let other = UserId::from_non_nil(db.create_user("bob").await?)?;
        let (draft, _) = ConnectedAccountDraft {
            name: Some("Shared draft".into()),
            ..Default::default()
        }
        .mint(&first, owner)
        .await?;
        assert!(
            ConnectedAccountDraft::consume(&second, other, &draft)
                .await?
                .is_none()
        );
        let (a, b) = tokio::try_join!(
            ConnectedAccountDraft::consume(&second, owner, &draft),
            ConnectedAccountDraft::consume(&first, owner, &draft)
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
