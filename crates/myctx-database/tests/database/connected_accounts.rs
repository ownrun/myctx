use anyhow::Result;
use myctx_database::Database;
use myctx_database::connected_accounts::drafts::ConnectedAccountDraft;
use myctx_database::connected_accounts::prune_expired;
use myctx_sealing::Keys;
use myctx_test_database::isolated;
use myctx_types::UserId;
use sqlx::Executor as _;

use crate::{connect, in_console};

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn only_the_owner_can_consume_a_draft_once_across_replicas() -> Result<()> {
    isolated(async |db| {
        let pools = [connect(db).await?, connect(db).await?];
        let [first, second] = pools
            .clone()
            .map(|pools| Database::new(pools, Keys::default(), 3));
        let owner = in_console(UserId::from_non_nil(db.create_user("alice").await?)?);
        let other = in_console(UserId::from_non_nil(db.create_user("bob").await?)?);
        let (draft, _) = ConnectedAccountDraft {
            name: Some("Shared draft".into()),
            ..Default::default()
        }
        .mint(&first, &owner)
        .await?;
        assert!(
            ConnectedAccountDraft::consume(&second, &other, &draft)
                .await?
                .is_none()
        );
        let (a, b) = tokio::try_join!(
            ConnectedAccountDraft::consume(&second, &owner, &draft),
            ConnectedAccountDraft::consume(&first, &owner, &draft)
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

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn only_an_expired_draft_is_removed() -> Result<()> {
    isolated(async |db| {
        let pools = connect(db).await?;
        let database = Database::new(pools.clone(), Keys::default(), 3);
        let alice = in_console(UserId::from_non_nil(db.create_user("alice").await?)?);
        ConnectedAccountDraft::default()
            .mint(&database, &alice)
            .await?;
        db.admin
            .execute(
                "UPDATE mcp.setup_drafts SET issued_at = now() - interval '2 minutes',
                 expires_at = now() - interval '1 minute'",
            )
            .await?;
        let (fresh, _) = ConnectedAccountDraft::default()
            .mint(&database, &alice)
            .await?;

        prune_expired(&pools).await?;

        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM mcp.setup_drafts")
            .fetch_one(&db.admin)
            .await?;
        assert_eq!(left, 1);
        assert!(
            ConnectedAccountDraft::consume(&database, &alice, &fresh)
                .await?
                .is_some()
        );
        Ok(())
    })
    .await
}
