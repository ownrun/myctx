use anyhow::Result;
use myctx_core::validated::UserId;
use myctx_postgres_tests::isolated;
use myctx_sources::SourceDraft;
use sqlx::PgPool;

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn only_the_owner_can_consume_a_draft_once_across_replicas() -> Result<()> {
    isolated(async |db| {
        let url = db.prepare().await?;
        let first = PgPool::connect(&url).await?;
        let second = PgPool::connect(&url).await?;
        let owner = UserId::from_non_nil(db.create_user("alice").await?)?;
        let other = UserId::from_non_nil(db.create_user("bob").await?)?;
        let (draft, _) = SourceDraft {
            name: Some("Shared draft".into()),
            ..Default::default()
        }
        .mint(&first, owner)
        .await?;
        assert!(
            SourceDraft::consume(&second, other, &draft)
                .await?
                .is_none()
        );
        let (a, b) = tokio::try_join!(
            SourceDraft::consume(&second, owner, &draft),
            SourceDraft::consume(&first, owner, &draft)
        )?;
        assert_ne!(a.is_some(), b.is_some());
        assert_eq!(
            a.or(b).and_then(|x| x.name).as_deref(),
            Some("Shared draft")
        );

        first.close().await;
        second.close().await;
        Ok(())
    })
    .await
}
