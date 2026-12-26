use anyhow::Result;
use myctx_database_tests::isolated;
use myctx_types::{SpaceName, Tag, UserId};
use sqlx::Error::ColumnDecode;

/// The database can hold a value that a type refuses. Reading it must fail and name the column.
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn stored_values_are_validated() -> Result<()> {
    isolated(async |db| {
        let text = sqlx::query_scalar::<_, SpaceName>("SELECT 'Not A Name' AS space")
            .fetch_one(&db.admin)
            .await;
        assert!(matches!(text, Err(ColumnDecode { .. })), "{text:?}");

        let id = sqlx::query_scalar::<_, UserId>(
            "SELECT '00000000-0000-0000-0000-000000000000'::uuid AS user_id",
        )
        .fetch_one(&db.admin)
        .await;
        assert!(matches!(id, Err(ColumnDecode { .. })), "{id:?}");

        let list = "SELECT ARRAY['travel', $1] AS tags";
        let tags: Vec<Tag> = sqlx::query_scalar(list)
            .bind("home")
            .fetch_one(&db.admin)
            .await?;
        assert_eq!(tags, ["travel".parse::<Tag>()?, "home".parse()?]);
        let tags = sqlx::query_scalar::<_, Vec<Tag>>(list)
            .bind("")
            .fetch_one(&db.admin)
            .await;
        assert!(matches!(tags, Err(ColumnDecode { .. })), "{tags:?}");
        Ok(())
    })
    .await
}
