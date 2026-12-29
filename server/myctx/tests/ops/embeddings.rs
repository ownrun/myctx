//! `myctx embeddings models status` prints how much of what a model may have has vectors.
use anyhow::Result;
use myctx_schema_tests::isolated;
use myctx_test_support::fixtures::{
    add_embedding_sources, add_vectors_without_the_last_letter, complete_vectors,
};
use sqlx::Executor as _;

use super::cli::cli_with;

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn status_counts_the_pieces_of_each_model() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let mom = db.create_user("mom").await?;
        add_embedding_sources(&db.admin, mom).await?;
        db.admin
            .execute(
                "INSERT INTO context.embedding_models (name, model, dimensions, trusted_local, state) VALUES
                   ('default', 'compatible/v1/3/local', 3, true, 'active'),
                   ('outside', 'compatible/v1/3/outside', 3, false, 'indexing')",
            )
            .await?;
        let both_say = |counts: &str| -> Result<()> {
            let status = cli_with(db, &[], &["embeddings", "models", "status"], None)?;
            assert_eq!(status.matches(counts).count(), 2, "{status}");
            Ok(())
        };
        both_say("covered=0/3 pending=3")?;
        add_vectors_without_the_last_letter(&db.admin).await?;
        both_say("covered=2/3 pending=1")?;
        complete_vectors(&db.admin).await?;
        both_say("covered=3/3 pending=0")
    })
    .await
}
