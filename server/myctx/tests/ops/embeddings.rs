//! `myctx embeddings models status` prints how much of what a model may have has vectors.
use anyhow::Result;
use myctx_test_database::isolated;
use myctx_test_server::fixtures::{
    add_embedding_sources, add_vectors_without_the_last_letter, complete_vectors,
};

use super::cli::cli_with;

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn status_counts_the_pieces_of_each_model() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let mom = db.create_user("mom").await?;
        add_embedding_sources(&db.admin, mom).await?;
        let url = "http://127.0.0.1:9/embeddings";
        let settings = [
            ("MYCTX_LOCAL_EMBEDDING_URL", url),
            ("MYCTX_EMBEDDING_MODEL", "local"),
            ("MYCTX_EMBEDDING_DIMENSIONS", "3"),
            ("MYCTX_EMBEDDING_PROFILES", "outside"),
            ("MYCTX_PROFILE_OUTSIDE_EMBEDDING_URL", url),
            ("MYCTX_PROFILE_OUTSIDE_EMBEDDING_MODEL", "outside"),
            ("MYCTX_PROFILE_OUTSIDE_EMBEDDING_DIMENSIONS", "3"),
        ];
        ["default", "outside"].into_iter().try_for_each(|name| {
            cli_with(db, &settings, &["embeddings", "models", "add", name], None).map(drop)
        })?;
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
