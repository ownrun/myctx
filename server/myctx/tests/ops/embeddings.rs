//! `myctx embeddings models status` prints how much of what a model may have has vectors, and `check` tries each
//! provider.
use anyhow::Result;
use myctx_test_database::isolated;
use myctx_test_server::fixtures::{
    add_embedding_sources, add_vectors_without_the_last_letter, complete_vectors,
};

use super::cli::cli_with;

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn models_need_no_token_and_status_counts_their_pieces() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let mom = db.create_user("mom").await?;
        add_embedding_sources(&db.admin, mom).await?;
        let url = "http://127.0.0.1:9/embeddings";
        let settings = [
            ("MYCTX_LOCAL_EMBEDDING_URL", url),
            ("MYCTX_EMBEDDING_MODEL", "local"),
            ("MYCTX_EMBEDDING_DIMENSIONS", "3"),
            // Only the user that runs the server can read the token. `add` does not need it.
            ("MYCTX_EMBEDDING_TOKEN_FILE", "/missing/default"),
            ("MYCTX_EMBEDDING_PROFILES", "outside"),
            ("MYCTX_PROFILE_OUTSIDE_EMBEDDING_URL", url),
            ("MYCTX_PROFILE_OUTSIDE_EMBEDDING_MODEL", "outside"),
            ("MYCTX_PROFILE_OUTSIDE_EMBEDDING_DIMENSIONS", "3"),
            (
                "MYCTX_PROFILE_OUTSIDE_EMBEDDING_TOKEN_FILE",
                "/missing/outside",
            ),
        ];
        ["default", "outside"].into_iter().try_for_each(|name| {
            cli_with(db, &settings, &["embeddings", "models", "add", name], None).map(drop)
        })?;
        let all_failed = Some("2 embedding provider(s) failed the check");
        let checked = cli_with(db, &settings, &["embeddings", "check"], all_failed)?;
        ["default", "outside"].into_iter().for_each(|name| {
            let failed = format!("{name} FAILED failed to read the file with the embedding token");
            assert!(checked.contains(&failed), "{checked}");
        });
        assert!(!checked.contains("/missing/"), "{checked}");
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
