//! `myctx embeddings models status` prints how much of what a model may have has vectors, and `check` tries each
//! provider.
use std::fs;
use std::os::unix::fs::PermissionsExt as _;

use anyhow::{Context as _, Result};
use myctx_test_basics::TestTempDir;
use myctx_test_database::isolated;
use myctx_test_server::fixtures::{
    add_embedding_sources, add_vectors_without_the_last_letter, complete_vectors,
};

use super::cli::cli_with;

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn models_come_from_the_config_and_status_counts_their_pieces() -> Result<()> {
    isolated(async |db| {
        db.prepare().await?;
        let mom = db.create_user("mom").await?;
        add_embedding_sources(&db.admin, mom).await?;
        // Only `[embeddings]` is read, so the other tables can be missing.
        let config = r#"
[embeddings.profiles.default]
provider = "compatible"
url = "http://127.0.0.1:9/embeddings"
trusted_local = true
model = "local"
dimensions = 3
token = "DEMO-token"

[embeddings.profiles.outside]
provider = "compatible"
url = "http://127.0.0.1:9/embeddings"
model = "outside"
dimensions = 3
"#;
        let settings = [("MYCTX_CONFIG_TOML", config)];
        ["default", "outside"].into_iter().try_for_each(|name| {
            cli_with(db, &settings, &["embeddings", "models", "add", name], None).map(drop)
        })?;
        let all_failed = Some("2 embedding provider(s) failed the check");
        let checked = cli_with(db, &settings, &["embeddings", "check"], all_failed)?;
        ["default FAILED", "outside FAILED"]
            .into_iter()
            .for_each(|failed| assert!(checked.contains(failed), "{checked}"));
        assert!(!checked.contains("DEMO"), "{checked}");
        let old = [("MYCTX_EMBEDDING_TOKEN_FILE", "/token")];
        let moved = Some("MYCTX_EMBEDDING_TOKEN_FILE is no longer read");
        cli_with(db, &old, &["embeddings", "check"], moved)?;
        let dir = TestTempDir::new("ops-embeddings")?;
        let path = dir.join("config.toml");
        let from_file = [("MYCTX_CONFIG", path.to_str().context("path")?)];
        let missing = Some("put its text into MYCTX_CONFIG_TOML");
        cli_with(db, &from_file, &["embeddings", "check"], missing)?;
        fs::write(&path, config)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        let refused = Some("everybody on this machine can use the file");
        cli_with(db, &from_file, &["embeddings", "check"], refused)?;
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
