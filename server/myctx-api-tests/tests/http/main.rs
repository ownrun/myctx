mod quotas;
mod rename;
mod stateless;

use anyhow::Result;
use myctx_api_tests::fixtures::{with_configured_server, with_server};

#[tokio::test]
async fn rename_preserves_sessions_acls_and_sources() -> Result<()> {
    with_server("user_rename", rename::user_rename).await
}

#[tokio::test]
async fn quotas() -> Result<()> {
    with_configured_server("quotas", quotas::CONFIG, Default::default(), quotas::run).await
}

#[tokio::test]
async fn stateless_workflows() -> Result<()> {
    with_server("stateless_workflows", stateless::run).await
}
