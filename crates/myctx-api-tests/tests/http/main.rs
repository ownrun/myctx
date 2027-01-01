mod discovery;
mod quotas;
mod rename;
mod settings;
mod stateless;

use anyhow::Result;
use myctx_api_tests::{with_configured_server, with_server};
use myctx_test_server::fixtures::with_fixture;

#[tokio::test]
async fn rename_preserves_sessions_acls_and_connected_accounts() -> Result<()> {
    with_server(rename::user_rename).await
}

#[tokio::test]
async fn quotas() -> Result<()> {
    with_configured_server(quotas::CONFIG, Default::default(), quotas::run).await
}

#[tokio::test]
async fn routes_use_the_settings() -> Result<()> {
    with_fixture("", Default::default(), Some(settings::app), settings::run).await
}
