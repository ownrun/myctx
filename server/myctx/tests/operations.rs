//! Administrative commands against a live database and storage backends.
mod ops;

use anyhow::Result;
use myctx_test_support::fixtures::{TestServer, with_fixture};

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn users_merge_and_ownership() -> Result<()> {
    with_fixture(
        "",
        Default::default(),
        None,
        ops::admin::users_and_ownership,
    )
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn another_secrets_key_is_refused() -> Result<()> {
    with_fixture(
        "",
        Default::default(),
        Some(TestServer::mcp_router),
        ops::encryption::another_key_is_refused,
    )
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn s3_operations() -> Result<()> {
    with_fixture(
        "",
        Default::default(),
        Some(TestServer::mcp_router),
        ops::s3::s3_operations,
    )
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn encrypted_store_recovery() -> Result<()> {
    Box::pin(with_fixture(
        "",
        Default::default(),
        None,
        ops::local_encrypted::encrypted_store,
    ))
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn local_gc_preserves_active_and_archived_files() -> Result<()> {
    with_fixture(
        "",
        Default::default(),
        Some(TestServer::mcp_router),
        ops::gc::local_gc,
    )
    .await
}
