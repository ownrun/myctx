//! The functions behind the commands of the owner, with a database and file stores.
mod embedding_models;
mod encrypted_local_store;
mod local_files;
mod missing_files;
mod s3_stores;
mod users_and_ownership;

use anyhow::Result;
use myctx_test_server::fixtures::{TestServer, with_fixture};

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn users_merge_and_ownership() -> Result<()> {
    with_fixture(
        "",
        Default::default(),
        None,
        users_and_ownership::users_and_ownership,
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
        s3_stores::s3_operations,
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
        encrypted_local_store::encrypted_store,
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
        local_files::local_gc,
    )
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn missing_contents_are_in_the_audit_log() -> Result<()> {
    with_fixture(
        "",
        Default::default(),
        Some(TestServer::mcp_router),
        missing_files::missing_contents,
    )
    .await
}
