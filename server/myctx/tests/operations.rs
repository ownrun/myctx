//! Administrative commands against a live database and storage backends.
mod ops;

use anyhow::Result;
use myctx_api_tests::fixtures::with_server;

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn users_merge_and_ownership() -> Result<()> {
    with_server("users_merge_and_ownership", ops::admin::users_and_ownership).await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn s3_operations() -> Result<()> {
    with_server("s3_operations", ops::s3::s3_operations).await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn encrypted_store_recovery() -> Result<()> {
    Box::pin(with_server(
        "encrypted_store_recovery",
        ops::local_encrypted::encrypted_store,
    ))
    .await
}
