mod multipart;
mod s3;
mod shared;

use anyhow::Result;
use myctx_api_tests::with_server;

#[tokio::test]
async fn s3_files() -> Result<()> {
    with_server(s3::s3_files).await
}

#[tokio::test]
async fn one_copy_serves_everyone() -> Result<()> {
    with_server(shared::one_copy_serves_everyone).await
}
