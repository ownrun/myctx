mod multipart;
mod s3;

use anyhow::Result;
use myctx_api_tests::fixtures::with_server;

#[tokio::test]
async fn s3_files() -> Result<()> {
    with_server("s3_files", s3::s3_files).await
}

#[tokio::test]
async fn multipart_uploads() -> Result<()> {
    with_server("multipart_uploads", multipart::multipart_uploads).await
}
