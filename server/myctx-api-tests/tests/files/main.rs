mod multipart;
mod s3;

use anyhow::Result;
use myctx_api_tests::with_server;

#[tokio::test]
async fn s3_files() -> Result<()> {
    with_server(s3::s3_files).await
}
