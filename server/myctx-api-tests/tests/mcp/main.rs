mod circles_and_links;
mod console_circles_api;
mod core_flows;
mod email_and_archive;
mod sources_and_preview;

use anyhow::Result;
use myctx_api_tests::fixtures::with_server;

#[tokio::test]
async fn tools_and_sharing() -> Result<()> {
    with_server("tools_and_sharing", core_flows::run_all_flows).await
}
