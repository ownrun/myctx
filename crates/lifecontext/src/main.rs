use anyhow::Result;

#[tokio::main]
async fn main() -> Result<()> {
    lifecontext::run_cli().await
}
