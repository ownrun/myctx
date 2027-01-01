use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_config::Config;

/// Ask the server on this machine whether it runs.
pub async fn healthcheck(addr: Option<SocketAddr>) -> Result<()> {
    let target = match addr {
        Some(a) => a,
        None => Config::configured_bind_addr().context(
            "cannot read from the settings where the server listens; name it with --addr",
        )?,
    };

    let url = format!("http://{target}/healthz");
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()
        .context("failed to construct healthcheck HTTP client")?;
    let resp = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("healthcheck request to {url} failed"))?;

    if !resp.status().is_success() {
        anyhow::bail!("healthcheck returned HTTP {}", resp.status());
    }
    Ok(())
}
