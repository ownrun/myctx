//! Turns the settings into the options of the services that only the server uses.
//!
//! What the commands of the owner need too is in `myctx-config`.

use myctx_config::{Config, ServerConfig};
use tokio::sync::Semaphore;

mod files;
mod http;
mod mcp;
mod oauth;
mod pools;
mod sync;

/// Startup and doctor must agree before the server opens the database or the stores.
pub(crate) fn check_runtime_settings(config: &Config) -> anyhow::Result<()> {
    config.verify_runtime_prereqs()?;

    // Both the transfer slots and Tower's MCP limit use a Tokio semaphore.
    let max = Semaphore::MAX_PERMITS;
    let requests = config.server.mcp_max_concurrent.into_inner();
    let transfers = config.files.max_concurrent_transfers.into_inner();
    [
        ("server.mcp_max_concurrent", requests),
        ("files.max_concurrent_transfers", transfers),
    ]
    .into_iter()
    .try_for_each(|(setting, entered)| {
        if entered > max {
            anyhow::bail!("{setting} must be at most {max}, not {entered}");
        }
        Ok(())
    })
}

/// HTTP discovery and OAuth access tokens must name the same resource.
fn mcp_resource_uri(server: &ServerConfig) -> String {
    format!("{}/mcp", server.public_base_url_trimmed())
}

/// The crates that get them take plain texts.
pub(crate) fn texts<T: AsRef<str>>(list: &[T]) -> Vec<String> {
    list.iter().map(|entry| entry.as_ref().to_owned()).collect()
}

pub use self::files::file_options;
pub use self::http::http_options;
pub(crate) use self::mcp::{mcp_options, rmcp_allowed_origins};
pub use self::oauth::oauth_options;
pub use self::pools::pool_options;
pub use self::sync::sync_options;
