//! Turns the settings into the options of the services that only the server uses.
//!
//! What the commands of the owner need too is in `myctx-config`.

use myctx_config::ServerConfig;

mod files;
mod http;
mod mcp;
mod oauth;
mod pools;
mod sync;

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
