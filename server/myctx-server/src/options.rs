//! Turns the settings into the options of the services that only the server uses.
//!
//! What the commands of the owner need too is in `myctx-config`.

mod files;
mod http;
mod mcp;
mod oauth;
mod pools;
mod sync;

pub use self::files::file_options;
pub(crate) use self::http::http_options;
pub(crate) use self::mcp::mcp_options;
pub use self::oauth::oauth_options;
pub use self::pools::pool_options;
pub use self::sync::sync_options;
