//! Turns the settings into the options of the services that only the server uses.
//!
//! What the commands of the owner need too is in `myctx-options`.

mod mcp;

pub use self::mcp::mcp_options;
