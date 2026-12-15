pub use lifecontext_console as console;
pub use lifecontext_core::{audit, config, db, error, types, validated};
pub use lifecontext_files as files;
pub use lifecontext_mcp as mcp;
pub use lifecontext_oauth as oauth;
pub use lifecontext_store as store;

pub mod sources {
    pub use lifecontext_console::{SourcesState, content, router, routes};
    pub use lifecontext_sources::*;
}

pub mod admin_cli;
pub mod blobs_cli;
pub mod doctor;
pub mod server;

pub use admin_cli::*;
