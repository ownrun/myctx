pub use lifecontext_console as console;
pub use lifecontext_core::{audit, config, db, error, types, validated};
pub use lifecontext_files as files;
pub use lifecontext_oauth as oauth;

pub mod sources {
    pub use lifecontext_console::{SourcesState, content, router, routes};
    pub use lifecontext_sources::*;
}

pub mod doctor;
pub mod mcp;
pub mod server;
