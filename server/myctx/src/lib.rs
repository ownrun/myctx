pub use myctx_core::{audit, config, db, error, types, validated};
pub use myctx_files as files;
pub use myctx_http as http;
pub use myctx_mcp as mcp;
pub use myctx_oauth as oauth;
pub use myctx_sources as sources;
pub use myctx_store as store;

pub mod admin_cli;
pub mod blobs_cli;
pub mod doctor;
pub mod pdf;
pub mod server;

pub use admin_cli::*;

#[cfg(test)]
fn install_test_tls_provider() {
    #[expect(deprecated, reason = "Use the same TLS provider as the CLI")]
    let _ = rustls::crypto::ring::default_provider().install_default();
}
