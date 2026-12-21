pub mod audit;
pub mod db;
pub mod error;
pub mod types;

pub use myctx_config as config;
pub use myctx_types::validated;

/// Install a process default before constructing a reqwest client with rustls-no-provider.
/// Respect any provider installed by the host, including concurrent initialization.
pub fn install_tls_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        #[expect(
            deprecated,
            reason = "Use the same ring provider as SQLx until the TLS backends migrate together"
        )]
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
}
