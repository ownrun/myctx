//! Who is calling?
//!
//! Never knows: Records.

pub mod audit;
pub mod broker;
pub mod db;

pub use broker::{
    AUTH_TX_TTL, AuthPruneCounts, ConsoleSessionError, OAuthState, OidcDiscoveryDoc,
    OidcProbeSummary, SignInStart, WebSessionUser, compute_pkce_s256, decode_identity_id,
    encode_identity_id, generate_random_token, probe_oidc_discovery_and_jwks,
    probe_oidc_provider_discovery_and_jwks,
};

#[cfg(test)]
mod tests;
