//! Who is calling?
//!
//! Never knows: Records.

pub mod audit;
pub mod broker;
pub mod db;
pub mod options;

pub use broker::{
    AUTH_TX_TTL, AuthPruneCounts, ConsoleSessionError, OAuthState, OidcDiscoveryDoc,
    OidcProbeSummary, SignInStart, WebSessionUser, compute_pkce_s256, decode_identity_id,
    encode_identity_id, generate_random_token, probe_oidc_provider_discovery_and_jwks,
};
use myctx_core::db::DbPools;

/// What people see of their own sign-ins: accounts, sessions and the log. It cannot sign anybody in or out.
///
/// Routes and tools hold it and cannot reach the database in it. So they can only call the functions that take it.
#[derive(Clone)]
pub struct SignIns {
    pools: DbPools,
}

impl SignIns {
    pub fn new(pools: DbPools) -> Self {
        Self { pools }
    }
}

#[cfg(test)]
mod tests;
