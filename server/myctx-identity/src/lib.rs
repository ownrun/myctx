//! Who is calling?
//!
//! Never knows: Records.
//!
//! A person signs in at an OpenID Connect provider and then has a session in the browser. An assistant sends an access
//! token with each request. Both become a [`Caller`](myctx_caller::Caller), which says whose rights apply. The database
//! keeps the hash of a session token and never the token.

pub mod audit;
pub mod broker;
pub mod db;
pub mod options;

pub use broker::{
    AUTH_TX_TTL, AuthPruneCounts, AuthTxToken, ConsoleSessionError, CsrfSecret, CsrfToken,
    OAuthState, OidcDiscoveryDoc, OidcProbeSummary, SessionToken, SignInStart, WebSessionUser,
    compute_pkce_s256, decode_identity_id, encode_identity_id, generate_random_token,
    probe_oidc_provider_discovery_and_jwks,
};
use myctx_db::db::DbPools;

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
