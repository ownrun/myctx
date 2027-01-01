//! Who is calling?
//!
//! Never knows: Records.
//!
//! A person signs in at an OpenID Connect provider and then has a session in the browser. An assistant sends an access
//! token with each request. Both become a [`Caller`](myctx_caller::Caller), which says whose rights apply. The database
//! keeps the hash of a session token and never the token.

pub mod broker;
pub mod options;
mod tokens;

pub use broker::{
    AUTH_TX_TTL, AuthPruneCounts, ConsoleSessionError, OAuthState, OidcDiscoveryDoc,
    OidcProbeSummary, SessionToEnd, SignInStart, WebSessionUser, decode_identity_id,
    encode_identity_id, probe_oidc_provider_discovery_and_jwks,
};
pub use tokens::{AuthTxToken, CsrfToken, InviteToken, SessionToken};
