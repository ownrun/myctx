//! Who is calling?
//!
//! Never knows: Records.
//!
//! A person signs in at an OpenID Connect provider and then has a session in the browser. An assistant sends an access
//! token with each request. Both become a [`Caller`](myctx_database::Caller), which says whose rights apply. The database
//! keeps the hash of a session token and never the token.
//!
//! It asks the provider over the network through `myctx-oidc`, and reads and writes sessions through `myctx-database`. It
//! logs why a sign-in, a token or a logout was refused, because the person or the assistant hears only that it was.

mod broker;
pub mod options;
mod tokens;

pub use broker::{
    AUTH_TX_TTL, AccessTokenVerifyError, AuthPruneCounts, Backchannel, CallbackError,
    CallbackQuery, CallbackRedirectError, ConsoleSessionError, InviteError, LogoutError,
    OAuthState, PendingInvite, SessionToEnd, SignIn, SignInStart, StartError, UnlinkError,
    WebSessionUser, complete_callback, encode_identity_id, verify_access_token,
};
pub use tokens::{AuthTxToken, CsrfToken, InviteToken, SessionToken};
