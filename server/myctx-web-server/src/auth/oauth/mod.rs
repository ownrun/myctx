pub mod answers;
pub mod bearer;
mod callback;
mod invites;
mod logout;

use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use myctx_identity::OAuthState;

use crate::auth::oauth::bearer::protected_resource_metadata;
use crate::auth::oauth::callback::oauth_callback;
use crate::auth::oauth::invites::{invite_accept, invite_get};
use crate::auth::oauth::logout::backchannel_logout;
use crate::options::HttpOptions;

#[cfg(test)]
mod tests;

const MAX_INVITE_BODY_BYTES: usize = 4 * 1024;
const MAX_BCL_BODY_BYTES: usize = 16 * 1024;

/// What the routes of sign-in and the check of tokens share.
#[derive(Clone)]
pub struct SignInState {
    pub options: Arc<HttpOptions>,
    pub oauth: Arc<OAuthState>,
}

/// Build the Axum router serving RFC 9728 Protected Resource Metadata, OIDC RP `/oauth/callback`,
/// and OIDC Back-Channel Logout `POST /oauth/backchannel-logout/{provider_id}`.
/// Built-in OAuth AS routes (`/.well-known/oauth-authorization-server`, `/oauth/authorize`,
/// `/oauth/consent`, `/oauth/token`, `/oauth/revoke`, `/oauth/register`) are permanently absent.
pub fn router(state: SignInState) -> Router {
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(protected_resource_metadata),
        )
        .route("/oauth/callback", get(oauth_callback))
        .route(
            "/oauth/backchannel-logout/{provider_id}",
            post(backchannel_logout).layer(DefaultBodyLimit::max(MAX_BCL_BODY_BYTES)),
        )
        .with_state(state)
}

/// Build the Axum router serving double-CSRF-protected `/invite/{token}` and `POST /invite/accept`.
pub fn invite_router(state: SignInState) -> Router {
    Router::new()
        .route("/invite/{token}", get(invite_get))
        .route(
            "/invite/accept",
            post(invite_accept).layer(DefaultBodyLimit::max(MAX_INVITE_BODY_BYTES)),
        )
        .with_state(state)
}
