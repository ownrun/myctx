mod assets;
mod auth;
mod sources;
#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;

use crate::http::limited;
use crate::session::protected;
use crate::{ConsoleState, circles, content};

/// Compose the console with a separate concurrency budget for each class of work.
pub fn router(state: Arc<ConsoleState>) -> Router {
    let timeout = Duration::from_secs(30);
    let public = assets::router()
        .merge(auth::public_routes())
        .merge(content::public_routes())
        .layer(DefaultBodyLimit::max(16 * 1024));
    let api = auth::router()
        .merge(circles::router())
        .merge(content::router(
            state.config.server.mcp_max_request_body_bytes,
        ));
    let api = protected(api, &state).layer(DefaultBodyLimit::max(64 * 1024));

    limited(public, 16, timeout)
        .merge(limited(api, 16, timeout))
        .merge(sources::router(&state))
        .merge(content::transfers(&state))
        .with_state(state)
}
