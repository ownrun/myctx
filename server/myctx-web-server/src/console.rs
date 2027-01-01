//! The console: its files and `/api/*`, for people who sign in.

#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;

use crate::http::limited;
use crate::session::protected;
use crate::{ConsoleState, access, assets, auth, connected_accounts, records, search, transfers};

/// Compose the console with a separate concurrency budget for each class of work.
pub fn router(state: Arc<ConsoleState>) -> Router {
    let timeout = Duration::from_secs(30);
    let public = assets::router()
        .merge(auth::public_routes())
        .merge(transfers::public_routes())
        .layer(DefaultBodyLimit::max(16 * 1024));
    let api = auth::router()
        .merge(access::router())
        .merge(search::router())
        .merge(records::router(state.options.max_save_request_bytes));
    let api = protected(api, &state).layer(DefaultBodyLimit::max(64 * 1024));

    limited(public, 16, timeout)
        .merge(limited(api, 16, timeout))
        .merge(connected_accounts::router(&state))
        .merge(transfers::router(&state))
        .layer(assets::console_version())
        .with_state(state)
}
