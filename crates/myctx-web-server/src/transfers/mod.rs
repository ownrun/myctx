mod download;
mod files;
mod form;
pub mod links;
mod parts;
pub mod preview;
mod upload;
mod views;

use std::sync::Arc;

use axum::routing::get;

use crate::ConsoleState;
use crate::http::{ConsoleRouter, limited};
use crate::session::protected;

/// Pages that handle a missing sign-in themselves instead of answering `401`.
pub fn public_routes() -> ConsoleRouter {
    ConsoleRouter::new().route("/f/{id}", get(files::open_file))
}

pub fn router(state: &Arc<ConsoleState>) -> ConsoleRouter {
    let timeout = state.options.file_request_timeout;
    limited(protected(files::router(), state), 16, timeout).merge(upload::router(state, timeout))
}

fn is_body_limit(err: &(dyn std::error::Error + 'static)) -> bool {
    std::iter::successors(Some(err), |cause| cause.source())
        .any(|cause| cause.is::<http_body_util::LengthLimitError>())
}
