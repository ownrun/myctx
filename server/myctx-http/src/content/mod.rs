mod document;
mod dto;
mod files;
mod mutations;
mod parsing;
mod read;
mod upload;

use std::sync::Arc;
use std::time::Duration;

use axum::routing::get;
use myctx_core::format_ts;
use myctx_store::RawFileRow;

use self::dto::ContentFileView;
pub use self::dto::{document_circle_view, document_member_view};
use self::parsing::{classify_file_for_ui, classify_preview_kind};
use crate::ConsoleState;
use crate::http::{ConsoleRouter, limited};
use crate::session::protected;

pub fn router(body_limit: usize) -> ConsoleRouter {
    document::router(body_limit)
        .merge(read::router())
        .merge(mutations::router())
}

/// Pages that handle a missing sign-in themselves instead of answering `401`.
pub fn public_routes() -> ConsoleRouter {
    ConsoleRouter::new().route("/f/{id}", get(files::open_file))
}

pub fn transfers(state: &Arc<ConsoleState>) -> ConsoleRouter {
    let timeout = Duration::from_secs(state.config.server.file_request_timeout_secs);
    limited(protected(files::router(), state), 16, timeout).merge(upload::router(state, timeout))
}

fn file_view(f: RawFileRow, size_bytes: Option<u64>) -> ContentFileView {
    let (downloadable, _, public_uri) = classify_file_for_ui(f.has_data, f.external_uri.as_deref());
    let preview_kind = classify_preview_kind(downloadable, &f.mime_type).map(str::to_owned);
    ContentFileView {
        revision: f.revision,
        is_secret: f.is_secret,
        id: f.id,
        filename: f.filename,
        description: f.description,
        mime_type: f.mime_type,
        external_uri: public_uri,
        size_bytes,
        downloadable,
        preview_kind,
        created_at: format_ts(f.created_at),
    }
}
