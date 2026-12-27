mod agents;
mod approvals;
mod document;
mod dto;
mod files;
mod mutations;
mod parsing;
mod read;
mod upload;

use std::sync::Arc;

use axum::routing::get;
use myctx_store::files::RawFileRow;
use myctx_types::FileStorageKind;

use self::dto::ContentFileView;
pub use self::dto::{document_circle_view, document_member_view};
use self::parsing::classify_preview_kind;
use crate::ConsoleState;
use crate::http::{ConsoleRouter, limited};
use crate::session::protected;

pub fn router(body_limit: usize) -> ConsoleRouter {
    document::router(body_limit)
        .merge(read::router())
        .merge(mutations::router())
        .merge(agents::router())
        .merge(approvals::router())
}

/// Pages that handle a missing sign-in themselves instead of answering `401`.
pub fn public_routes() -> ConsoleRouter {
    ConsoleRouter::new().route("/f/{id}", get(files::open_file))
}

pub fn transfers(state: &Arc<ConsoleState>) -> ConsoleRouter {
    let timeout = state.config.server.file_request_timeout;
    limited(protected(files::router(), state), 16, timeout).merge(upload::router(state, timeout))
}

fn file_view(f: RawFileRow) -> ContentFileView {
    let downloadable = f.storage() == FileStorageKind::Blob;
    let size_bytes = f.size_bytes();
    let preview_kind = classify_preview_kind(downloadable, &f.mime_type);
    ContentFileView {
        revision: f.revision,
        is_secret: f.is_secret,
        id: f.id,
        filename: f.filename,
        description: f.description,
        mime_type: f.mime_type,
        external_uri: f.external_uri,
        size_bytes,
        downloadable,
        preview_kind,
        created_at: f.created_at,
    }
}
