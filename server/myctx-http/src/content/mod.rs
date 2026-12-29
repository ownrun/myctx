mod agents;
mod approvals;
mod document;
mod dto;
mod files;
mod mutations;
mod parsing;
mod read;
mod sharing;
mod trash;
mod upload;

use std::sync::Arc;

use axum::routing::get;
use myctx_access::sharing::RecordName;
use myctx_records::files::FileRow;
use myctx_types::FileStorageKind;

pub(crate) use self::document::reload_first;
use self::dto::{ContentFileView, RecordRef};
pub use self::dto::{document_circle_view, document_member_view};
pub(crate) use self::mutations::{changed_records, records_to_change};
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
        .merge(sharing::router())
        .merge(trash::router())
}

/// Pages that handle a missing sign-in themselves instead of answering `401`.
pub fn public_routes() -> ConsoleRouter {
    ConsoleRouter::new().route("/f/{id}", get(files::open_file))
}

pub fn transfers(state: &Arc<ConsoleState>) -> ConsoleRouter {
    let timeout = state.config.server.file_request_timeout;
    limited(protected(files::router(), state), 16, timeout).merge(upload::router(state, timeout))
}

/// `None` for a file that the reader can only find.
fn file_view(f: FileRow) -> Option<ContentFileView> {
    let contents = f.contents?;
    let downloadable = contents.storage() == FileStorageKind::Blob;
    Some(ContentFileView {
        id: f.id,
        version_id: contents.version_id,
        version: contents.version,
        revision: f.revision,
        sensitive: f.sensitive,
        my_access: f.my_access,
        filename: f.filename,
        size_bytes: contents.size_bytes(),
        downloadable,
        preview_kind: classify_preview_kind(downloadable, &contents.mime_type),
        description: contents.description,
        mime_type: contents.mime_type,
        external_uri: contents.external_uri,
        created_at: contents.created_at,
    })
}

pub fn record_ref(record: RecordName) -> RecordRef {
    RecordRef {
        id: record.id,
        title: record.title,
        sensitive: record.sensitive,
    }
}
