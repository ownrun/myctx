use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use myctx_console_api::endpoints;
use myctx_console_api::records::AttachedRecordView;
use myctx_database::ServiceError;
use myctx_database::access::readers::who_reads_versions;
use myctx_database::records::documents::history;
use myctx_database::records::files::own_attached;

use crate::ConsoleState;
use crate::access::views::record_ref;
use crate::error::hide_reason;
use crate::http::{ApiResult, api_json, no_cache_json, parse_document_id};
use crate::http::{ConsoleRouter, EndpointRouter as _};
use crate::records::views::history_view;
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .on(endpoints::LIST_VERSIONS, get_api_content_document_versions)
        .on(endpoints::LIST_ATTACHED, get_attached)
}

async fn get_api_content_document_versions(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let caller = session.caller();

    let found = match hide_reason(history::list(&state.database, &caller, document_id).await)? {
        Some(history) => {
            hide_reason(who_reads_versions(&state.database, &caller, document_id).await)?
                .map(|readers| (history, readers))
        }
        None => None,
    };
    let Some((history, readers)) = found else {
        return Err(ServiceError::NotFound("Document not found.".into()).into());
    };
    Ok(api_json(StatusCode::OK, &history_view(history, readers)))
}

async fn get_attached(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let id = parse_document_id(&raw_id)?;
    let found = own_attached(&state.database, &session.caller(), id).await?;
    Ok(no_cache_json(
        &found
            .into_iter()
            .map(|found| AttachedRecordView {
                record: record_ref(found.record),
                revision: found.revision,
                archived: found.archived_at.is_some(),
                also_on: found.also_on,
                shared_with: found.shared_with,
            })
            .collect::<Vec<_>>(),
    ))
}
