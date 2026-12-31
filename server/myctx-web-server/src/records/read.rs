use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use myctx_caller::ServiceError;
use myctx_console_api::endpoints;
use myctx_console_api::records::AttachedRecordView;
use myctx_database::access::readers::who_reads_versions;
use myctx_database::records::documents::history;
use myctx_database::records::files::own_attached;

use super::views::history_view;
use crate::ConsoleState;
use crate::access::views::record_ref;
use crate::http::{ApiErr, ApiResult, api_error, api_json, no_cache_json, parse_document_id};
use crate::http::{ConsoleRouter, EndpointRouter as _};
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

    let found = match history::list(&state.database, &caller, document_id).await {
        Ok(Some(history)) => who_reads_versions(&state.database, &caller, document_id)
            .await?
            .map(|readers| (history, readers)),
        Ok(None) | Err(ServiceError::Tool { .. }) => None,
        Err(err) => return Err(ApiErr::from(err)),
    };
    let Some((history, readers)) = found else {
        let answer = api_error(StatusCode::NOT_FOUND, "Document not found.");
        return Err(ApiErr::from(answer));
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
