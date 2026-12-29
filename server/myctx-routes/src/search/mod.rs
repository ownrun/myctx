mod parsing;
mod views;

use std::sync::Arc;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use myctx_caller::ServiceError;
use myctx_console_api::endpoints;
use myctx_console_api::search::{
    ContentDocumentSummary, OverviewQuery, PrefixesQuery, PrefixesResponse, RecordsQuery,
    RecordsResponse, SnippetSegment,
};
use myctx_search::documents::{DocumentListRow, catalog, relations};
use myctx_search::lists::list_with_tags;
use myctx_types::{AclRole, SpaceName};

use self::parsing::{clean_browse_snippet, list_query, parse_tags_filter, strip_bold};
use self::views::{overview_view, prefix_summary, relations_view, tag_summary};
use crate::ConsoleState;
use crate::http::{
    ApiErr, ApiResult, api_error, api_json, bad_request, parse_document_id, parse_query,
};
use crate::http::{ConsoleRouter, EndpointRouter as _};
use crate::records::views::{attached_to_view, file_view};
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .on(endpoints::GET_OVERVIEW, get_api_content_overview)
        .on(endpoints::LIST_PREFIXES, get_prefixes)
        .on(endpoints::LIST_RECORDS, get_records)
        .on(
            endpoints::LIST_RELATIONS,
            get_api_content_document_relations,
        )
}

async fn get_api_content_overview(
    State(state): State<Arc<ConsoleState>>,
    query: Result<Query<OverviewQuery>, QueryRejection>,
    Session(session): Session,
) -> ApiResult {
    let query = parse_query(query)?;
    let space_filter = query.space.map(SpaceName::into_inner);
    let prefix_filter = query.prefix;
    let tags_filter = parse_tags_filter(query.tags.as_deref()).map_err(bad_request)?;

    let caller = session.caller();

    let overview = catalog::overview(
        &state.search,
        &caller,
        space_filter,
        prefix_filter,
        tags_filter,
    )
    .await?;
    Ok(api_json(StatusCode::OK, &overview_view(overview)))
}

async fn get_prefixes(
    State(state): State<Arc<ConsoleState>>,
    query: Result<Query<PrefixesQuery>, QueryRejection>,
    Session(session): Session,
) -> ApiResult {
    let space = parse_query(query)?.space;
    let prefixes = catalog::load_prefixes(
        &state.search,
        &session.caller(),
        space.as_ref().map(SpaceName::as_str),
    )
    .await?;
    Ok(api_json(
        StatusCode::OK,
        &PrefixesResponse {
            prefixes: prefixes.into_iter().map(prefix_summary).collect(),
        },
    ))
}

fn plain_text(segments: &[SnippetSegment]) -> String {
    segments.iter().map(|s| s.text.as_str()).collect()
}

fn record_summary(mut row: DocumentListRow) -> ContentDocumentSummary {
    let segments = row.snippet.unwrap_or_default();
    // Only a search marks words.
    let (snippet, snippet_segments) = if row.match_type.is_some() {
        let segments = strip_bold(segments);
        let plain = plain_text(&segments);
        (plain, (!segments.is_empty()).then_some(segments))
    } else {
        (clean_browse_snippet(&plain_text(&segments)), None)
    };
    let attached_to = row
        .file
        .as_mut()
        .map(|file| std::mem::take(&mut file.attached_to))
        .unwrap_or_default();
    ContentDocumentSummary {
        id: row.id,
        kind: row.kind,
        space: row.space,
        prefix: row.prefix,
        title: row.title,
        snippet,
        snippet_segments,
        tags: row.tags,
        external_key: row.external_key,
        starts_on: row.starts_on,
        ends_on: row.ends_on,
        days_left: row.days_left,
        revision: row.revision,
        updated_at: row.updated_at,
        archived_at: row.archived_at,
        file_count: row.file_count,
        sensitive: row.sensitive,
        my_access: row.my_access.unwrap_or(AclRole::Read),
        score: row.score,
        match_type: row.match_type,
        page: row.page,
        excerpt: row.excerpt,
        file: row.file.and_then(file_view),
        attached_to: attached_to.into_iter().map(attached_to_view).collect(),
    }
}

/// The one list of documents and files, and the search in it, as `search_records` for assistants.
async fn get_records(
    State(state): State<Arc<ConsoleState>>,
    query: Result<Query<RecordsQuery>, QueryRejection>,
    Session(session): Session,
) -> ApiResult {
    let query = list_query(parse_query(query)?, session.username()).map_err(bad_request)?;
    let page = Box::pin(list_with_tags(&state.search, &session.caller(), query)).await?;
    Ok(api_json(
        StatusCode::OK,
        &RecordsResponse {
            records: page.rows.into_iter().map(record_summary).collect(),
            related_tags: page.related_tags.into_iter().map(tag_summary).collect(),
            next_cursor: page.next_cursor,
            narrow_search: page.narrow_search,
        },
    ))
}

async fn get_api_content_document_relations(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let caller = session.caller();
    let res = relations::load(&state.search, &caller, document_id).await;
    match res {
        Ok(Some(relations)) => Ok(api_json(StatusCode::OK, &relations_view(relations))),
        Ok(None) | Err(ServiceError::Tool { .. }) => Err(ApiErr::from(api_error(
            StatusCode::NOT_FOUND,
            "Document not found.",
        ))),
        Err(err) => Err(ApiErr::from(err)),
    }
}
