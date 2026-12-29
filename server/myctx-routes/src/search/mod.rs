pub mod parsing;
mod views;

use std::sync::Arc;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use myctx_caller::ServiceError;
use myctx_console_api::content::{
    ContentDocumentSummary, ContentDocumentsResponse, FileListEntry, FilesQuery, FilesResponse,
    OverviewQuery, PrefixesQuery, PrefixesResponse, SharedRecordsQuery, SharedRecordsResponse,
    SnippetSegment,
};
use myctx_console_api::endpoints;
use myctx_oauth::WebSessionUser;
use myctx_search::documents::catalog::ListingParams;
use myctx_search::documents::{DocumentListRow, catalog, relations};
use myctx_search::files::{FileFilter, FileSearch, browse_files};
use myctx_search::shared::shared_with;
use myctx_types::{AclRole, SpaceName};

use self::parsing::{
    DEFAULT_PAGE_SIZE, MAX_DOCUMENTS_OFFSET, MAX_DOCUMENTS_PAGE_SIZE, RawDocumentsQuery,
    clean_browse_snippet, parse_documents_params, parse_search_params, parse_tags_filter,
    strip_bold,
};
use self::views::{overview_view, prefix_summary, relations_view, tag_summary};
use crate::ConsoleState;
use crate::access::views::record_ref;
use crate::http::{
    ApiErr, ApiResult, api_error, api_json, bad_request, no_cache_json, parse_document_id,
    parse_query,
};
use crate::http::{ConsoleRouter, EndpointRouter as _};
use crate::records::views::file_view;
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .on(endpoints::GET_OVERVIEW, get_api_content_overview)
        .on(endpoints::LIST_FILES, get_api_content_files)
        .on(endpoints::LIST_PREFIXES, get_prefixes)
        .on(endpoints::LIST_DOCUMENTS, get_api_content_documents)
        .on(endpoints::SEARCH_RECORDS, search_records)
        .on(
            endpoints::LIST_RELATIONS,
            get_api_content_document_relations,
        )
        .on(endpoints::LIST_SHARED_RECORDS, get_shared_records)
}

async fn get_api_content_overview(
    State(state): State<Arc<ConsoleState>>,
    query: Result<Query<OverviewQuery>, QueryRejection>,
    Session(session): Session,
) -> ApiResult {
    let query = parse_query(query)?;
    let space_filter = query.space.map(SpaceName::into_inner);
    let prefix_filter = query.prefix;
    let tags_filter = parse_tags_filter(query.tags.as_deref(), None).map_err(bad_request)?;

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

pub(super) fn document_list_row_to_summary(
    row: DocumentListRow,
    is_search: bool,
    file_count: i64,
) -> ContentDocumentSummary {
    let segments = row.snippet.unwrap_or_default();
    let (snippet, snippet_segments) = if is_search {
        let segments = strip_bold(segments);
        let plain = plain_text(&segments);
        (plain, (!segments.is_empty()).then_some(segments))
    } else {
        (clean_browse_snippet(&plain_text(&segments)), None)
    };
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
        file_count,
        sensitive: row.sensitive,
        my_access: row.my_access.unwrap_or(AclRole::Read),
        score: row.score,
        match_type: row.match_type,
        page: row.page,
        excerpt: row.excerpt,
    }
}

async fn get_api_content_documents(
    State(state): State<Arc<ConsoleState>>,
    query: Result<Query<RawDocumentsQuery>, QueryRejection>,
    Session(session): Session,
) -> ApiResult {
    let query = parse_query(query)?;
    let params = parse_documents_params(&query).map_err(bad_request)?;
    Box::pin(list_records(&state, &session, params)).await
}

/// Search documents and files by words and by meaning, as `search_records` does for assistants.
async fn search_records(
    State(state): State<Arc<ConsoleState>>,
    query: Result<Query<RawDocumentsQuery>, QueryRejection>,
    Session(session): Session,
) -> ApiResult {
    let query = parse_query(query)?;
    let params = parse_search_params(&query).map_err(bad_request)?;
    Box::pin(list_records(&state, &session, params)).await
}

async fn list_records(
    state: &ConsoleState,
    session: &WebSessionUser,
    params: ListingParams,
) -> ApiResult {
    let caller = session.caller();

    let next_offset = params.offset.saturating_add(params.limit);
    let page = catalog::list(&state.search, &caller, params).await?;
    let documents = page
        .rows
        .into_iter()
        .map(|row| {
            let files = page.file_counts.get(&row.id).copied().unwrap_or(0);
            document_list_row_to_summary(row, page.mode == catalog::ListingMode::Search, files)
        })
        .collect();
    let has_more = page.has_more && next_offset <= MAX_DOCUMENTS_OFFSET;
    let related_tags = page.related_tags.into_iter().map(tag_summary).collect();
    Ok(api_json(
        StatusCode::OK,
        &ContentDocumentsResponse {
            mode: page.mode,
            sort: page.sort,
            documents,
            related_tags,
            has_more,
            next_offset: has_more.then_some(next_offset),
        },
    ))
}

async fn get_api_content_files(
    State(state): State<Arc<ConsoleState>>,
    query: Result<Query<FilesQuery>, QueryRejection>,
    Session(session): Session,
) -> ApiResult {
    let query = parse_query(query)?;
    let limit = query.limit.unwrap_or(DEFAULT_PAGE_SIZE);
    let search = FileSearch::new(
        query.q,
        FileFilter {
            kind: query.kind,
            space: query.space.map(SpaceName::into_inner),
            prefix: query.prefix,
            attached: query.attached,
            document: query.document,
            sensitive: query.sensitive,
            archived: query.archived.unwrap_or(false),
        },
        query.before,
        limit,
    )
    .map_err(bad_request)?;
    let caller = session.caller();
    let page = browse_files(&state.search, &caller, search).await?;
    let next_cursor = page.next_cursor;
    let files = page
        .files
        .into_iter()
        .filter_map(|hit| {
            Some(FileListEntry {
                page: hit.page,
                excerpt: hit.excerpt,
                space: hit.file.space.clone(),
                prefix: hit.file.prefix.clone(),
                attached_to: hit
                    .file
                    .attached_to
                    .iter()
                    .cloned()
                    .map(record_ref)
                    .collect(),
                file: file_view(hit.file)?,
            })
        })
        .collect();
    Ok(api_json(
        StatusCode::OK,
        &FilesResponse { files, next_cursor },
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

async fn get_shared_records(
    State(state): State<Arc<ConsoleState>>,
    query: Result<Query<SharedRecordsQuery>, QueryRejection>,
    Session(session): Session,
) -> ApiResult {
    let query = parse_query(query)?;
    let limit = query
        .limit
        .unwrap_or(DEFAULT_PAGE_SIZE)
        .clamp(1, MAX_DOCUMENTS_PAGE_SIZE);
    let offset = query.offset.unwrap_or(0).clamp(0, MAX_DOCUMENTS_OFFSET);
    let (mut rows, files) = shared_with(
        &state.search,
        &session.caller(),
        query.with.as_ref(),
        limit + 1,
        offset,
    )
    .await?;
    let next_offset = (rows.len() as i64 > limit)
        .then_some(offset + limit)
        .filter(|next| *next <= MAX_DOCUMENTS_OFFSET);
    rows.truncate(limit as usize);
    Ok(no_cache_json(&SharedRecordsResponse {
        records: rows
            .into_iter()
            .map(|row| {
                let count = files.get(&row.id).copied().unwrap_or(0);
                document_list_row_to_summary(row, false, count)
            })
            .collect(),
        next_offset,
    }))
}
