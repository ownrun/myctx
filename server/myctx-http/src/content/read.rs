use std::sync::Arc;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use myctx_core::error::AppError;
use myctx_core::format_ts;
use myctx_store::documents::{
    DocumentListRow, DocumentsVaultCounts, catalog, history, load_document_version_detail,
    relations,
};
use myctx_store::{
    FILE_HISTORY_PAGE_SIZE, FileSearch, access_level_str, browse_files, compute_body_pagination,
    format_opt_ts,
};
use uuid::Uuid;

use super::dto::{
    ContentDocumentSummary, ContentDocumentsResponse, ContentVersionDetailResponse, DocumentsQuery,
    FileListEntry, FileVersionsResponse, FilesQuery, FilesResponse, ListingMode, OverviewQuery,
    TagSummary, VersionDetailQuery,
};
use super::file_view;
use super::parsing::{
    DEFAULT_PAGE_SIZE, MAX_DOCUMENTS_OFFSET, clean_browse_snippet, normalize_opt_filter,
    parse_documents_params, parse_search_snippet, parse_tags_filter, parse_version_detail_params,
};
use crate::ConsoleState;
use crate::http::{
    ApiErr, ApiResult, ConsoleRouter, api_error, api_json, bad_request, parse_document_id,
    parse_query,
};
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .route("/api/content/files/{id}/versions", get(get_file_history))
        .route("/api/content/overview", get(get_api_content_overview))
        .route("/api/content/files", get(get_api_content_files))
        .route("/api/content/documents", get(get_api_content_documents))
        .route(
            "/api/content/documents/{id}/versions",
            get(get_api_content_document_versions),
        )
        .route(
            "/api/content/documents/{id}/versions/{version}",
            get(get_api_content_document_version),
        )
        .route(
            "/api/content/documents/{id}/relations",
            get(get_api_content_document_relations),
        )
}

async fn get_api_content_overview(
    State(state): State<Arc<ConsoleState>>,
    query: Result<Query<OverviewQuery>, QueryRejection>,
    Session(session): Session,
) -> ApiResult {
    let query = parse_query(query)?;
    let space_filter = normalize_opt_filter(query.space.as_deref());
    let tags_filter = parse_tags_filter(query.tags.as_deref(), None).map_err(bad_request)?;

    let tx_ctx = state.read_tx(session.user_id);

    let overview = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(catalog::overview(tx, space_filter, tags_filter))
        })
        .await?;
    Ok(api_json(StatusCode::OK, &overview))
}

fn document_list_row_to_summary(
    row: DocumentListRow,
    is_search: bool,
    counts: &DocumentsVaultCounts,
) -> ContentDocumentSummary {
    let raw_snippet = row.snippet.as_deref().unwrap_or_default();
    let (snippet, snippet_segments) = if is_search {
        let (plain, segments) = parse_search_snippet(raw_snippet);
        (plain, (!segments.is_empty()).then_some(segments))
    } else {
        (clean_browse_snippet(raw_snippet), None)
    };
    ContentDocumentSummary {
        id: row.id,
        space: row.space,
        title: row.title,
        snippet,
        snippet_segments,
        tags: row.tags,
        external_key: row.external_key,
        starts_on: format_opt_ts(row.starts_on),
        ends_on: format_opt_ts(row.ends_on),
        days_left: row.days_left,
        version: row.version,
        updated_at: format_ts(row.updated_at),
        archived_at: format_opt_ts(row.archived_at),
        file_count: counts.file_counts.get(&row.id).copied().unwrap_or(0),
        has_secret: counts.secret_ids.contains(&row.id),
        my_access: access_level_str(row.my_access_level).to_string(),
        score: row.score,
        match_type: row.match_type,
        matches: row.matches,
    }
}

async fn get_api_content_documents(
    State(state): State<Arc<ConsoleState>>,
    query: Result<Query<DocumentsQuery>, QueryRejection>,
    Session(session): Session,
) -> ApiResult {
    let query = parse_query(query)?;
    let params = parse_documents_params(&query).map_err(bad_request)?;
    let tx_ctx = state.read_tx(session.user_id);

    let next_offset = params.offset.saturating_add(params.limit);
    let page = catalog::list(&state.pools, &tx_ctx, &state.config, params).await?;
    let documents = page
        .rows
        .into_iter()
        .map(|row| {
            document_list_row_to_summary(
                row,
                page.mode == catalog::ListingMode::Search,
                &page.counts,
            )
        })
        .collect();
    let has_more = page.has_more && next_offset <= MAX_DOCUMENTS_OFFSET;
    let mode = match page.mode {
        catalog::ListingMode::Browse => ListingMode::Browse,
        catalog::ListingMode::Expiring => ListingMode::Expiring,
        catalog::ListingMode::Search => ListingMode::Search,
    };
    let related_tags = page
        .related_tags
        .into_iter()
        .map(|t| TagSummary {
            tag: t.tag,
            document_count: t.document_count,
        })
        .collect();
    Ok(api_json(
        StatusCode::OK,
        &ContentDocumentsResponse {
            mode,
            sort: page.sort.as_str().to_string(),
            documents,
            related_tags,
            has_more,
            next_offset: has_more.then_some(next_offset),
        },
    ))
}

#[derive(serde::Deserialize)]
struct FileHistoryQuery {
    before: Option<i32>,
}

async fn get_file_history(
    State(state): State<Arc<ConsoleState>>,
    Path(current): Path<Uuid>,
    Query(query): Query<FileHistoryQuery>,
    Session(session): Session,
) -> ApiResult {
    let ctx = state.read_tx(session.user_id);
    let mut rows = state
        .pools
        .with_user_tx(&ctx, move |tx| {
            Box::pin(myctx_store::file_history(tx, current, None, query.before))
        })
        .await?;
    let more = rows.len() > FILE_HISTORY_PAGE_SIZE;
    rows.truncate(FILE_HISTORY_PAGE_SIZE);
    let versions: Vec<_> = rows
        .into_iter()
        .map(|f| {
            let size = f
                .size_bytes
                .or(f.external_size_bytes)
                .and_then(|s| u64::try_from(s).ok());
            file_view(f, size)
        })
        .collect();
    Ok(crate::http::no_cache_json(&FileVersionsResponse {
        versions,
        more,
    }))
}

async fn get_api_content_files(
    State(state): State<Arc<ConsoleState>>,
    query: Result<Query<FilesQuery>, QueryRejection>,
    Session(session): Session,
) -> ApiResult {
    let query = parse_query(query)?;
    let limit = query.limit.unwrap_or(DEFAULT_PAGE_SIZE);
    let search = FileSearch::new(query.q, query.kind, query.space, query.before, limit)
        .map_err(bad_request)?;
    let tx_ctx = state.read_tx(session.user_id);
    let page = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| Box::pin(browse_files(tx, search)))
        .await?;
    let next_cursor = page.next_cursor;
    let files = page
        .files
        .into_iter()
        .map(|hit| {
            let f = hit.file;
            let size = f
                .size_bytes
                .or(f.external_size_bytes)
                .and_then(|s| u64::try_from(s).ok());
            FileListEntry {
                document_id: f.document_id,
                title: hit.title.unwrap_or_default(),
                space: hit.space,
                page: hit.page,
                excerpt: hit.excerpt,
                file: file_view(f, size),
            }
        })
        .collect();
    Ok(api_json(
        StatusCode::OK,
        &FilesResponse { files, next_cursor },
    ))
}

async fn get_api_content_document_versions(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let tx_ctx = state.read_tx(session.user_id);

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| Box::pin(history::list(tx, document_id)))
        .await;
    match res {
        Ok(Some(payload)) => Ok(api_json(StatusCode::OK, &payload)),
        Ok(None) | Err(AppError::Tool { .. }) => Err(ApiErr::from(api_error(
            StatusCode::NOT_FOUND,
            "Document not found.",
        ))),
        Err(err) => Err(ApiErr::from(err)),
    }
}

async fn get_api_content_document_version(
    State(state): State<Arc<ConsoleState>>,
    Path((raw_id, raw_version)): Path<(String, String)>,
    query: Result<Query<VersionDetailQuery>, QueryRejection>,
    Session(session): Session,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let version = raw_version
        .parse::<i32>()
        .ok()
        .filter(|&v| v >= 1)
        .ok_or_else(|| bad_request("Invalid version number."))?;
    let query = parse_query(query)?;
    let params = parse_version_detail_params(&query).map_err(bad_request)?;
    let tx_ctx = state.read_tx(session.user_id);

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(load_document_version_detail(
                tx,
                document_id,
                version,
                params.body_offset,
                params.max_body_chars,
            ))
        })
        .await;
    let ver = match res {
        Ok(Some(ver)) => ver,
        Ok(None) | Err(AppError::Tool { .. }) => {
            return Err(ApiErr::from(api_error(
                StatusCode::NOT_FOUND,
                "Version not found.",
            )));
        }
        Err(err) => return Err(ApiErr::from(err)),
    };
    let returned_chars = ver.body.chars().count();
    let (body_total_chars, body_offset, body_truncated, next_body_offset) =
        compute_body_pagination(params.body_offset, ver.body_total_chars, returned_chars);

    Ok(api_json(
        StatusCode::OK,
        &ContentVersionDetailResponse {
            document_id,
            version: ver.version,
            changed_at: format_ts(ver.changed_at),
            changed_by: ver.changed_by,
            actor_app: ver.actor_app,
            change_reason: ver.change_reason,
            changed_fields: ver.changed_fields,
            space: ver.space,
            title: ver.title,
            body: ver.body,
            body_total_chars,
            body_offset,
            body_truncated,
            next_body_offset,
            tags: ver.tags,
            starts_on: format_opt_ts(ver.starts_on),
            ends_on: format_opt_ts(ver.ends_on),
            archived_at: format_opt_ts(ver.archived_at),
        },
    ))
}

async fn get_api_content_document_relations(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let document_id = parse_document_id(&raw_id)?;
    let tx_ctx = state.read_tx(session.user_id);

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(relations::load(tx, document_id))
        })
        .await;
    match res {
        Ok(Some(payload)) => Ok(api_json(StatusCode::OK, &payload)),
        Ok(None) | Err(AppError::Tool { .. }) => Err(ApiErr::from(api_error(
            StatusCode::NOT_FOUND,
            "Document not found.",
        ))),
        Err(err) => Err(ApiErr::from(err)),
    }
}
