use std::sync::Arc;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use myctx_core::error::AppError;
use myctx_oauth::WebSessionUser;
use myctx_store::documents::catalog::ListingParams;
use myctx_store::documents::{
    DocumentListRow, catalog, history, load_document_version_detail, relations,
};
use myctx_store::files::{FileFilter, FileSearch, browse_files};
use myctx_store::{approvals, compute_body_pagination};
use myctx_types::{AclRole, SpaceName};

use super::dto::{
    ContentDocumentSummary, ContentDocumentsResponse, ContentVersionDetailResponse, FileListEntry,
    FilesQuery, FilesResponse, OverviewQuery, PrefixesQuery, PrefixesResponse, RecordReadView,
    SnippetSegment, VersionDetailQuery, history_view, overview_view, prefix_summary, read_view,
    relations_view, tag_summary, version_contents,
};
use super::mutations::parse_version;
use super::parsing::{
    DEFAULT_PAGE_SIZE, MAX_DOCUMENTS_OFFSET, RawDocumentsQuery, clean_browse_snippet,
    parse_documents_params, parse_search_params, parse_tags_filter, parse_version_detail_params,
    strip_bold,
};
use super::{file_view, record_ref};
use crate::ConsoleState;
use crate::http::{
    ApiErr, ApiResult, ConsoleRouter, api_error, api_json, bad_request, no_cache_json,
    parse_document_id, parse_query,
};
use crate::session::Session;

pub fn router() -> ConsoleRouter {
    ConsoleRouter::new()
        .route("/api/content/overview", get(get_api_content_overview))
        .route("/api/content/files", get(get_api_content_files))
        .route("/api/content/prefixes", get(get_prefixes))
        .route("/api/content/documents", get(get_api_content_documents))
        .route("/api/content/search", get(search_records))
        .route(
            "/api/content/records/{id}/versions",
            get(get_api_content_document_versions),
        )
        .route(
            "/api/content/records/{id}/versions/{version}",
            get(get_api_content_document_version),
        )
        .route(
            "/api/content/records/{id}/relations",
            get(get_api_content_document_relations),
        )
        .route("/api/content/records/{id}/reads", get(get_record_reads))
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

    let tx_ctx = state.read_tx(session.user_id);

    let overview = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(catalog::overview(
                tx,
                space_filter,
                prefix_filter,
                tags_filter,
            ))
        })
        .await?;
    Ok(api_json(StatusCode::OK, &overview_view(overview)))
}

async fn get_prefixes(
    State(state): State<Arc<ConsoleState>>,
    query: Result<Query<PrefixesQuery>, QueryRejection>,
    Session(session): Session,
) -> ApiResult {
    let space = parse_query(query)?.space;
    let prefixes = state
        .pools
        .with_user_tx(&state.read_tx(session.user_id), move |tx| {
            Box::pin(async move {
                catalog::load_prefixes(tx, space.as_ref().map(SpaceName::as_str)).await
            })
        })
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

/// Search documents and files by words and by meaning, as `search_documents` does for assistants.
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
    let tx_ctx = state.read_tx(session.user_id);

    let next_offset = params.offset.saturating_add(params.limit);
    let page = catalog::list(&state.pools, &tx_ctx, &state.config, params).await?;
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
    let tx_ctx = state.read_tx(session.user_id);
    let page = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| Box::pin(browse_files(tx, search)))
        .await?;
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
        Ok(Some(history)) => Ok(api_json(StatusCode::OK, &history_view(history))),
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
    let version = parse_version(&raw_version)?;
    let query = parse_query(query)?;
    let params = parse_version_detail_params(&query);
    let tx_ctx = state.write_tx(session.user_id, "Opened version in web console".to_string());
    let keys = state.pools.keys().clone();

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let found = load_document_version_detail(
                    tx,
                    document_id,
                    version,
                    params.body_offset,
                    params.max_body_chars,
                    &keys,
                )
                .await?;
                if let Some(found) = &found {
                    approvals::log_opened(tx, found.version_id).await?;
                }
                Ok(found)
            })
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
            record_id: document_id,
            version_id: ver.version_id,
            version: ver.version,
            changed_at: ver.changed_at,
            changed_by: ver.changed_by,
            actor_app: ver.actor_app,
            change_reason: ver.change_reason,
            changed_fields: ver.changed_fields,
            title: ver.title,
            body: ver.body,
            body_total_chars,
            body_offset,
            body_truncated,
            next_body_offset,
            tags: ver.tags,
            starts_on: ver.starts_on,
            ends_on: ver.ends_on,
            contents: ver.contents.map(version_contents),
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
    let keys = state.pools.keys().clone();

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move { relations::load(tx, document_id, &keys).await })
        })
        .await;
    match res {
        Ok(Some(relations)) => Ok(api_json(StatusCode::OK, &relations_view(relations))),
        Ok(None) | Err(AppError::Tool { .. }) => Err(ApiErr::from(api_error(
            StatusCode::NOT_FOUND,
            "Document not found.",
        ))),
        Err(err) => Err(ApiErr::from(err)),
    }
}

/// Who opened a sensitive record. Only its owners get entries.
async fn get_record_reads(
    State(state): State<Arc<ConsoleState>>,
    Path(raw_id): Path<String>,
    Session(session): Session,
) -> ApiResult {
    let id = parse_document_id(&raw_id)?;
    let reads: Vec<RecordReadView> = state
        .pools
        .with_user_tx(&state.read_tx(session.user_id), move |tx| {
            Box::pin(approvals::record_reads(tx, id))
        })
        .await?
        .into_iter()
        .map(read_view)
        .collect();
    Ok(no_cache_json(&reads))
}
