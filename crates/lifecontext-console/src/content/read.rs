use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use chrono::{DateTime, Utc};
use lifecontext_core::error::AppError;
use lifecontext_core::types::MAX_QUERY_CHARS;
use lifecontext_files::upload::resolve_file_size;
use lifecontext_store::items::{
    self as items_domain, BrowseItemsQuery, ExpiringItemsQuery, ExpiringSearchFilter,
    GetItemParams, ItemListRow, ItemLookup, ItemSortOrder as SortOrder, SearchItemsQuery,
    load_item_links_by_dir, load_item_version_detail, load_items_vault_counts,
};
use lifecontext_store::{
    MemberOrder, RawFileRow, access_level_str, browse_files, can_read_vault,
    compute_body_pagination, format_opt_ts, format_ts, load_item_acl_rows, load_my_circles,
    load_whoami,
};
use sqlx::Row;
use uuid::Uuid;

use super::dto::{
    CircleSummary, ContentFileView, ContentItemDetailResponse, ContentItemLinkTarget,
    ContentItemLinkView, ContentItemRelationsResponse, ContentItemSummary,
    ContentItemVersionsResponse, ContentItemsResponse, ContentOverviewResponse,
    ContentVersionDetailResponse, ContentVersionSummary, DEFAULT_ITEMS_LIMIT, FileListEntry,
    FilesQuery, FilesResponse, ItemAccessSummary, ItemDetailQuery, ItemsQuery, MAX_DETAIL_FILES,
    MAX_ITEM_LINKS_PER_DIR, MAX_ITEMS_LIMIT, MAX_ITEMS_OFFSET, MAX_PREDECESSOR_LIMIT,
    MAX_REFERENCE_LIMIT, MAX_RELATED_ITEMS, MAX_SEARCH_SQL_LIMIT, MAX_SHARED_TAGS_CANDIDATES,
    MAX_VERSIONS_LIST_LIMIT, OVERVIEW_EXPIRING_DAYS, OVERVIEW_TAGS_LIMIT, OriginFilter,
    OverviewQuery, RELATED_TAGS_LIMIT, RELATED_TAGS_SLICE_LIMIT, RelatedItemView, SpaceSummary,
    TagSummary, VersionDetailQuery,
};
use super::mutations::compute_secret_capabilities;
use super::parsing::{
    classify_file_for_ui, classify_preview_kind, clean_browse_snippet, extract_body_uuids,
    normalize_opt_filter, parse_detail_params, parse_items_params, parse_search_snippet,
    parse_tags_filter, parse_version_detail_params,
};
use crate::circles::{
    ApiErr, ApiResult, bad_request, map_item_circles, map_item_members, parse_item_id, parse_query,
    require_session, ui_ro_tx,
};
use crate::routes::{SourcesState, api_error, api_json};

pub async fn load_related_tags(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    expiring_days: Option<i32>,
    include_archived: bool,
    space: Option<&str>,
    tags: Option<&[String]>,
    origin: Option<&str>,
    source_prefix: Option<&str>,
) -> Result<Vec<TagSummary>, AppError> {
    let sql = if expiring_days.is_some() {
        "WITH matched AS (
           SELECT e.tags
           FROM context.expiring_soon e
           JOIN context.items i ON i.id = e.id
           WHERE e.days_left <= $1
             AND ($2::text IS NULL OR e.space = $2 OR EXISTS (
                   SELECT 1 FROM context.item_circles ic
                   WHERE ic.item_id = e.id AND ic.circle = $2
                 ))
             AND ($3::text[] IS NULL OR e.tags @> $3::text[])
             AND (
               $4::text IS NULL
               OR ($4 = 'email' AND i.external_key IS NOT NULL AND starts_with(i.external_key, 'email:'))
               OR ($4 = 'note'  AND (i.external_key IS NULL OR NOT starts_with(i.external_key, 'email:')))
             )
             AND (
               $5::text IS NULL
               OR (i.external_key IS NOT NULL AND starts_with(i.external_key, $5))
             )
           ORDER BY e.ends_on ASC, e.id ASC
           LIMIT $6
         )
         SELECT t.tag, COUNT(*)::bigint AS item_count
         FROM matched m
         CROSS JOIN LATERAL unnest(m.tags) AS t(tag)
         WHERE t.tag <> '(untagged)'
           AND ($3::text[] IS NULL OR NOT (t.tag = ANY($3::text[])))
         GROUP BY t.tag
         ORDER BY item_count DESC, t.tag ASC
         LIMIT $7"
    } else {
        "WITH matched AS (
           SELECT i.tags
           FROM context.items i
           WHERE ($1::boolean OR i.archived_at IS NULL)
             AND ($2::text IS NULL OR i.space = $2 OR EXISTS (
                   SELECT 1 FROM context.item_circles ic
                   WHERE ic.item_id = i.id AND ic.circle = $2
                 ))
             AND ($3::text[] IS NULL OR i.tags @> $3::text[])
             AND (
               $4::text IS NULL
               OR ($4 = 'email' AND i.external_key IS NOT NULL AND starts_with(i.external_key, 'email:'))
               OR ($4 = 'note'  AND (i.external_key IS NULL OR NOT starts_with(i.external_key, 'email:')))
             )
             AND (
               $5::text IS NULL
               OR (i.external_key IS NOT NULL AND starts_with(i.external_key, $5))
             )
           ORDER BY i.updated_at DESC, i.id DESC
           LIMIT $6
         )
         SELECT t.tag, COUNT(*)::bigint AS item_count
         FROM matched m
         CROSS JOIN LATERAL unnest(m.tags) AS t(tag)
         WHERE t.tag <> '(untagged)'
           AND ($3::text[] IS NULL OR NOT (t.tag = ANY($3::text[])))
         GROUP BY t.tag
         ORDER BY item_count DESC, t.tag ASC
         LIMIT $7"
    };

    let q = sqlx::query(sql);
    let q = if let Some(days) = expiring_days {
        q.bind(days)
    } else {
        q.bind(include_archived)
    };
    let rows = q
        .bind(space)
        .bind(tags)
        .bind(origin)
        .bind(source_prefix)
        .bind(RELATED_TAGS_SLICE_LIMIT)
        .bind(RELATED_TAGS_LIMIT)
        .fetch_all(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;

    Ok(rows
        .into_iter()
        .map(|r| TagSummary {
            tag: r.get("tag"),
            item_count: r.get("item_count"),
        })
        .collect())
}

// ============================================================================
// 1. GET /api/content/overview?space=&tags=a,b
// ============================================================================

pub async fn get_api_content_overview(
    State(state): State<Arc<SourcesState>>,
    query: Result<Query<OverviewQuery>, QueryRejection>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    let query = parse_query(query)?;
    let space_filter = normalize_opt_filter(query.space.as_deref());
    let tags_filter = parse_tags_filter(query.tags.as_deref(), None).map_err(bad_request)?;

    let tx_ctx = ui_ro_tx(&state, session.user_id);

    let overview = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let who = load_whoami(tx).await?;
                let allowed_spaces = who.allowed_spaces;
                let can_access_vault = can_read_vault(tx).await?;

                let circles: Vec<CircleSummary> = load_my_circles(tx)
                    .await?
                    .into_iter()
                    .map(|c| CircleSummary {
                        circle: c.circle,
                        role: c.role,
                        auto_co_own: c.auto_co_own,
                        description: c.description,
                        member_count: c.member_count,
                        item_count: c.item_count,
                    })
                    .collect();

                let counts_row = sqlx::query(
                    "SELECT
                       COUNT(*) FILTER (WHERE archived_at IS NULL)::bigint AS total_items,
                       COUNT(*) FILTER (
                         WHERE archived_at IS NULL
                           AND external_key IS NOT NULL
                           AND starts_with(external_key, 'email:')
                       )::bigint AS email_count,
                       COUNT(*) FILTER (WHERE archived_at IS NOT NULL)::bigint AS archived_count
                     FROM context.items",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let total_items: i64 = counts_row.get("total_items");
                let email_count: i64 = counts_row.get("email_count");
                let archived_count: i64 = counts_row.get("archived_count");

                // Circle-aware space counts covering primary `i.space` and `context.item_circles`.
                let space_rows = sqlx::query(
                    "WITH memberships AS (
                       SELECT i.id, i.space AS sp, i.updated_at, TRUE AS is_primary
                       FROM context.active_items i
                       UNION ALL
                       SELECT i.id, ic.circle AS sp, i.updated_at, FALSE AS is_primary
                       FROM context.active_items i
                       JOIN context.item_circles ic ON ic.item_id = i.id
                     ),
                     dedup AS (
                       SELECT id, sp, MAX(updated_at) AS updated_at, BOOL_OR(is_primary) AS has_primary
                       FROM memberships
                       GROUP BY id, sp
                     )
                     SELECT sp AS space,
                            COUNT(*)::bigint AS item_count,
                            MAX(updated_at) AS latest_updated_at,
                            BOOL_OR(has_primary) AS has_primary
                     FROM dedup
                     GROUP BY sp",
                )
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let mut space_stats: HashMap<String, (i64, Option<DateTime<Utc>>)> =
                    HashMap::with_capacity(space_rows.len());
                let mut candidate_spaces: HashSet<String> = HashSet::new();
                for sp in &allowed_spaces {
                    candidate_spaces.insert(sp.clone());
                }
                for c in &circles {
                    candidate_spaces.insert(c.circle.clone());
                }
                for r in space_rows {
                    let sp: String = r.get("space");
                    let cnt: i64 = r.get("item_count");
                    let latest: Option<DateTime<Utc>> = r.get("latest_updated_at");
                    let has_primary: bool = r.get("has_primary");
                    if has_primary {
                        candidate_spaces.insert(sp.clone());
                    }
                    space_stats.insert(sp, (cnt, latest));
                }

                let mut spaces: Vec<SpaceSummary> = candidate_spaces
                    .into_iter()
                    .map(|sp| {
                        let (item_count, latest) = space_stats.get(&sp).copied().unwrap_or((0, None));
                        SpaceSummary {
                            space: sp,
                            item_count,
                            latest_updated_at: format_opt_ts(latest),
                        }
                    })
                    .collect();
                spaces.sort_by(|a, b| {
                    b.item_count
                        .cmp(&a.item_count)
                        .then_with(|| a.space.cmp(&b.space))
                });

                let tags_arr: Option<Vec<String>> = (!tags_filter.is_empty()).then_some(tags_filter);

                let tag_rows = sqlx::query(
                    "SELECT t.tag, COUNT(*)::bigint AS item_count
                     FROM context.active_items i
                     CROSS JOIN LATERAL unnest(i.tags) AS t(tag)
                     WHERE ($1::text IS NULL OR i.space = $1 OR EXISTS (
                             SELECT 1 FROM context.item_circles ic
                             WHERE ic.item_id = i.id AND ic.circle = $1
                           ))
                       AND ($2::text[] IS NULL OR i.tags @> $2::text[])
                       AND t.tag <> '(untagged)'
                     GROUP BY t.tag
                     ORDER BY item_count DESC, t.tag ASC
                     LIMIT $3",
                )
                .bind(space_filter.as_deref())
                .bind(tags_arr.as_deref())
                .bind(OVERVIEW_TAGS_LIMIT)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let tags: Vec<TagSummary> = tag_rows
                    .into_iter()
                    .map(|r| TagSummary {
                        tag: r.get("tag"),
                        item_count: r.get("item_count"),
                    })
                    .collect();

                let expiring_soon_count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*)::bigint
                     FROM context.expiring_soon e
                     WHERE e.days_left <= $1
                       AND ($2::text IS NULL OR e.space = $2 OR EXISTS (
                             SELECT 1 FROM context.item_circles ic
                             WHERE ic.item_id = e.id AND ic.circle = $2
                           ))
                       AND ($3::text[] IS NULL OR e.tags @> $3::text[])",
                )
                .bind(OVERVIEW_EXPIRING_DAYS)
                .bind(space_filter.as_deref())
                .bind(tags_arr.as_deref())
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                Ok(ContentOverviewResponse {
                    allowed_spaces,
                    can_access_vault,
                    total_items,
                    email_count,
                    archived_count,
                    expiring_soon_count,
                    circles,
                    spaces,
                    tags,
                })
            })
        })
        .await?;

    Ok(api_json(StatusCode::OK, &overview))
}

// ============================================================================
// 2. GET /api/content/items
// ============================================================================

pub fn item_list_row_to_summary(row: ItemListRow, is_search: bool) -> ContentItemSummary {
    let raw_snippet = row.snippet.as_deref().unwrap_or_default();
    let (snippet, snippet_segments) = if is_search {
        let (plain, segments) = parse_search_snippet(raw_snippet);
        (plain, (!segments.is_empty()).then_some(segments))
    } else {
        (clean_browse_snippet(raw_snippet), None)
    };
    ContentItemSummary {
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
        file_count: 0,
        has_secret: false,
        my_access: access_level_str(row.my_access_level),
        score: row.score,
        match_type: row.match_type,
    }
}

pub async fn get_api_content_items(
    State(state): State<Arc<SourcesState>>,
    query: Result<Query<ItemsQuery>, QueryRejection>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    let query = parse_query(query)?;
    let params = parse_items_params(&query).map_err(bad_request)?;
    let tx_ctx = ui_ro_tx(&state, session.user_id);

    let embedding = if params.expiring_days.is_none()
        && params.origin.is_none()
        && params.source_prefix.is_none()
        && params.sort.unwrap_or(SortOrder::Relevance) == SortOrder::Relevance
    {
        lifecontext_store::embeddings::prepare_query(
            &state.config,
            &state.pools,
            &tx_ctx,
            params.query.as_deref(),
            params.space.as_deref(),
            Some(&params.tags),
            params.include_archived,
        )
        .await
    } else {
        None
    };

    let resp = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let tags_arr: Option<Vec<String>> =
                    (!params.tags.is_empty()).then(|| params.tags.clone());
                let origin_str: Option<&'static str> = params.origin.map(OriginFilter::as_str);
                let source_prefix_str: Option<&str> = params.source_prefix.as_deref();
                let limit_usize = params.limit as usize;

                let (mode, effective_sort, mut items, related_tags, has_more) =
                    if let Some(ref q_text) = params.query {
                        let effective_sort = params.sort.unwrap_or(SortOrder::Relevance);
                        let rows = items_domain::query_search_items(
                            tx,
                            &SearchItemsQuery {
                                embedding: embedding.as_ref(),
                                query: Some(q_text),
                                space: params.space.as_deref(),
                                tags: tags_arr.as_deref(),
                                include_archived: params.include_archived,
                                include_archived_at: true,
                                sql_limit: MAX_SEARCH_SQL_LIMIT as i32,
                                expiring: params
                                    .expiring_days
                                    .map(|days| ExpiringSearchFilter::ConsoleWindow { days }),
                                origin: origin_str,
                                source_prefix: source_prefix_str,
                                sort: effective_sort,
                                row_limit: None,
                            },
                        )
                        .await?;

                        let selected_set: HashSet<&str> =
                            params.tags.iter().map(String::as_str).collect();
                        let mut tag_counts: HashMap<String, i64> = HashMap::new();
                        for r in &rows {
                            for t in &r.tags {
                                if t != "(untagged)" && !selected_set.contains(t.as_str()) {
                                    *tag_counts.entry(t.clone()).or_insert(0) += 1;
                                }
                            }
                        }
                        let mut related: Vec<TagSummary> = tag_counts
                            .into_iter()
                            .map(|(tag, item_count)| TagSummary { tag, item_count })
                            .collect();
                        related.sort_by(|a, b| {
                            b.item_count
                                .cmp(&a.item_count)
                                .then_with(|| a.tag.cmp(&b.tag))
                        });
                        related.truncate(RELATED_TAGS_LIMIT as usize);

                        let sliced: Vec<_> =
                            rows.into_iter().skip(params.offset as usize).collect();
                        let has_more = sliced.len() > limit_usize;
                        let page: Vec<ContentItemSummary> = sliced
                            .into_iter()
                            .take(limit_usize)
                            .map(|r| item_list_row_to_summary(r, true))
                            .collect();

                        ("search", effective_sort, page, related, has_more)
                    } else if let Some(days) = params.expiring_days {
                        let effective_sort = match params.sort {
                            None | Some(SortOrder::Expiring | SortOrder::Relevance) => {
                                SortOrder::Expiring
                            }
                            Some(other) => other,
                        };
                        let rows = items_domain::query_expiring_items(
                            tx,
                            &ExpiringItemsQuery {
                                days,
                                include_overdue: true,
                                include_snippet: true,
                                space: params.space.as_deref(),
                                tags: tags_arr.as_deref(),
                                origin: origin_str,
                                source_prefix: source_prefix_str,
                                sort: effective_sort,
                                limit: params.limit + 1,
                                offset: params.offset,
                            },
                        )
                        .await?;

                        let related = load_related_tags(
                            tx,
                            Some(days),
                            false,
                            params.space.as_deref(),
                            tags_arr.as_deref(),
                            origin_str,
                            source_prefix_str,
                        )
                        .await?;
                        let has_more = rows.len() > limit_usize;
                        let page = rows
                            .into_iter()
                            .take(limit_usize)
                            .map(|r| item_list_row_to_summary(r, false))
                            .collect();

                        ("expiring", effective_sort, page, related, has_more)
                    } else {
                        let effective_sort = match params.sort {
                            None | Some(SortOrder::Updated | SortOrder::Relevance) => {
                                SortOrder::Updated
                            }
                            Some(other) => other,
                        };
                        let rows = items_domain::query_browse_items(
                            tx,
                            &BrowseItemsQuery {
                                include_archived: params.include_archived,
                                space: params.space.as_deref(),
                                tags: tags_arr.as_deref(),
                                origin: origin_str,
                                source_prefix: source_prefix_str,
                                sort: effective_sort,
                                limit: params.limit + 1,
                                offset: params.offset,
                            },
                        )
                        .await?;

                        let related = load_related_tags(
                            tx,
                            None,
                            params.include_archived,
                            params.space.as_deref(),
                            tags_arr.as_deref(),
                            origin_str,
                            source_prefix_str,
                        )
                        .await?;
                        let has_more = rows.len() > limit_usize;
                        let page = rows
                            .into_iter()
                            .take(limit_usize)
                            .map(|r| item_list_row_to_summary(r, false))
                            .collect();

                        ("browse", effective_sort, page, related, has_more)
                    };

                if !items.is_empty() {
                    let ids: Vec<Uuid> = items.iter().map(|i| i.id).collect();
                    let counts = load_items_vault_counts(tx, &ids).await?;
                    for item in &mut items {
                        item.file_count = counts.file_counts.get(&item.id).copied().unwrap_or(0);
                        item.has_secret = counts.secret_ids.contains(&item.id);
                    }
                }

                let has_more =
                    has_more && params.offset.saturating_add(params.limit) <= MAX_ITEMS_OFFSET;
                let next_offset = has_more.then(|| params.offset.saturating_add(params.limit));

                Ok(ContentItemsResponse {
                    mode,
                    sort: effective_sort.as_str().to_string(),
                    items,
                    related_tags,
                    has_more,
                    next_offset,
                })
            })
        })
        .await?;

    Ok(api_json(StatusCode::OK, &resp))
}

fn file_view(f: RawFileRow, size_bytes: Option<u64>) -> ContentFileView {
    let (downloadable, _, public_uri) = classify_file_for_ui(f.has_data, f.external_uri.as_deref());
    let preview_kind = classify_preview_kind(downloadable, &f.mime_type);
    ContentFileView {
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

pub async fn get_api_content_files(
    State(state): State<Arc<SourcesState>>,
    query: Result<Query<FilesQuery>, QueryRejection>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    let query = parse_query(query)?;
    let limit = query.limit.unwrap_or(DEFAULT_ITEMS_LIMIT);
    if !(1..=MAX_ITEMS_LIMIT).contains(&limit) {
        return Err(bad_request("Invalid file page size."));
    }
    if !matches!(
        query.kind.as_deref(),
        None | Some("pdf" | "image" | "text" | "other")
    ) {
        return Err(bad_request("Invalid file type filter."));
    }
    if query
        .q
        .as_ref()
        .is_some_and(|q| q.chars().count() > MAX_QUERY_CHARS)
    {
        return Err(bad_request("File search is too long."));
    }
    let before = match query.before {
        None => None,
        Some(cursor) => Some(
            cursor
                .split_once(',')
                .and_then(|(ts, id)| {
                    Some((ts.parse::<DateTime<Utc>>().ok()?, id.parse::<Uuid>().ok()?))
                })
                .ok_or_else(|| bad_request("Invalid file cursor."))?,
        ),
    };
    let tx_ctx = ui_ro_tx(&state, session.user_id);
    let mut rows = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let q = query.q.as_deref().map(str::trim).filter(|s| !s.is_empty());
                browse_files(
                    tx,
                    q,
                    query.kind.as_deref(),
                    query.space.as_deref(),
                    before,
                    limit + 1,
                )
                .await
            })
        })
        .await?;
    let has_more = rows.len() > limit as usize;
    rows.truncate(limit as usize);
    // Keep subsecond precision even though the display timestamp is rounded.
    let next_cursor = rows
        .last()
        .filter(|_| has_more)
        .map(|(f, _, _)| format!("{},{}", f.created_at.to_rfc3339(), f.id));
    let files = rows
        .into_iter()
        .map(|(f, title, space)| {
            let size = f
                .size_bytes
                .or(f.external_size_bytes)
                .and_then(|s| u64::try_from(s).ok());
            FileListEntry {
                item_id: f.item_id,
                title,
                space,
                file: file_view(f, size),
            }
        })
        .collect();
    Ok(api_json(
        StatusCode::OK,
        &FilesResponse { files, next_cursor },
    ))
}

// ============================================================================
// 3. GET /sources/api/content/items/{id}?body_offset=0&max_body_chars=50000
// ============================================================================

pub async fn get_api_content_item(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    query: Result<Query<ItemDetailQuery>, QueryRejection>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    let item_id = parse_item_id(&raw_id)?;
    let query = parse_query(query)?;
    let params = parse_detail_params(&query).map_err(bad_request)?;

    let tx_ctx = ui_ro_tx(&state, session.user_id);
    let raw = match items_domain::get_item_detail(
        &state.pools,
        &tx_ctx,
        GetItemParams {
            lookup: ItemLookup::ById {
                id: item_id,
                include_archived: params.include_archived,
            },
            body_offset: params.body_offset,
            max_body_chars: params.max_body_chars,
            requested_version: None,
            member_order: MemberOrder::RoleThenUsername,
            include_links: false,
            links_limit: 0,
            files_newest_first: false,
            files_limit: MAX_DETAIL_FILES,
            include_secret_privileges: true,
        },
    )
    .await
    {
        Ok(item) => item,
        // Uniform 404 across nonexistent IDs, archived rows, and other users' private spaces.
        Err(AppError::Tool { .. }) => {
            return Err(ApiErr::from(api_error(
                StatusCode::NOT_FOUND,
                "Item not found.",
            )));
        }
        Err(err) => return Err(ApiErr::from(err)),
    };

    // Resolve persisted sizes first (zero S3 calls); fall back to BlobStore::stat only for legacy rows.
    let mut files = Vec::with_capacity(raw.files.len());
    for f in raw.files {
        let size_bytes = resolve_file_size(
            state.blobs.as_ref(),
            f.size_bytes,
            f.external_size_bytes,
            f.external_uri.as_deref(),
        )
        .await;
        files.push(file_view(f, size_bytes));
    }

    let returned_chars = raw.body.chars().count();
    let (body_total_chars, body_offset, body_truncated, next_body_offset) =
        compute_body_pagination(params.body_offset, raw.body_total_chars, returned_chars);
    let has_secret = raw.has_secret.unwrap_or(false);
    let (can_reveal_secret, can_manage_secret) = compute_secret_capabilities(
        state.config.server.allow_secrets,
        raw.can_access_vault,
        raw.secret_privileges.can_select_secrets,
        raw.secret_privileges.can_write_secrets,
        has_secret,
        raw.my_access_level,
        raw.archived_at.is_some(),
    );

    Ok(api_json(
        StatusCode::OK,
        &ContentItemDetailResponse {
            id: raw.id,
            space: raw.space,
            title: raw.title,
            body: raw.body,
            body_total_chars,
            body_offset,
            body_truncated,
            next_body_offset,
            tags: raw.tags,
            external_key: raw.external_key,
            starts_on: format_opt_ts(raw.starts_on),
            ends_on: format_opt_ts(raw.ends_on),
            days_left: raw.days_left,
            version: raw.version,
            created_at: format_ts(raw.created_at),
            updated_at: format_ts(raw.updated_at),
            archived_at: format_opt_ts(raw.archived_at),
            has_secret,
            secret_version: raw.secret_version,
            can_reveal_secret,
            can_manage_secret,
            my_access: access_level_str(raw.my_access_level),
            members: map_item_members(raw.members),
            circles: map_item_circles(raw.circles),
            files,
        },
    ))
}

// ============================================================================
// 6. GET /api/content/items/{id}/versions
// ============================================================================

pub async fn get_api_content_item_versions(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    let item_id = parse_item_id(&raw_id)?;
    let tx_ctx = ui_ro_tx(&state, session.user_id);

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let current_version: Option<i32> =
                    sqlx::query_scalar("SELECT version FROM context.items WHERE id = $1::uuid")
                        .bind(item_id)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                let Some(current_version) = current_version else {
                    return Ok(None);
                };

                // Strictly omit `body` and `changed_from` (`old_data`) from the list query.
                let rows = sqlx::query(
                    "SELECT
                       version,
                       changed_at,
                       changed_by,
                       actor_app,
                       change_reason,
                       changed_fields,
                       COALESCE(space, '') AS space,
                       COALESCE(title, '') AS title,
                       COALESCE(tags, '{}'::text[]) AS tags,
                       starts_on,
                       ends_on,
                       archived_at,
                       char_length(COALESCE(body, ''))::integer AS body_chars
                     FROM context.item_versions
                     WHERE item_id = $1::uuid
                       AND version IS NOT NULL
                     ORDER BY version DESC, changed_at DESC
                     LIMIT $2",
                )
                .bind(item_id)
                .bind(MAX_VERSIONS_LIST_LIMIT)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let versions: Vec<ContentVersionSummary> = rows
                    .into_iter()
                    .map(|r| ContentVersionSummary {
                        version: r.get("version"),
                        changed_at: format_ts(r.get("changed_at")),
                        changed_by: r.get("changed_by"),
                        actor_app: r.get("actor_app"),
                        change_reason: r.get("change_reason"),
                        changed_fields: r.get("changed_fields"),
                        space: r.get("space"),
                        title: r.get("title"),
                        tags: r.get("tags"),
                        starts_on: format_opt_ts(r.get("starts_on")),
                        ends_on: format_opt_ts(r.get("ends_on")),
                        archived_at: format_opt_ts(r.get("archived_at")),
                        body_chars: r.get("body_chars"),
                    })
                    .collect();

                let hidden_earlier_versions = versions
                    .last()
                    .map(|v| v.version > 1)
                    .unwrap_or(current_version >= 1);

                Ok(Some(ContentItemVersionsResponse {
                    item_id,
                    current_version,
                    hidden_earlier_versions,
                    versions,
                }))
            })
        })
        .await;

    match res {
        Ok(Some(payload)) => Ok(api_json(StatusCode::OK, &payload)),
        Ok(None) | Err(AppError::Tool { .. }) => Err(ApiErr::from(api_error(
            StatusCode::NOT_FOUND,
            "Item not found.",
        ))),
        Err(err) => Err(ApiErr::from(err)),
    }
}

// ============================================================================
// 7. GET /api/content/items/{id}/versions/{version}
// ============================================================================

pub async fn get_api_content_item_version(
    State(state): State<Arc<SourcesState>>,
    Path((raw_id, raw_version)): Path<(String, String)>,
    query: Result<Query<VersionDetailQuery>, QueryRejection>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    let item_id = parse_item_id(&raw_id)?;
    let version = raw_version
        .parse::<i32>()
        .ok()
        .filter(|&v| v >= 1)
        .ok_or_else(|| bad_request("Invalid version number."))?;
    let query = parse_query(query)?;
    let params = parse_version_detail_params(&query).map_err(bad_request)?;
    let tx_ctx = ui_ro_tx(&state, session.user_id);

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let exists: Option<i32> =
                    sqlx::query_scalar("SELECT 1 FROM context.items WHERE id = $1::uuid")
                        .bind(item_id)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                if exists.is_none() {
                    return Ok(None);
                }

                // Strictly omit `changed_from` (`old_data`); rely on RLS + `from_version` redaction.
                let Some(ver) = load_item_version_detail(
                    tx,
                    item_id,
                    version,
                    params.body_offset,
                    params.max_body_chars,
                )
                .await?
                else {
                    return Ok(None);
                };

                let returned_chars = ver.body.chars().count();
                let (body_total_chars, body_offset, body_truncated, next_body_offset) =
                    compute_body_pagination(
                        params.body_offset,
                        ver.body_total_chars,
                        returned_chars,
                    );

                Ok(Some(ContentVersionDetailResponse {
                    item_id,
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
                }))
            })
        })
        .await;

    match res {
        Ok(Some(payload)) => Ok(api_json(StatusCode::OK, &payload)),
        // Uniform 404 whether the item is forbidden, version doesn't exist, or is hidden by from_version.
        Ok(None) | Err(AppError::Tool { .. }) => Err(ApiErr::from(api_error(
            StatusCode::NOT_FOUND,
            "Version not found.",
        ))),
        Err(err) => Err(ApiErr::from(err)),
    }
}

// ============================================================================
// 8. GET /api/content/items/{id}/relations
// ============================================================================

pub async fn get_api_content_item_relations(
    State(state): State<Arc<SourcesState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> ApiResult {
    let session = require_session(&state, &headers).await?;
    let item_id = parse_item_id(&raw_id)?;
    let tx_ctx = ui_ro_tx(&state, session.user_id);

    let res = state
        .pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let target = sqlx::query(
                    "SELECT id, space, body, tags, external_key
                     FROM context.items
                     WHERE id = $1::uuid",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let Some(target) = target else {
                    return Ok(None);
                };

                let target_space: String = target.get("space");
                let target_body: String = target.get("body");
                let target_tags: Vec<String> = target.get("tags");
                let target_external_key: Option<String> = target.get("external_key");

                let (member_rows, circle_rows) =
                    load_item_acl_rows(tx, item_id, MemberOrder::RoleAlphaThenUsername).await?;
                let members = map_item_members(member_rows);
                let circles = map_item_circles(circle_rows);

                // Explicit typed directional links (`context.item_links` two-sided RLS).
                let (outgoing_links, incoming_links) =
                    load_item_links_by_dir(tx, item_id, true, MAX_ITEM_LINKS_PER_DIR).await?;
                let mut links: Vec<ContentItemLinkView> =
                    Vec::with_capacity(outgoing_links.len() + incoming_links.len());
                for (direction, rows) in [
                    ("outgoing", outgoing_links),
                    ("incoming", incoming_links),
                ] {
                    for l in rows {
                        links.push(ContentItemLinkView {
                            direction,
                            relation: l.relation,
                            note: l.note,
                            created_by: l.created_by,
                            created_at: format_ts(l.created_at),
                            item: ContentItemLinkTarget {
                                id: l.item_id,
                                space: l.space,
                                title: l.title,
                                external_key: l.external_key,
                                version: l.version,
                                updated_at: format_ts(l.updated_at),
                                archived_at: format_opt_ts(l.archived_at),
                            },
                        });
                    }
                }

                let mut seen: HashSet<Uuid> = HashSet::new();
                seen.insert(item_id);
                let mut related: Vec<RelatedItemView> = Vec::with_capacity(MAX_RELATED_ITEMS);

                let push_related = |rows: Vec<sqlx::postgres::PgRow>,
                                    related: &mut Vec<RelatedItemView>,
                                    seen: &mut HashSet<Uuid>,
                                    relation_kind: &'static str,
                                    direction: Option<&'static str>,
                                    has_shared_tags: bool| {
                    for r in rows {
                        let id: Uuid = r.get("id");
                        if related.len() >= MAX_RELATED_ITEMS {
                            break;
                        }
                        if seen.insert(id) {
                            related.push(RelatedItemView {
                                id,
                                space: r.get("space"),
                                title: r.get("title"),
                                tags: r.get("tags"),
                                external_key: r.get("external_key"),
                                version: r.get("version"),
                                updated_at: format_ts(r.get("updated_at")),
                                archived_at: format_opt_ts(r.get("archived_at")),
                                relation_kind,
                                direction,
                                shared_tags: if has_shared_tags {
                                    r.get("shared_tags")
                                } else {
                                    Vec::new()
                                },
                            });
                        }
                    }
                };

                // Priority 1: Predecessor / replacement siblings sharing `external_key` (active + archived).
                if let Some(ref ext_key) = target_external_key
                    && !ext_key.is_empty()
                {
                    let pred_rows = sqlx::query(
                        "SELECT id, space, title, tags, external_key, version, updated_at, archived_at
                         FROM context.items
                         WHERE id <> $1::uuid
                           AND external_key = $2::text
                         ORDER BY archived_at NULLS FIRST, updated_at DESC, id DESC
                         LIMIT $3",
                    )
                    .bind(item_id)
                    .bind(ext_key)
                    .bind(MAX_PREDECESSOR_LIMIT)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    push_related(pred_rows, &mut related, &mut seen, "predecessor", None, false);
                }

                // Priority 2a: Outgoing UUID references extracted from target body (PK lookup).
                if related.len() < MAX_RELATED_ITEMS {
                    let outgoing_uuids =
                        extract_body_uuids(&target_body, item_id, MAX_REFERENCE_LIMIT as usize);
                    if !outgoing_uuids.is_empty() {
                        let out_rows = sqlx::query(
                            "SELECT id, space, title, tags, external_key, version, updated_at, archived_at
                             FROM context.items
                             WHERE id = ANY($1::uuid[])
                               AND id <> $2::uuid
                             ORDER BY updated_at DESC, id DESC
                             LIMIT $3",
                        )
                        .bind(&outgoing_uuids)
                        .bind(item_id)
                        .bind(MAX_REFERENCE_LIMIT)
                        .fetch_all(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                        push_related(
                            out_rows,
                            &mut related,
                            &mut seen,
                            "reference",
                            Some("outgoing"),
                            false,
                        );
                    }
                }

                // Priority 2b: Incoming UUID references via GIN-indexed `search_tsv`.
                if related.len() < MAX_RELATED_ITEMS {
                    let item_id_str = item_id.to_string();
                    let in_rows = sqlx::query(
                        "SELECT id, space, title, tags, external_key, version, updated_at, archived_at
                         FROM context.items
                         WHERE id <> $1::uuid
                           AND archived_at IS NULL
                           AND search_tsv @@ phraseto_tsquery('simple', context.search_norm($2::text))
                         ORDER BY updated_at DESC, id DESC
                         LIMIT $3",
                    )
                    .bind(item_id)
                    .bind(&item_id_str)
                    .bind(MAX_REFERENCE_LIMIT)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    push_related(
                        in_rows,
                        &mut related,
                        &mut seen,
                        "reference",
                        Some("incoming"),
                        false,
                    );
                }

                // Priority 3: Shared meaningful tags (excluding generic `"email"`).
                if related.len() < MAX_RELATED_ITEMS {
                    let meaningful_tags: Vec<String> = target_tags
                        .into_iter()
                        .filter(|t| t != "email" && t != "(untagged)")
                        .collect();
                    if !meaningful_tags.is_empty() {
                        let tag_rows = sqlx::query(
                            "SELECT
                               i.id, i.space, i.title, i.tags, i.external_key,
                               i.version, i.updated_at, i.archived_at,
                               ARRAY(
                                 SELECT t FROM unnest(i.tags) AS t
                                 WHERE t = ANY($2::text[])
                                 ORDER BY t
                               ) AS shared_tags
                             FROM context.items i
                             WHERE i.id <> $1::uuid
                               AND i.archived_at IS NULL
                               AND i.tags && $2::text[]
                             ORDER BY
                               (SELECT COUNT(*) FROM unnest(i.tags) AS t WHERE t = ANY($2::text[])) DESC,
                               (i.space = $3::text) DESC,
                               i.updated_at DESC,
                               i.id DESC
                             LIMIT $4",
                        )
                        .bind(item_id)
                        .bind(&meaningful_tags)
                        .bind(&target_space)
                        .bind(MAX_SHARED_TAGS_CANDIDATES)
                        .fetch_all(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                        push_related(tag_rows, &mut related, &mut seen, "shared_tags", None, true);
                    }
                }

                Ok(Some(ContentItemRelationsResponse {
                    item_id,
                    access: ItemAccessSummary { members, circles },
                    links,
                    related,
                }))
            })
        })
        .await;

    match res {
        Ok(Some(payload)) => Ok(api_json(StatusCode::OK, &payload)),
        Ok(None) | Err(AppError::Tool { .. }) => Err(ApiErr::from(api_error(
            StatusCode::NOT_FOUND,
            "Item not found.",
        ))),
        Err(err) => Err(ApiErr::from(err)),
    }
}
