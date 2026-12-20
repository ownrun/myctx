//! Document listings, overview counts and tag facets under the caller's RLS policies.
use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use myctx_core::config::Config;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::AppError;
use serde::Serialize;
use sqlx::{Postgres, Row, Transaction};

use super::{
    BrowseDocumentsQuery, DocumentListRow, DocumentSortOrder as SortOrder, DocumentsVaultCounts,
    ExpiringDocumentsQuery, ExpiringSearchFilter, SearchDocumentsQuery,
    load_documents_vault_counts,
};
use crate::{MyCircleRow, can_read_vault, format_opt_ts, load_my_circles, load_whoami};

const RELATED_TAGS_SLICE_LIMIT: i64 = 500;
const RELATED_TAGS_LIMIT: i64 = 20;
const OVERVIEW_TAGS_LIMIT: i64 = 200;

#[derive(Debug, Serialize)]
pub struct DocumentOverview {
    pub allowed_spaces: Vec<String>,
    pub can_access_vault: bool,
    pub total_documents: i64,
    pub email_count: i64,
    pub archived_count: i64,
    pub expiring_soon_count: i64,
    pub circles: Vec<MyCircleRow>,
    pub spaces: Vec<SpaceSummary>,
    pub tags: Vec<TagSummary>,
}

#[derive(Debug, Serialize)]
pub struct SpaceSummary {
    pub space: String,
    pub document_count: i64,
    pub latest_updated_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TagSummary {
    pub tag: String,
    pub document_count: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginFilter {
    Email,
    Note,
}

impl OriginFilter {
    fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Note => "note",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListingParams {
    pub query: Option<String>,
    pub space: Option<String>,
    pub tags: Vec<String>,
    pub origin: Option<OriginFilter>,
    pub source_prefix: Option<String>,
    pub expiring_days: Option<i32>,
    pub include_archived: bool,
    pub sort: Option<SortOrder>,
    pub limit: i64,
    pub offset: i64,
}

pub async fn overview(
    tx: &mut Transaction<'_, Postgres>,
    space_filter: Option<String>,
    tags_filter: Vec<String>,
) -> Result<DocumentOverview, AppError> {
    let who = load_whoami(tx).await?;
    let allowed_spaces = who.allowed_spaces;
    let can_access_vault = can_read_vault(tx).await?;

    let circles = load_my_circles(tx).await?;

    let counts_row = sqlx::query(
        "SELECT
           COUNT(*) FILTER (WHERE archived_at IS NULL)::bigint AS total_documents,
           COUNT(*) FILTER (
             WHERE archived_at IS NULL
               AND external_key IS NOT NULL
               AND starts_with(external_key, 'email:')
           )::bigint AS email_count,
           COUNT(*) FILTER (WHERE archived_at IS NOT NULL)::bigint AS archived_count
         FROM context.documents",
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let total_documents: i64 = counts_row.get("total_documents");
    let email_count: i64 = counts_row.get("email_count");
    let archived_count: i64 = counts_row.get("archived_count");

    // Circle-aware space counts covering primary `i.space` and `context.document_circles`.
    let space_rows = sqlx::query(
        "WITH memberships AS (
           SELECT i.id, i.space AS sp, i.updated_at, TRUE AS is_primary
           FROM context.active_documents i
           UNION ALL
           SELECT i.id, ic.circle AS sp, i.updated_at, FALSE AS is_primary
           FROM context.active_documents i
           JOIN context.document_circles ic ON ic.document_id = i.id
         ),
         dedup AS (
           SELECT id, sp, MAX(updated_at) AS updated_at, BOOL_OR(is_primary) AS has_primary
           FROM memberships
           GROUP BY id, sp
         )
         SELECT sp AS space,
                COUNT(*)::bigint AS document_count,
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
        let cnt: i64 = r.get("document_count");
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
            let (document_count, latest) = space_stats.get(&sp).copied().unwrap_or((0, None));
            SpaceSummary {
                space: sp,
                document_count,
                latest_updated_at: format_opt_ts(latest),
            }
        })
        .collect();
    spaces.sort_by(|a, b| {
        b.document_count
            .cmp(&a.document_count)
            .then_with(|| a.space.cmp(&b.space))
    });

    let tags_arr: Option<Vec<String>> = (!tags_filter.is_empty()).then_some(tags_filter);

    let tag_rows = sqlx::query(
        "SELECT t.tag, COUNT(*)::bigint AS document_count
         FROM context.active_documents i
         CROSS JOIN LATERAL unnest(i.tags) AS t(tag)
         WHERE ($1::text IS NULL OR i.space = $1 OR EXISTS (
                 SELECT 1 FROM context.document_circles ic
                 WHERE ic.document_id = i.id AND ic.circle = $1
               ))
           AND ($2::text[] IS NULL OR i.tags @> $2::text[])
           AND t.tag <> '(untagged)'
         GROUP BY t.tag
         ORDER BY document_count DESC, t.tag ASC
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
            document_count: r.get("document_count"),
        })
        .collect();

    let expiring_soon_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint
         FROM context.expiring_soon e
         WHERE e.days_left <= $1
           AND ($2::text IS NULL OR e.space = $2 OR EXISTS (
                 SELECT 1 FROM context.document_circles ic
                 WHERE ic.document_id = e.id AND ic.circle = $2
               ))
           AND ($3::text[] IS NULL OR e.tags @> $3::text[])",
    )
    .bind(super::DEFAULT_EXPIRING_DAYS)
    .bind(space_filter.as_deref())
    .bind(tags_arr.as_deref())
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    Ok(DocumentOverview {
        allowed_spaces,
        can_access_vault,
        total_documents,
        email_count,
        archived_count,
        expiring_soon_count,
        circles,
        spaces,
        tags,
    })
}

async fn load_related_tags(
    tx: &mut Transaction<'_, Postgres>,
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
           JOIN context.documents i ON i.id = e.id
           WHERE e.days_left <= $1
             AND ($2::text IS NULL OR e.space = $2 OR EXISTS (
                   SELECT 1 FROM context.document_circles ic
                   WHERE ic.document_id = e.id AND ic.circle = $2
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
         SELECT t.tag, COUNT(*)::bigint AS document_count
         FROM matched m
         CROSS JOIN LATERAL unnest(m.tags) AS t(tag)
         WHERE t.tag <> '(untagged)'
           AND ($3::text[] IS NULL OR NOT (t.tag = ANY($3::text[])))
         GROUP BY t.tag
         ORDER BY document_count DESC, t.tag ASC
         LIMIT $7"
    } else {
        "WITH matched AS (
           SELECT i.tags
           FROM context.documents i
           WHERE ($1::boolean OR i.archived_at IS NULL)
             AND ($2::text IS NULL OR i.space = $2 OR EXISTS (
                   SELECT 1 FROM context.document_circles ic
                   WHERE ic.document_id = i.id AND ic.circle = $2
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
         SELECT t.tag, COUNT(*)::bigint AS document_count
         FROM matched m
         CROSS JOIN LATERAL unnest(m.tags) AS t(tag)
         WHERE t.tag <> '(untagged)'
           AND ($3::text[] IS NULL OR NOT (t.tag = ANY($3::text[])))
         GROUP BY t.tag
         ORDER BY document_count DESC, t.tag ASC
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
            document_count: r.get("document_count"),
        })
        .collect())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ListingMode {
    Browse,
    Expiring,
    Search,
}

pub struct DocumentPage {
    pub mode: ListingMode,
    pub sort: SortOrder,
    pub rows: Vec<DocumentListRow>,
    pub counts: DocumentsVaultCounts,
    pub related_tags: Vec<TagSummary>,
    pub has_more: bool,
}

fn search_facets(rows: &[DocumentListRow], selected: &[String]) -> Vec<TagSummary> {
    let selected_set: HashSet<&str> = selected.iter().map(String::as_str).collect();
    let mut tag_counts: HashMap<String, i64> = HashMap::new();
    for r in rows {
        for t in &r.tags {
            if t != "(untagged)" && !selected_set.contains(t.as_str()) {
                *tag_counts.entry(t.clone()).or_insert(0) += 1;
            }
        }
    }
    let mut related: Vec<TagSummary> = tag_counts
        .into_iter()
        .map(|(tag, document_count)| TagSummary {
            tag,
            document_count,
        })
        .collect();
    related.sort_by(|a, b| {
        b.document_count
            .cmp(&a.document_count)
            .then_with(|| a.tag.cmp(&b.tag))
    });
    related.truncate(RELATED_TAGS_LIMIT as usize);

    related
}

async fn page(
    tx: &mut Transaction<'_, Postgres>,
    mode: ListingMode,
    sort: SortOrder,
    mut rows: Vec<DocumentListRow>,
    limit: usize,
    related_tags: Vec<TagSummary>,
) -> Result<DocumentPage, AppError> {
    let has_more = rows.len() > limit;
    rows.truncate(limit);
    let ids: Vec<_> = rows.iter().map(|row| row.id).collect();
    let counts = load_documents_vault_counts(tx, &ids).await?;
    Ok(DocumentPage {
        mode,
        sort,
        rows,
        counts,
        related_tags,
        has_more,
    })
}

pub async fn list(
    pools: &DbPools,
    ctx: &TxContext,
    config: &Config,
    params: ListingParams,
) -> Result<DocumentPage, AppError> {
    let limit = usize::try_from(params.limit)
        .ok()
        .filter(|limit| *limit > 0 && *limit < usize::MAX)
        .ok_or_else(|| AppError::BadRequest("Invalid document limit.".into()))?;
    let query_limit = params
        .limit
        .checked_add(1)
        .ok_or_else(|| AppError::BadRequest("Invalid document limit.".into()))?;
    let origin = params.origin.map(OriginFilter::as_str);
    let tags = (!params.tags.is_empty()).then_some(params.tags);
    if let Some(query) = params.query {
        let sort = params.sort.unwrap_or(SortOrder::Relevance);
        let rows = super::query_search_documents(
            pools,
            ctx,
            config,
            SearchDocumentsQuery {
                query: Some(query),
                space: params.space,
                tags: tags.clone(),
                include_archived: params.include_archived,
                sql_limit: super::SEARCH_CANDIDATES,
                expiring: params
                    .expiring_days
                    .map(|days| ExpiringSearchFilter::ConsoleWindow { days }),
                origin,
                source_prefix: params.source_prefix,
                sort,
            },
            params.offset as usize..(params.offset as usize).saturating_add(limit),
        )
        .await?;
        // Count facets over all hits and discard off-page rows before borrowing a connection.
        let related = search_facets(&rows, tags.as_deref().unwrap_or_default());
        let rows = rows
            .into_iter()
            .skip(params.offset as usize)
            .take(limit + 1)
            .collect::<Vec<_>>();
        if rows.is_empty() {
            return Ok(DocumentPage {
                mode: ListingMode::Search,
                sort,
                rows,
                counts: DocumentsVaultCounts::default(),
                related_tags: related,
                has_more: false,
            });
        }
        return pools
            .with_user_tx(ctx, move |tx| {
                Box::pin(page(tx, ListingMode::Search, sort, rows, limit, related))
            })
            .await;
    }
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let space = params.space.as_deref();
                let tags = tags.as_deref();
                let source_prefix = params.source_prefix.as_deref();
                let (mode, sort, rows) = if let Some(days) = params.expiring_days {
                    let sort = match params.sort {
                        None | Some(SortOrder::Expiring | SortOrder::Relevance) => {
                            SortOrder::Expiring
                        }
                        Some(other) => other,
                    };
                    let rows = super::query_expiring_documents(
                        tx,
                        &ExpiringDocumentsQuery {
                            days,
                            include_overdue: true,
                            include_snippet: true,
                            space,
                            tags,
                            origin,
                            source_prefix,
                            sort,
                            limit: query_limit,
                            offset: params.offset,
                        },
                    )
                    .await?;
                    (ListingMode::Expiring, sort, rows)
                } else {
                    let sort = match params.sort {
                        None | Some(SortOrder::Updated | SortOrder::Relevance) => {
                            SortOrder::Updated
                        }
                        Some(other) => other,
                    };
                    let rows = super::query_browse_documents(
                        tx,
                        &BrowseDocumentsQuery {
                            include_archived: params.include_archived,
                            space,
                            tags,
                            origin,
                            source_prefix,
                            sort,
                            limit: query_limit,
                            offset: params.offset,
                        },
                    )
                    .await?;
                    (ListingMode::Browse, sort, rows)
                };
                let related = load_related_tags(
                    tx,
                    params.expiring_days,
                    params.include_archived,
                    space,
                    tags,
                    origin,
                    source_prefix,
                )
                .await?;
                page(tx, mode, sort, rows, limit, related).await
            })
        })
        .await
}
