//! Document listings, overview counts and tag facets under the caller's RLS policies.
use std::collections::{HashMap, HashSet};

use jiff::Timestamp;
use myctx_access::{MyCircleRow, check_access_once, load_my_circles, load_whoami};
use myctx_caller::{Caller, ServiceError};
use myctx_core::db::DbPools;
use myctx_core::tx::UserTx;
use myctx_core::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};
pub use myctx_types::{ListingMode, OriginFilter};
use myctx_types::{RecordKind, RecordPrefix, RecordUuid, SourcePrefix, SpaceName};
use sqlx::Row;

use super::{
    BrowseDocumentsQuery, DocumentListRow, DocumentSortOrder as SortOrder, ExpiringDocumentsQuery,
    ExpiringSearchFilter, SearchDocumentsQuery, load_file_counts,
};
use crate::options::SearchOptions;

const RELATED_TAGS_SLICE_LIMIT: i64 = 500;
const RELATED_TAGS_LIMIT: i64 = 20;
const OVERVIEW_TAGS_LIMIT: i64 = 200;

#[derive(Debug)]
pub struct DocumentOverview {
    pub allowed_spaces: Vec<SpaceName>,
    pub total_documents: i64,
    pub total_files: i64,
    pub email_count: i64,
    pub archived_count: i64,
    pub archived_file_count: i64,
    pub expiring_soon_count: i64,
    pub has_sensitive: bool,
    pub circles: Vec<MyCircleRow>,
    pub spaces: Vec<SpaceSummary>,
    pub tags: Vec<TagSummary>,
    /// Only if a space was asked for.
    pub prefixes: Vec<PrefixSummary>,
}

/// A prefix that is in use, with what is directly under it.
#[derive(Debug)]
pub struct PrefixSummary {
    pub space: SpaceName,
    pub prefix: RecordPrefix,
    pub document_count: i64,
    pub file_count: i64,
}

#[derive(Debug)]
pub struct SpaceSummary {
    pub space: SpaceName,
    pub document_count: i64,
    pub file_count: i64,
    pub latest_updated_at: Option<Timestamp>,
}

#[derive(Debug)]
pub struct TagSummary {
    pub tag: String,
    pub document_count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListingParams {
    pub query: Option<String>,
    /// Only for a search. Lists without words hold documents.
    pub kind: Option<RecordKind>,
    pub space: Option<String>,
    pub prefix: Option<RecordPrefix>,
    pub tags: Vec<String>,
    pub origin: Option<OriginFilter>,
    pub source_prefix: Option<SourcePrefix>,
    pub expiring_days: Option<i32>,
    pub include_archived: bool,
    pub sort: Option<SortOrder>,
    pub limit: i64,
    pub offset: i64,
}

pub async fn overview(
    pools: &DbPools,
    caller: &Caller,
    space_filter: Option<String>,
    prefix_filter: Option<RecordPrefix>,
    tags_filter: Vec<String>,
) -> Result<DocumentOverview, ServiceError> {
    let tx = &mut pools.begin_read_tx(caller).await?;
    check_access_once(tx).await?;
    let who = load_whoami(tx).await?;
    let allowed_spaces = who.allowed_spaces;

    let circles = load_my_circles(tx).await?;

    let counts_row = sqlx::query(
        "SELECT
           COUNT(*) FILTER (WHERE kind = 'document' AND archived_at IS NULL)::bigint AS total_documents,
           COUNT(*) FILTER (WHERE kind = 'file' AND archived_at IS NULL)::bigint AS total_files,
           COUNT(*) FILTER (
             WHERE kind = 'document'
               AND archived_at IS NULL
               AND external_key IS NOT NULL
               AND starts_with(external_key, 'email:')
           )::bigint AS email_count,
           COUNT(*) FILTER (WHERE kind = 'document' AND archived_at IS NOT NULL)::bigint AS archived_count,
           COUNT(*) FILTER (WHERE kind = 'file' AND archived_at IS NOT NULL)::bigint AS archived_file_count,
           coalesce(bool_or(sensitive), false) AS has_sensitive
         FROM context.records",
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)?;

    let total_documents: i64 = counts_row.get("total_documents");
    let email_count: i64 = counts_row.get("email_count");
    let archived_count: i64 = counts_row.get("archived_count");
    let total_files: i64 = counts_row.get("total_files");
    let archived_file_count: i64 = counts_row.get("archived_file_count");
    let has_sensitive: bool = counts_row.get("has_sensitive");

    // Count each record in its own space and in the circles it is shared with.
    let space_rows = sqlx::query(
        "WITH memberships AS (
           SELECT i.id, i.kind, i.space AS sp, i.updated_at, TRUE AS is_primary
           FROM context.records i WHERE i.archived_at IS NULL
           UNION ALL
           SELECT i.id, i.kind, ic.circle AS sp, i.updated_at, FALSE AS is_primary
           FROM context.records i
           JOIN context.record_circles ic ON ic.record_id = i.id WHERE i.archived_at IS NULL
         ),
         dedup AS (
           SELECT id, kind, sp, MAX(updated_at) AS updated_at, BOOL_OR(is_primary) AS has_primary
           FROM memberships
           GROUP BY id, kind, sp
         )
         SELECT sp AS space,
                COUNT(*) FILTER (WHERE kind = 'document')::bigint AS document_count,
                COUNT(*) FILTER (WHERE kind = 'file')::bigint AS file_count,
                MAX(updated_at) AS latest_updated_at,
                BOOL_OR(has_primary) AS has_primary
         FROM dedup
         GROUP BY sp",
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?;

    let mut space_stats: HashMap<SpaceName, (i64, i64, Option<Timestamp>)> =
        HashMap::with_capacity(space_rows.len());
    let circle_spaces: Vec<SpaceName> = circles
        .iter()
        .map(|c| {
            SpaceName::try_new(c.circle.as_str()).map_err(|err| ServiceError::Internal(err.into()))
        })
        .collect::<Result<Vec<_>, ServiceError>>()?;
    let mut candidate_spaces: HashSet<SpaceName> = allowed_spaces
        .iter()
        .cloned()
        .chain(circle_spaces)
        .collect();
    space_rows
        .into_iter()
        .try_for_each(|r| -> Result<(), ServiceError> {
            let sp: SpaceName = r.validated("space")?;
            let cnt: i64 = r.get("document_count");
            let latest: Option<Timestamp> = r.opt_timestamp("latest_updated_at");
            let has_primary: bool = r.get("has_primary");
            if has_primary {
                candidate_spaces.insert(sp.clone());
            }
            space_stats.insert(sp, (cnt, r.get("file_count"), latest));
            Ok(())
        })?;

    let mut spaces: Vec<SpaceSummary> = candidate_spaces
        .into_iter()
        .map(|sp| {
            let (document_count, file_count, latest) =
                space_stats.get(&sp).copied().unwrap_or((0, 0, None));
            SpaceSummary {
                space: sp,
                document_count,
                file_count,
                latest_updated_at: latest,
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
                 SELECT 1 FROM context.record_circles ic
                 WHERE ic.record_id = i.id AND ic.circle = $1
               ))
           AND ($2::text[] IS NULL OR i.tags @> $2::text[])
           AND ($4::text IS NULL OR lower(i.prefix) = lower($4) OR starts_with(lower(i.prefix), lower($4) || '/'))
           AND t.tag <> '(untagged)'
         GROUP BY t.tag
         ORDER BY document_count DESC, t.tag ASC
         LIMIT $3",
    )
    .bind(space_filter.as_deref())
    .bind(tags_arr.as_deref())
    .bind(OVERVIEW_TAGS_LIMIT)
    .bind(prefix_filter.as_ref().map(RecordPrefix::as_str))
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?;

    let tags: Vec<TagSummary> = tag_rows
        .into_iter()
        .map(|r| TagSummary {
            tag: r.get("tag"),
            document_count: r.get("document_count"),
        })
        .collect();

    let expiring_soon_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::bigint
         FROM context.expiring_soon e JOIN context.records i ON i.id = e.id
         WHERE i.kind = 'document' AND e.days_left <= $1
           AND ($2::text IS NULL OR e.space = $2 OR EXISTS (
                 SELECT 1 FROM context.record_circles ic
                 WHERE ic.record_id = e.id AND ic.circle = $2
               ))
           AND ($3::text[] IS NULL OR e.tags @> $3::text[])
           AND ($4::text IS NULL OR lower(i.prefix) = lower($4) OR starts_with(lower(i.prefix), lower($4) || '/'))",
    )
    .bind(super::DEFAULT_EXPIRING_DAYS)
    .bind(space_filter.as_deref())
    .bind(tags_arr.as_deref())
    .bind(prefix_filter.as_ref().map(RecordPrefix::as_str))
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)?;

    let prefixes = match space_filter.as_deref() {
        Some(space) => load_prefixes_in_tx(tx, Some(space)).await?,
        None => Vec::new(),
    };

    Ok(DocumentOverview {
        allowed_spaces,
        total_documents,
        total_files,
        email_count,
        archived_count,
        archived_file_count,
        expiring_soon_count,
        has_sensitive,
        circles,
        spaces,
        tags,
        prefixes,
    })
}

/// The prefixes in use, of one space or of all.
pub async fn load_prefixes(
    pools: &DbPools,
    caller: &Caller,
    space: Option<&str>,
) -> Result<Vec<PrefixSummary>, ServiceError> {
    load_prefixes_in_tx(&mut pools.begin_read_tx(caller).await?, space).await
}

pub(crate) async fn load_prefixes_in_tx(
    tx: &mut UserTx,
    space: Option<&str>,
) -> Result<Vec<PrefixSummary>, ServiceError> {
    check_access_once(tx).await?;
    // shortcut: 500 prefixes, page them when somebody has more.
    sqlx::query(
        "SELECT space, prefix,
                count(*) FILTER (WHERE kind = 'document') AS document_count,
                count(*) FILTER (WHERE kind = 'file') AS file_count
         FROM context.records
         WHERE archived_at IS NULL AND prefix <> '' AND ($1::text IS NULL OR space = $1)
         GROUP BY space, prefix ORDER BY space, lower(prefix) LIMIT 500",
    )
    .bind(space)
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .map(|r| {
        Ok(PrefixSummary {
            space: r.validated("space")?,
            prefix: r.validated("prefix")?,
            document_count: r.get("document_count"),
            file_count: r.get("file_count"),
        })
    })
    .collect()
}

async fn load_related_tags(
    tx: &mut UserTx,
    params: &ListingParams,
) -> Result<Vec<TagSummary>, ServiceError> {
    let tags = (!params.tags.is_empty()).then_some(&params.tags);
    let sql = if params.expiring_days.is_some() {
        "WITH matched AS (
           SELECT e.tags
           FROM context.expiring_soon e
           JOIN context.records i ON i.id = e.id
           WHERE i.kind = 'document' AND e.days_left <= $1
             AND ($2::text IS NULL OR e.space = $2 OR EXISTS (
                   SELECT 1 FROM context.record_circles ic
                   WHERE ic.record_id = e.id AND ic.circle = $2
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
             AND ($8::text IS NULL OR lower(i.prefix) = lower($8) OR starts_with(lower(i.prefix), lower($8) || '/'))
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
           FROM context.records i
           WHERE i.kind = 'document' AND ($1::boolean OR i.archived_at IS NULL)
             AND ($2::text IS NULL OR i.space = $2 OR EXISTS (
                   SELECT 1 FROM context.record_circles ic
                   WHERE ic.record_id = i.id AND ic.circle = $2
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
             AND ($8::text IS NULL OR lower(i.prefix) = lower($8) OR starts_with(lower(i.prefix), lower($8) || '/'))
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
    let q = if let Some(days) = params.expiring_days {
        q.bind(days)
    } else {
        q.bind(params.include_archived)
    };
    let rows = q
        .bind(&params.space)
        .bind(tags)
        .bind(params.origin.map(OriginFilter::as_str))
        .bind(
            params
                .source_prefix
                .as_ref()
                .map(SourcePrefix::email_external_key_prefix),
        )
        .bind(RELATED_TAGS_SLICE_LIMIT)
        .bind(RELATED_TAGS_LIMIT)
        .bind(params.prefix.as_ref().map(RecordPrefix::as_str))
        .fetch_all(&mut **tx)
        .await
        .map_err(from_sqlx)?;

    Ok(rows
        .into_iter()
        .map(|r| TagSummary {
            tag: r.get("tag"),
            document_count: r.get("document_count"),
        })
        .collect())
}

pub struct DocumentPage {
    pub mode: ListingMode,
    pub sort: SortOrder,
    pub rows: Vec<DocumentListRow>,
    pub file_counts: HashMap<RecordUuid, i64>,
    pub related_tags: Vec<TagSummary>,
    pub has_more: bool,
}

fn search_facets(rows: &[DocumentListRow], selected: &[String]) -> Vec<TagSummary> {
    let selected_set: HashSet<&str> = selected.iter().map(String::as_str).collect();
    let mut tag_counts: HashMap<String, i64> = HashMap::new();
    rows.iter()
        .flat_map(|r| &r.tags)
        .filter(|t| *t != "(untagged)" && !selected_set.contains(t.as_str()))
        .for_each(|t| *tag_counts.entry(t.clone()).or_insert(0) += 1);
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
    tx: &mut UserTx,
    mode: ListingMode,
    sort: SortOrder,
    mut rows: Vec<DocumentListRow>,
    limit: usize,
    related_tags: Vec<TagSummary>,
) -> Result<DocumentPage, ServiceError> {
    let has_more = rows.len() > limit;
    rows.truncate(limit);
    let ids: Vec<_> = rows.iter().map(|row| row.id).collect();
    let file_counts = load_file_counts(tx, &ids).await?;
    Ok(DocumentPage {
        mode,
        sort,
        rows,
        file_counts,
        related_tags,
        has_more,
    })
}

pub async fn list(
    pools: &DbPools,
    caller: &Caller,
    options: &SearchOptions,
    params: ListingParams,
) -> Result<DocumentPage, ServiceError> {
    let limit = usize::try_from(params.limit)
        .ok()
        .filter(|limit| *limit > 0 && *limit < usize::MAX)
        .ok_or_else(|| ServiceError::BadRequest("Invalid document limit.".into()))?;
    let query_limit = params
        .limit
        .checked_add(1)
        .ok_or_else(|| ServiceError::BadRequest("Invalid document limit.".into()))?;
    let origin = params.origin;
    let tags = (!params.tags.is_empty()).then(|| params.tags.clone());
    if let Some(query) = params.query {
        let sort = params.sort.unwrap_or(SortOrder::Relevance);
        let rows = super::query_search_documents(
            pools,
            caller,
            options,
            SearchDocumentsQuery {
                query: Some(query),
                kind: params.kind,
                space: params.space,
                prefix: params.prefix,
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
                file_counts: HashMap::new(),
                related_tags: related,
                has_more: false,
            });
        }
        return pools
            .with_read_tx(caller, move |tx| {
                Box::pin(page(tx, ListingMode::Search, sort, rows, limit, related))
            })
            .await;
    }
    pools
        .with_read_tx(caller, move |tx| {
            Box::pin(async move {
                let space = params.space.as_deref();
                let tags = tags.as_deref();
                let source_prefix = params.source_prefix.as_ref();
                let prefix = params.prefix.as_ref();
                let (mode, sort, rows) = if let Some(days) = params.expiring_days {
                    let sort = match params.sort {
                        None | Some(SortOrder::Expiring | SortOrder::Relevance) => {
                            SortOrder::Expiring
                        }
                        Some(other) => other,
                    };
                    let rows = super::query_expiring_documents_in_tx(
                        tx,
                        &ExpiringDocumentsQuery {
                            kind: Some(RecordKind::Document),
                            days,
                            include_overdue: true,
                            include_snippet: true,
                            space,
                            prefix,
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
                            prefix,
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
                let related = load_related_tags(tx, &params).await?;
                page(tx, mode, sort, rows, limit, related).await
            })
        })
        .await
}

/// One tag of one space in `context.catalog`.
#[derive(Debug)]
pub struct CatalogRow {
    pub space: SpaceName,
    pub tag: String,
    pub document_count: i64,
    pub file_count: i64,
    pub latest_update: Option<Timestamp>,
    pub next_expiry: Option<Timestamp>,
}

#[derive(Debug)]
pub struct RecentDocumentRow {
    pub id: RecordUuid,
    pub space: SpaceName,
    pub title: String,
    pub tags: Vec<String>,
    pub external_key: Option<String>,
    pub ends_on: Option<Timestamp>,
    pub revision: i32,
    pub updated_at: Timestamp,
}

#[derive(Debug)]
pub struct ExpiringDocumentRow {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub space: SpaceName,
    pub title: String,
    pub tags: Vec<String>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Timestamp,
    pub days_left: i32,
    pub updated_at: Timestamp,
}

/// Load the tags of each space, and whether there are more than `limit`.
pub async fn load_catalog(
    tx: &mut UserTx,
    space: Option<&str>,
    limit: u32,
) -> Result<(Vec<CatalogRow>, bool), ServiceError> {
    check_access_once(tx).await?;
    let rows = sqlx::query(
        "SELECT space, tag, document_count, file_count, latest_update, next_expiry
         FROM context.catalog
         WHERE ($1::text IS NULL OR space = $1)
         ORDER BY space, document_count DESC, file_count DESC, tag
         LIMIT $2",
    )
    .bind(space)
    .bind(i64::from(limit) + 1)
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    let has_more = rows.len() > limit as usize;
    let catalog = rows
        .into_iter()
        .take(limit as usize)
        .map(|r| {
            Ok(CatalogRow {
                space: r.validated("space")?,
                tag: r.get("tag"),
                document_count: r.get("document_count"),
                file_count: r.get("file_count"),
                latest_update: r.opt_timestamp("latest_update"),
                next_expiry: r.opt_timestamp("next_expiry"),
            })
        })
        .collect::<Result<Vec<_>, ServiceError>>()?;
    Ok((catalog, has_more))
}

/// Load the active documents changed last, in a space or linked to that circle.
pub async fn load_recent_documents(
    tx: &mut UserTx,
    space: Option<&str>,
    limit: u32,
) -> Result<Vec<RecentDocumentRow>, ServiceError> {
    sqlx::query(
        "SELECT id, space, title, tags,
                context.record_key(id, space, external_key) AS external_key,
                ends_on, revision, updated_at
         FROM context.active_documents
         WHERE (
           $1::text IS NULL
           OR space = $1
           OR EXISTS (
             SELECT 1 FROM context.record_circles ic
             WHERE ic.record_id = context.active_documents.id AND ic.circle = $1
           )
         )
         ORDER BY updated_at DESC
         LIMIT $2",
    )
    .bind(space)
    .bind(i64::from(limit))
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .map(|r| {
        Ok(RecentDocumentRow {
            id: r.entity_uuid("id")?,
            space: r.validated("space")?,
            title: r.get("title"),
            tags: r.get("tags"),
            external_key: r.get("external_key"),
            ends_on: r.opt_timestamp("ends_on"),
            revision: r.get("revision"),
            updated_at: r.timestamp("updated_at"),
        })
    })
    .collect()
}

/// Load the next ten documents and files that expire within `days`, and whether there are more.
pub async fn load_expiring_soon(
    tx: &mut UserTx,
    space: Option<&str>,
    days: i32,
) -> Result<(Vec<ExpiringDocumentRow>, bool), ServiceError> {
    let rows = sqlx::query(
        "SELECT id, kind, space, title, tags, starts_on, ends_on, days_left, updated_at
         FROM context.expiring_soon
         WHERE days_left <= $1
           AND (
             $2::text IS NULL
             OR space = $2
             OR EXISTS (
               SELECT 1 FROM context.record_circles ic
               WHERE ic.record_id = context.expiring_soon.id AND ic.circle = $2
             )
           )
         ORDER BY ends_on ASC
         LIMIT 11",
    )
    .bind(days)
    .bind(space)
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    let has_more = rows.len() > 10;
    let expiring = rows
        .into_iter()
        .take(10)
        .map(|r| {
            Ok(ExpiringDocumentRow {
                id: r.entity_uuid("id")?,
                kind: r.validated("kind")?,
                space: r.validated("space")?,
                title: r.get("title"),
                tags: r.get("tags"),
                starts_on: r.opt_timestamp("starts_on"),
                ends_on: r.timestamp("ends_on"),
                days_left: r.get("days_left"),
                updated_at: r.timestamp("updated_at"),
            })
        })
        .collect::<Result<Vec<_>, ServiceError>>()?;
    Ok((expiring, has_more))
}
