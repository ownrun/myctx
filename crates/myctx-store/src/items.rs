use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::{AppError, McpErrorCode};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::{
    ItemCircleRow, ItemMemberRow, MemberOrder, RawFileRow, VaultSecretPrivileges,
    VersionConflictDetails, VersionedMutationError, access_level_name, access_level_str,
    can_read_vault, load_item_acl_rows, load_item_files, lock_active_item_for_share,
    vault_secret_privileges,
};

/// Sort order for item list/search/expiring queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemSortOrder {
    Updated,
    Created,
    Title,
    Expiring,
    Version,
    Relevance,
}

impl ItemSortOrder {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Updated => "updated",
            Self::Created => "created",
            Self::Title => "title",
            Self::Expiring => "expiring",
            Self::Version => "version",
            Self::Relevance => "relevance",
        }
    }
}

/// Unified row returned by search, expiring, and browse item queries.
#[derive(Debug, Clone)]
pub struct ItemListRow {
    pub id: Uuid,
    pub space: String,
    pub title: String,
    pub snippet: Option<String>,
    pub tags: Vec<String>,
    pub external_key: Option<String>,
    pub starts_on: Option<DateTime<Utc>>,
    pub ends_on: Option<DateTime<Utc>>,
    pub days_left: Option<i32>,
    pub version: i32,
    pub updated_at: DateTime<Utc>,
    pub updated_by: String,
    pub archived_at: Option<DateTime<Utc>>,
    pub my_access_level: i16,
    pub score: Option<f64>,
    pub match_type: Option<String>,
}

impl ItemListRow {
    pub fn my_access_name(&self) -> Option<&'static str> {
        access_level_name(self.my_access_level)
    }
}

/// Expiry window filter for `query_search_items`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiringSearchFilter {
    /// Console semantics matching `context.expiring_soon`: `days_left <= days`, excluding overdue `'travel'` items.
    ConsoleWindow { days: i32 },
    /// MCP semantics: `ends_on <= now() + make_interval(days => days)` with optional overdue inclusion.
    McpWindow { days: i32, include_overdue: bool },
}

/// Parameters for `query_search_items` (`context.search(...)`).
pub struct SearchItemsQuery<'a> {
    pub embedding: Option<&'a crate::embeddings::QueryVector>,
    pub query: Option<&'a str>,
    pub space: Option<&'a str>,
    pub tags: Option<&'a [String]>,
    pub include_archived: bool,
    /// When false (MCP), skip re-joining `context.items` to fetch `archived_at` when filters/sort do not require it.
    pub include_archived_at: bool,
    pub sql_limit: i32,
    pub expiring: Option<ExpiringSearchFilter>,
    pub origin: Option<&'static str>,
    pub source_prefix: Option<&'a str>,
    pub sort: ItemSortOrder,
    pub row_limit: Option<i64>,
}

/// Parameters for `query_expiring_items` (`context.expiring_soon`).
pub struct ExpiringItemsQuery<'a> {
    pub days: i32,
    pub include_overdue: bool,
    pub include_snippet: bool,
    pub space: Option<&'a str>,
    pub tags: Option<&'a [String]>,
    pub origin: Option<&'static str>,
    pub source_prefix: Option<&'a str>,
    pub sort: ItemSortOrder,
    pub limit: i64,
    pub offset: i64,
}

/// Parameters for `query_browse_items` (`context.items`).
pub struct BrowseItemsQuery<'a> {
    pub include_archived: bool,
    pub space: Option<&'a str>,
    pub tags: Option<&'a [String]>,
    pub origin: Option<&'static str>,
    pub source_prefix: Option<&'a str>,
    pub sort: ItemSortOrder,
    pub limit: i64,
    pub offset: i64,
}

/// Lookup key for fetching an item.
#[derive(Debug, Clone)]
pub enum ItemLookup {
    ById { id: Uuid, include_archived: bool },
    ByExternalKey { space: String, external_key: String },
}

/// Parameters for `get_item_detail`.
#[derive(Debug, Clone)]
pub struct GetItemParams {
    pub lookup: ItemLookup,
    pub body_offset: i32,
    pub max_body_chars: i32,
    pub requested_version: Option<i32>,
    pub member_order: MemberOrder,
    pub include_links: bool,
    pub links_limit: i64,
    pub files_newest_first: bool,
    pub files_limit: i64,
    pub include_secret_privileges: bool,
}

/// Typed directional link row joined with its target/source item metadata.
#[derive(Debug, Clone)]
pub struct ItemLinkDetailRow {
    pub item_id: Uuid,
    pub space: String,
    pub title: String,
    pub external_key: Option<String>,
    pub version: i32,
    pub updated_at: DateTime<Utc>,
    pub archived_at: Option<DateTime<Utc>>,
    pub relation: String,
    pub note: String,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
}

/// Historical version snapshot row from `context.item_versions`.
#[derive(Debug, Clone)]
pub struct ItemVersionDetailRow {
    pub version: i32,
    pub changed_at: DateTime<Utc>,
    pub changed_by: String,
    pub actor_app: Option<String>,
    pub change_reason: Option<String>,
    pub changed_fields: Vec<String>,
    pub space: String,
    pub title: String,
    pub body: String,
    pub body_total_chars: i32,
    pub tags: Vec<String>,
    pub starts_on: Option<DateTime<Utc>>,
    pub ends_on: Option<DateTime<Utc>>,
    pub days_left: Option<i32>,
    pub archived_at: Option<DateTime<Utc>>,
}

/// Complete item detail record returned by `get_item_detail`.
#[derive(Debug, Clone)]
pub struct ItemDetailRecord {
    pub id: Uuid,
    pub space: String,
    pub title: String,
    pub body: String,
    pub body_total_chars: i32,
    pub tags: Vec<String>,
    pub external_key: Option<String>,
    pub starts_on: Option<DateTime<Utc>>,
    pub ends_on: Option<DateTime<Utc>>,
    pub days_left: Option<i32>,
    pub version: i32,
    pub latest_version: i32,
    pub is_historical: bool,
    pub created_by: String,
    pub updated_by: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub archived_at: Option<DateTime<Utc>>,
    pub changed_at: Option<DateTime<Utc>>,
    pub changed_by: Option<String>,
    pub actor_app: Option<String>,
    pub change_reason: Option<String>,
    pub changed_fields: Option<Vec<String>>,
    pub my_access_level: i16,
    pub can_access_vault: bool,
    pub secret_privileges: VaultSecretPrivileges,
    pub secret_version: Option<i32>,
    pub has_secret: Option<bool>,
    pub secret_files: serde_json::Value,
    pub members: Vec<ItemMemberRow>,
    pub circles: Vec<ItemCircleRow>,
    pub outgoing_links: Vec<ItemLinkDetailRow>,
    pub incoming_links: Vec<ItemLinkDetailRow>,
    pub files: Vec<RawFileRow>,
}

impl ItemDetailRecord {
    pub fn my_access_name(&self) -> &'static str {
        access_level_str(self.my_access_level)
    }
}

/// Outcome of `archive_item` or `restore_item`.
#[derive(Debug, Clone)]
pub struct ItemArchiveStateResult {
    pub id: Uuid,
    pub space: String,
    pub title: String,
    pub version: i32,
    pub archived_at: Option<DateTime<Utc>>,
    pub changed: bool,
}

/// Outcome of `bulk_archive_items`.
#[derive(Debug, Clone)]
pub struct BulkArchiveResult {
    pub archived_ids: Vec<Uuid>,
    pub already_archived_ids: Vec<Uuid>,
    pub skipped_ids: Vec<Uuid>,
}

/// Outcome of `upsert_item_link`.
#[derive(Debug, Clone)]
pub struct ItemLinkMutationResult {
    pub from_id: Uuid,
    pub to_id: Uuid,
    pub relation: String,
    pub note: String,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub changed: bool,
}

/// Batch vault attachment counts and secret presence for a list of item IDs.
#[derive(Debug, Default)]
pub struct ItemsVaultCounts {
    pub file_counts: HashMap<Uuid, i64>,
    pub secret_ids: HashSet<Uuid>,
}

// ============================================================================
// Search, Expiring & Browse Queries
// ============================================================================

pub(crate) fn map_item_list_row(r: sqlx::postgres::PgRow, with_search_meta: bool) -> ItemListRow {
    ItemListRow {
        id: r.get("id"),
        space: r.get("space"),
        title: r.get("title"),
        snippet: r.get("snippet"),
        tags: r.get("tags"),
        external_key: r.get("external_key"),
        starts_on: r.get("starts_on"),
        ends_on: r.get("ends_on"),
        days_left: r.get("days_left"),
        version: r.get("version"),
        updated_at: r.get("updated_at"),
        updated_by: r.get("updated_by"),
        archived_at: r.get("archived_at"),
        my_access_level: r.get("my_access_level"),
        score: if with_search_meta {
            Some(r.get("score"))
        } else {
            None
        },
        match_type: if with_search_meta {
            Some(r.get("match_type"))
        } else {
            None
        },
    }
}

/// Execute `context.search(...)` (joining `context.items` only when `archived_at` or Console filters/sorts require it).
pub async fn query_search_items(
    tx: &mut Transaction<'_, Postgres>,
    q: &SearchItemsQuery<'_>,
) -> Result<Vec<ItemListRow>, AppError> {
    let lexical = query_lexical(tx, q).await?;
    crate::embeddings::rank(tx, q, lexical).await
}

async fn query_lexical(
    tx: &mut Transaction<'_, Postgres>,
    q: &SearchItemsQuery<'_>,
) -> Result<Vec<ItemListRow>, AppError> {
    let (expiring_days, include_overdue, console_window) = match q.expiring {
        None => (None, false, false),
        Some(ExpiringSearchFilter::ConsoleWindow { days }) => (Some(days), true, true),
        Some(ExpiringSearchFilter::McpWindow {
            days,
            include_overdue,
        }) => (Some(days), include_overdue, false),
    };

    if !q.include_archived_at
        && q.origin.is_none()
        && q.source_prefix.is_none()
        && q.sort == ItemSortOrder::Relevance
    {
        let rows = sqlx::query(
            "SELECT
               s.id, s.space, s.title, s.snippet, s.tags, s.external_key,
               s.starts_on, s.ends_on,
               CASE WHEN s.ends_on IS NOT NULL
                 THEN FLOOR(EXTRACT(EPOCH FROM (s.ends_on - now())) / 86400)::integer
                 ELSE NULL
               END AS days_left,
               s.version, s.updated_at, s.updated_by,
               NULL::timestamptz AS archived_at,
               context.my_item_access(s.id) AS my_access_level,
               s.score, s.match_type
             FROM context.search(
               p_query            => $1::text,
               p_space            => $2::text,
               p_tags             => $3::text[],
               p_include_archived => $4::boolean,
               p_limit            => $5::integer
             ) WITH ORDINALITY AS s
             WHERE ($6::integer IS NULL OR (
               s.ends_on IS NOT NULL
               AND CASE WHEN $8::boolean
                 THEN FLOOR(EXTRACT(EPOCH FROM (s.ends_on - now())) / 86400)::integer <= $6
                      AND NOT ('travel' = ANY(s.tags) AND s.ends_on < now())
                 ELSE s.ends_on <= now() + make_interval(days => $6)
                      AND ($7::boolean OR s.ends_on >= now())
               END
             ))
             ORDER BY s.ordinality ASC
             LIMIT $9",
        )
        .bind(q.query)
        .bind(q.space)
        .bind(q.tags)
        .bind(q.include_archived)
        .bind(q.sql_limit)
        .bind(expiring_days)
        .bind(include_overdue)
        .bind(console_window)
        .bind(q.row_limit)
        .fetch_all(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;

        return Ok(rows
            .into_iter()
            .map(|r| map_item_list_row(r, true))
            .collect());
    }

    macro_rules! search_sql {
        ($order:literal) => {
            concat!(
                "SELECT
                   s.id, s.space, s.title, s.snippet, s.tags, s.external_key,
                   s.starts_on, s.ends_on,
                   CASE WHEN s.ends_on IS NOT NULL
                     THEN FLOOR(EXTRACT(EPOCH FROM (s.ends_on - now())) / 86400)::integer
                     ELSE NULL
                   END AS days_left,
                   s.version, s.updated_at, s.updated_by, i.archived_at,
                   context.my_item_access(i.id) AS my_access_level,
                   s.score, s.match_type
                 FROM context.search(
                   p_query            => $1::text,
                   p_space            => $2::text,
                   p_tags             => $3::text[],
                   p_include_archived => $4::boolean,
                   p_limit            => $5::integer
                 ) WITH ORDINALITY AS s
                 JOIN context.items i ON i.id = s.id
                 WHERE ($6::integer IS NULL OR (
                   s.ends_on IS NOT NULL
                   AND CASE WHEN $8::boolean
                     THEN FLOOR(EXTRACT(EPOCH FROM (s.ends_on - now())) / 86400)::integer <= $6
                          AND NOT ('travel' = ANY(s.tags) AND s.ends_on < now())
                     ELSE s.ends_on <= now() + make_interval(days => $6)
                          AND ($7::boolean OR s.ends_on >= now())
                   END
                 ))
                 AND (
                   $9::text IS NULL
                   OR ($9 = 'email' AND i.external_key IS NOT NULL AND starts_with(i.external_key, 'email:'))
                   OR ($9 = 'note'  AND (i.external_key IS NULL OR NOT starts_with(i.external_key, 'email:')))
                 )
                 AND (
                   $10::text IS NULL
                   OR (i.external_key IS NOT NULL AND starts_with(i.external_key, $10))
                 )
                 ORDER BY ",
                $order,
                " LIMIT $11"
            )
        };
    }

    let sql: &'static str = match q.sort {
        ItemSortOrder::Relevance => search_sql!("s.ordinality ASC"),
        ItemSortOrder::Updated => search_sql!("i.updated_at DESC, i.id DESC"),
        ItemSortOrder::Created => search_sql!("i.created_at DESC, i.id DESC"),
        ItemSortOrder::Title => search_sql!("lower(i.title) ASC, i.id ASC"),
        ItemSortOrder::Expiring => {
            search_sql!("i.ends_on ASC NULLS LAST, i.updated_at DESC, i.id DESC")
        }
        ItemSortOrder::Version => search_sql!("i.version DESC, i.updated_at DESC, i.id DESC"),
    };

    let rows = sqlx::query(sql)
        .bind(q.query)
        .bind(q.space)
        .bind(q.tags)
        .bind(q.include_archived)
        .bind(q.sql_limit)
        .bind(expiring_days)
        .bind(include_overdue)
        .bind(console_window)
        .bind(q.origin)
        .bind(q.source_prefix)
        .bind(q.row_limit)
        .fetch_all(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;

    Ok(rows
        .into_iter()
        .map(|r| map_item_list_row(r, true))
        .collect())
}

/// Execute `context.expiring_soon` (joined with `context.items` only when snippets or extra filters/sorts are needed).
pub async fn query_expiring_items(
    tx: &mut Transaction<'_, Postgres>,
    q: &ExpiringItemsQuery<'_>,
) -> Result<Vec<ItemListRow>, AppError> {
    if !q.include_snippet
        && q.origin.is_none()
        && q.source_prefix.is_none()
        && matches!(q.sort, ItemSortOrder::Expiring | ItemSortOrder::Relevance)
    {
        let rows = sqlx::query(
            "SELECT
               e.id, e.space, e.title,
               NULL::text AS snippet,
               e.tags, NULL::text AS external_key, e.starts_on, e.ends_on, e.days_left,
               0::integer AS version, e.updated_at, ''::text AS updated_by,
               NULL::timestamptz AS archived_at,
               context.my_item_access(e.id) AS my_access_level
             FROM context.expiring_soon e
             WHERE e.days_left <= $1
               AND ($2::boolean OR e.days_left >= 0)
               AND ($3::text IS NULL OR e.space = $3 OR EXISTS (
                     SELECT 1 FROM context.item_circles ic
                     WHERE ic.item_id = e.id AND ic.circle = $3
                   ))
               AND ($4::text[] IS NULL OR e.tags @> $4::text[])
             ORDER BY e.ends_on ASC, e.id ASC
             LIMIT $5 OFFSET $6",
        )
        .bind(q.days)
        .bind(q.include_overdue)
        .bind(q.space)
        .bind(q.tags)
        .bind(q.limit)
        .bind(q.offset)
        .fetch_all(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;

        return Ok(rows
            .into_iter()
            .map(|r| map_item_list_row(r, false))
            .collect());
    }

    macro_rules! expiring_sql {
        ($snippet:literal, $order:literal) => {
            concat!(
                "SELECT
                   e.id, e.space, e.title, ",
                $snippet,
                " AS snippet,
                   e.tags, i.external_key, e.starts_on, e.ends_on, e.days_left,
                   i.version, e.updated_at, i.updated_by, i.archived_at,
                   context.my_item_access(i.id) AS my_access_level
                 FROM context.expiring_soon e
                 JOIN context.items i ON i.id = e.id
                 WHERE e.days_left <= $1
                   AND ($2::boolean OR e.days_left >= 0)
                   AND ($3::text IS NULL OR e.space = $3 OR EXISTS (
                         SELECT 1 FROM context.item_circles ic
                         WHERE ic.item_id = e.id AND ic.circle = $3
                       ))
                   AND ($4::text[] IS NULL OR e.tags @> $4::text[])
                   AND (
                     $5::text IS NULL
                     OR ($5 = 'email' AND i.external_key IS NOT NULL AND starts_with(i.external_key, 'email:'))
                     OR ($5 = 'note'  AND (i.external_key IS NULL OR NOT starts_with(i.external_key, 'email:')))
                   )
                   AND (
                     $6::text IS NULL
                     OR (i.external_key IS NOT NULL AND starts_with(i.external_key, $6))
                   )
                 ORDER BY ",
                $order,
                " LIMIT $7 OFFSET $8"
            )
        };
    }

    macro_rules! select_expiring_order {
        ($snippet:literal) => {
            match q.sort {
                ItemSortOrder::Expiring | ItemSortOrder::Relevance => {
                    expiring_sql!($snippet, "e.ends_on ASC, e.id ASC")
                }
                ItemSortOrder::Updated => expiring_sql!($snippet, "i.updated_at DESC, i.id DESC"),
                ItemSortOrder::Created => expiring_sql!($snippet, "i.created_at DESC, i.id DESC"),
                ItemSortOrder::Title => expiring_sql!($snippet, "lower(i.title) ASC, i.id ASC"),
                ItemSortOrder::Version => {
                    expiring_sql!($snippet, "i.version DESC, i.updated_at DESC, i.id DESC")
                }
            }
        };
    }

    let sql: &'static str = if q.include_snippet {
        select_expiring_order!("left(regexp_replace(i.body, E'[\\r\\n\\t ]+', ' ', 'g'), 240)")
    } else {
        select_expiring_order!("NULL::text")
    };

    let rows = sqlx::query(sql)
        .bind(q.days)
        .bind(q.include_overdue)
        .bind(q.space)
        .bind(q.tags)
        .bind(q.origin)
        .bind(q.source_prefix)
        .bind(q.limit)
        .bind(q.offset)
        .fetch_all(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;

    Ok(rows
        .into_iter()
        .map(|r| map_item_list_row(r, false))
        .collect())
}

/// Execute browse query on `context.items` with space/circle, tag, origin, and sort filters.
pub async fn query_browse_items(
    tx: &mut Transaction<'_, Postgres>,
    q: &BrowseItemsQuery<'_>,
) -> Result<Vec<ItemListRow>, AppError> {
    macro_rules! browse_sql {
        ($order:literal) => {
            concat!(
                "SELECT
                   i.id, i.space, i.title,
                   left(regexp_replace(i.body, E'[\\r\\n\\t ]+', ' ', 'g'), 240) AS snippet,
                   i.tags, i.external_key, i.starts_on, i.ends_on,
                   CASE WHEN i.ends_on IS NOT NULL
                     THEN FLOOR(EXTRACT(EPOCH FROM (i.ends_on - now())) / 86400)::integer
                     ELSE NULL
                   END AS days_left,
                   i.version, i.updated_at, i.updated_by, i.archived_at,
                   context.my_item_access(i.id) AS my_access_level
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
                 ORDER BY ",
                $order,
                " LIMIT $6 OFFSET $7"
            )
        };
    }

    let sql: &'static str = match q.sort {
        ItemSortOrder::Updated | ItemSortOrder::Relevance => {
            browse_sql!("i.updated_at DESC, i.id DESC")
        }
        ItemSortOrder::Created => browse_sql!("i.created_at DESC, i.id DESC"),
        ItemSortOrder::Title => browse_sql!("lower(i.title) ASC, i.id ASC"),
        ItemSortOrder::Expiring => {
            browse_sql!("i.ends_on ASC NULLS LAST, i.updated_at DESC, i.id DESC")
        }
        ItemSortOrder::Version => browse_sql!("i.version DESC, i.updated_at DESC, i.id DESC"),
    };

    let rows = sqlx::query(sql)
        .bind(q.include_archived)
        .bind(q.space)
        .bind(q.tags)
        .bind(q.origin)
        .bind(q.source_prefix)
        .bind(q.limit)
        .bind(q.offset)
        .fetch_all(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;

    Ok(rows
        .into_iter()
        .map(|r| map_item_list_row(r, false))
        .collect())
}

// ============================================================================
// Item Detail, Versions, Links & Vault Counts
// ============================================================================

/// Load a single historical version snapshot from `context.item_versions` (omitting `old_data`).
pub async fn load_item_version_detail(
    tx: &mut Transaction<'_, Postgres>,
    item_id: Uuid,
    version: i32,
    body_offset: i32,
    max_body_chars: i32,
) -> Result<Option<ItemVersionDetailRow>, AppError> {
    let row = sqlx::query(
        "SELECT
           version, changed_at, changed_by, actor_app, change_reason, changed_fields,
           COALESCE(space, '') AS space,
           COALESCE(title, '') AS title,
           substring(COALESCE(body, '') FROM ($3::integer + 1) FOR $4::integer) AS body,
           char_length(COALESCE(body, ''))::integer AS body_total_chars,
           COALESCE(tags, '{}'::text[]) AS tags,
           starts_on, ends_on,
           CASE WHEN ends_on IS NOT NULL
             THEN FLOOR(EXTRACT(EPOCH FROM (ends_on - now())) / 86400)::integer
             ELSE NULL
           END AS days_left,
           archived_at
         FROM context.item_versions
         WHERE item_id = $1::uuid AND version = $2::integer
         ORDER BY changed_at DESC
         LIMIT 1",
    )
    .bind(item_id)
    .bind(version)
    .bind(body_offset)
    .bind(max_body_chars)
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    Ok(row.map(|r| ItemVersionDetailRow {
        version: r.get("version"),
        changed_at: r.get("changed_at"),
        changed_by: r.get("changed_by"),
        actor_app: r.get("actor_app"),
        change_reason: r.get("change_reason"),
        changed_fields: r.get("changed_fields"),
        space: r.get("space"),
        title: r.get("title"),
        body: r.get("body"),
        body_total_chars: r.get("body_total_chars"),
        tags: r.get("tags"),
        starts_on: r.get("starts_on"),
        ends_on: r.get("ends_on"),
        days_left: r.get("days_left"),
        archived_at: r.get("archived_at"),
    }))
}

/// Load outgoing and incoming explicit links from `context.item_links` (two-sided RLS applies).
pub async fn load_item_links_by_dir(
    tx: &mut Transaction<'_, Postgres>,
    item_id: Uuid,
    order_by_created_desc: bool,
    limit: i64,
) -> Result<(Vec<ItemLinkDetailRow>, Vec<ItemLinkDetailRow>), AppError> {
    macro_rules! link_sql {
        ($join_col:literal, $where_col:literal, $order:literal) => {
            concat!(
                "SELECT l.relation, l.note, l.created_by, l.created_at,
                        i.id AS item_id, i.space, i.title, i.external_key, i.version, i.updated_at, i.archived_at
                 FROM context.item_links l
                 JOIN context.items i ON i.id = l.",
                $join_col,
                " WHERE l.",
                $where_col,
                " = $1::uuid ORDER BY ",
                $order,
                " LIMIT $2"
            )
        };
    }

    let (out_sql, in_sql) = if order_by_created_desc {
        (
            link_sql!(
                "to_id",
                "from_id",
                "l.relation ASC, l.created_at DESC, i.id ASC"
            ),
            link_sql!(
                "from_id",
                "to_id",
                "l.relation ASC, l.created_at DESC, i.id ASC"
            ),
        )
    } else {
        (
            link_sql!("to_id", "from_id", "l.relation, i.title, l.to_id"),
            link_sql!("from_id", "to_id", "l.relation, i.title, l.from_id"),
        )
    };

    let map_row = |r: sqlx::postgres::PgRow| ItemLinkDetailRow {
        item_id: r.get("item_id"),
        space: r.get("space"),
        title: r.get("title"),
        external_key: r.get("external_key"),
        version: r.get("version"),
        updated_at: r.get("updated_at"),
        archived_at: r.get("archived_at"),
        relation: r.get("relation"),
        note: r.get("note"),
        created_by: r.get("created_by"),
        created_at: r.get("created_at"),
    };

    let outgoing = sqlx::query(out_sql)
        .bind(item_id)
        .bind(limit)
        .fetch_all(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?
        .into_iter()
        .map(map_row)
        .collect();

    let incoming = sqlx::query(in_sql)
        .bind(item_id)
        .bind(limit)
        .fetch_all(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?
        .into_iter()
        .map(map_row)
        .collect();

    Ok((outgoing, incoming))
}

/// Batch-load active file counts and secret existence (NEVER touching secret data) for a slice of item IDs.
pub async fn load_items_vault_counts(
    tx: &mut Transaction<'_, Postgres>,
    ids: &[Uuid],
) -> Result<ItemsVaultCounts, AppError> {
    if ids.is_empty() {
        return Ok(ItemsVaultCounts::default());
    }

    let file_counts = if can_read_vault(tx).await? {
        sqlx::query(
            "SELECT item_id, COUNT(*)::bigint AS cnt
             FROM vault.active_files WHERE item_id = ANY($1::uuid[]) GROUP BY item_id",
        )
        .bind(ids)
        .fetch_all(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?
        .into_iter()
        .map(|r| (r.get("item_id"), r.get("cnt")))
        .collect()
    } else {
        HashMap::new()
    };

    // Existence-only check via SECURITY DEFINER helper (works even without `vault:read`).
    let secret_ids = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM unnest($1::uuid[]) AS id WHERE context.item_has_secret(id)",
    )
    .bind(ids)
    .fetch_all(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .into_iter()
    .collect();

    Ok(ItemsVaultCounts {
        file_counts,
        secret_ids,
    })
}

/// Load a full item record (current or historical version) with ACLs, optional links, and vault metadata.
pub async fn get_item_detail(
    pools: &DbPools,
    ctx: &TxContext,
    params: GetItemParams,
) -> Result<ItemDetailRecord, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                macro_rules! item_select {
                    ($offset_param:literal, $len_param:literal, $arch_expr:literal, $from_where:literal) => {
                        concat!(
                            "SELECT
                               id, space, title,
                               substring(body FROM ($",
                            $offset_param,
                            "::integer + 1) FOR $",
                            $len_param,
                            "::integer) AS body,
                               char_length(body)::integer AS body_total_chars,
                               tags, external_key, starts_on, ends_on,
                               CASE WHEN ends_on IS NOT NULL
                                 THEN FLOOR(EXTRACT(EPOCH FROM (ends_on - now())) / 86400)::integer
                                 ELSE NULL
                               END AS days_left,
                               version, ",
                            $arch_expr,
                            " AS archived_at,
                               created_by, updated_by, created_at, updated_at,
                               context.my_item_access(id) AS my_access_level,
                               (pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
                                AND context.has_scope('vault:read')) AS can_access_vault,
                               context.item_has_secret(id) AS has_secret, context.secret_file_names(id) AS secret_files
                             FROM ",
                            $from_where
                        )
                    };
                }

                let row = match params.lookup {
                    ItemLookup::ById {
                        id,
                        include_archived,
                    } => sqlx::query(item_select!(
                        "2",
                        "3",
                        "archived_at",
                        "context.items WHERE id = $1::uuid AND ($4::boolean OR archived_at IS NULL)"
                    ))
                    .bind(id)
                    .bind(params.body_offset)
                    .bind(params.max_body_chars)
                    .bind(include_archived)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?,
                    ItemLookup::ByExternalKey {
                        space,
                        external_key,
                    } => sqlx::query(item_select!(
                        "3",
                        "4",
                        "NULL::timestamptz",
                        "context.active_items WHERE space = $1 AND external_key = $2"
                    ))
                    .bind(space)
                    .bind(external_key)
                    .bind(params.body_offset)
                    .bind(params.max_body_chars)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?,
                }
                .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Item not found."))?;

                let item_id: Uuid = row.get("id");
                let latest_version: i32 = row.get("version");
                let my_access_level: i16 = row.get("my_access_level");
                let can_access_vault: bool = row.get("can_access_vault");
                let has_secret_flag: bool = row.get("has_secret");

                let (members, circles) =
                    load_item_acl_rows(tx, item_id, params.member_order).await?;
                let (outgoing_links, incoming_links) = if params.include_links {
                    load_item_links_by_dir(tx, item_id, false, params.links_limit).await?
                } else {
                    (Vec::new(), Vec::new())
                };

                // Only query vault.* when caller has vault schema USAGE and `vault:read` scope.
                // `has_secret` is already resolved via `context.item_has_secret(id)` even without `vault:read`.
                let (secret_privileges, secret_version, has_secret, files) = if can_access_vault {
                    let files =
                        load_item_files(tx, item_id, params.files_newest_first, params.files_limit)
                            .await?;
                    if params.include_secret_privileges {
                        let privs = vault_secret_privileges(tx).await?;
                        let sec_ver: Option<i32> = if privs.can_select_secrets {
                            sqlx::query_scalar(
                                "SELECT version FROM vault.secrets WHERE item_id = $1::uuid",
                            )
                            .bind(item_id)
                            .fetch_optional(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?
                        } else {
                            None
                        };
                        (privs, sec_ver, Some(has_secret_flag), files)
                    } else {
                        (
                            VaultSecretPrivileges::default(),
                            None,
                            Some(has_secret_flag),
                            files,
                        )
                    }
                } else {
                    (
                        VaultSecretPrivileges::default(),
                        None,
                        Some(has_secret_flag),
                        Vec::new(),
                    )
                };

                let mut rec = ItemDetailRecord {
                    id: item_id,
                    space: row.get("space"),
                    title: row.get("title"),
                    body: row.get("body"),
                    body_total_chars: row.get("body_total_chars"),
                    tags: row.get("tags"),
                    external_key: row.get("external_key"),
                    starts_on: row.get("starts_on"),
                    ends_on: row.get("ends_on"),
                    days_left: row.get("days_left"),
                    version: latest_version,
                    latest_version,
                    is_historical: false,
                    created_by: row.get("created_by"),
                    updated_by: row.get("updated_by"),
                    created_at: row.get("created_at"),
                    updated_at: row.get("updated_at"),
                    archived_at: row.get("archived_at"),
                    changed_at: None,
                    changed_by: None,
                    actor_app: None,
                    change_reason: None,
                    changed_fields: None,
                    my_access_level,
                    can_access_vault,
                    secret_privileges,
                    secret_version,
                    has_secret,
                    secret_files: row.get("secret_files"),
                    members,
                    circles,
                    outgoing_links,
                    incoming_links,
                    files,
                };

                if let Some(req_ver) = params.requested_version {
                    let ver = load_item_version_detail(
                        tx,
                        item_id,
                        req_ver,
                        params.body_offset,
                        params.max_body_chars,
                    )
                    .await?
                    .ok_or_else(|| {
                        AppError::tool(
                            McpErrorCode::NotFound,
                            "Requested item version not found.",
                        )
                    })?;
                    rec.space = ver.space;
                    rec.title = ver.title;
                    rec.body = ver.body;
                    rec.body_total_chars = ver.body_total_chars;
                    rec.tags = ver.tags;
                    rec.starts_on = ver.starts_on;
                    rec.ends_on = ver.ends_on;
                    rec.days_left = ver.days_left;
                    rec.version = ver.version;
                    rec.is_historical = true;
                    rec.archived_at = ver.archived_at;
                    rec.updated_by = ver.changed_by.clone();
                    rec.updated_at = ver.changed_at;
                    rec.changed_at = Some(ver.changed_at);
                    rec.changed_by = Some(ver.changed_by);
                    rec.actor_app = ver.actor_app;
                    rec.change_reason = ver.change_reason;
                    rec.changed_fields = Some(ver.changed_fields);
                }

                Ok(rec)
            })
        })
        .await
}

// ============================================================================
// Archive, Restore & Bulk Archive
// ============================================================================

async fn fetch_item_diag(
    tx: &mut Transaction<'_, Postgres>,
    item_id: Uuid,
) -> Result<sqlx::postgres::PgRow, AppError> {
    sqlx::query(
        "SELECT id, space, title, version, archived_at, updated_at, updated_by,
                context.my_item_access(id) AS my_access
         FROM context.items WHERE id = $1::uuid",
    )
    .bind(item_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .ok_or_else(|| AppError::tool(McpErrorCode::NotFound, "Item not found."))
}

fn version_conflict_err(expected_version: i32, row: &sqlx::postgres::PgRow) -> AppError {
    VersionConflictDetails {
        expected_version,
        current_version: row.get("version"),
        updated_by: row.get("updated_by"),
        updated_at: row.get("updated_at"),
    }
    .into_app_error(None)
}

fn map_archive_row(row: &sqlx::postgres::PgRow, changed: bool) -> ItemArchiveStateResult {
    ItemArchiveStateResult {
        id: row.get("id"),
        space: row.get("space"),
        title: row.get("title"),
        version: row.get("version"),
        archived_at: row.get("archived_at"),
        changed,
    }
}

fn check_archive_diag(
    row: &sqlx::postgres::PgRow,
    archive: bool,
    expected_version: i32,
    owner_msg: &'static str,
) -> Result<Option<ItemArchiveStateResult>, AppError> {
    if row.get::<i16, _>("my_access") < 3 {
        return Err(AppError::tool(McpErrorCode::OwnerAccessRequired, owner_msg));
    }
    let archived_at: Option<DateTime<Utc>> = row.get("archived_at");
    if archive == archived_at.is_some() {
        return Ok(Some(map_archive_row(row, false)));
    }
    if row.get::<i32, _>("version") != expected_version {
        return Err(version_conflict_err(expected_version, row));
    }
    Ok(None)
}

/// Soft-archive (`archive = true`) or restore (`archive = false`) a single item with owner check,
/// idempotency, and optimistic version lock.
pub async fn set_item_archived(
    pools: &DbPools,
    ctx: &TxContext,
    item_id: Uuid,
    expected_version: i32,
    archive: bool,
) -> Result<ItemArchiveStateResult, VersionedMutationError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let (owner_msg, update_sql) = if archive {
                    (
                        "Only a document owner can archive an item.",
                        "UPDATE context.items SET archived_at = now()
                         WHERE id = $1::uuid AND version = $2::integer AND archived_at IS NULL
                         RETURNING id, space, title, version, archived_at",
                    )
                } else {
                    (
                        "Only a document owner can restore an item.",
                        "UPDATE context.items SET archived_at = NULL
                         WHERE id = $1::uuid AND version = $2::integer AND archived_at IS NOT NULL
                         RETURNING id, space, title, version, archived_at",
                    )
                };

                // Plain SELECT first so read-only / non-owner callers get OwnerAccessRequired (403).
                let existing = fetch_item_diag(tx, item_id).await?;
                if let Some(noop) =
                    check_archive_diag(&existing, archive, expected_version, owner_msg)?
                {
                    return Ok(noop);
                }

                let updated = sqlx::query(update_sql)
                    .bind(item_id)
                    .bind(expected_version)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                if let Some(row) = updated {
                    return Ok(map_archive_row(&row, true));
                }

                // Diagnostic re-check on concurrent modification
                let recheck = fetch_item_diag(tx, item_id).await?;
                if let Some(noop) =
                    check_archive_diag(&recheck, archive, expected_version, owner_msg)?
                {
                    return Ok(noop);
                }
                Err(version_conflict_err(expected_version, &recheck))
            })
        })
        .await
        .map_err(VersionedMutationError::from_tx_error)
}

/// Bulk-archive caller-owned items in canonical `ORDER BY id ASC` lock order without leaking
/// non-owned or hidden item existence, and without locking already-archived rows.
pub async fn bulk_archive_items(
    pools: &DbPools,
    ctx: &TxContext,
    dedup_ids: Vec<Uuid>,
    sort_output: bool,
) -> Result<BulkArchiveResult, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                // Plain SELECT first so already-archived rows are classified without acquiring
                // row locks and non-owned/invisible rows remain indistinguishable.
                let owned_rows = sqlx::query(
                    "SELECT id, archived_at IS NOT NULL AS is_archived
                     FROM context.items
                     WHERE id = ANY($1::uuid[]) AND context.my_item_access(id) = 3
                     ORDER BY id ASC",
                )
                .bind(&dedup_ids)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let mut to_archive = Vec::with_capacity(owned_rows.len());
                let mut already_archived_set = HashSet::new();
                for row in owned_rows {
                    let id: Uuid = row.get("id");
                    if row.get::<bool, _>("is_archived") {
                        already_archived_set.insert(id);
                    } else {
                        to_archive.push(id);
                    }
                }

                let archived_set: HashSet<Uuid> = if !to_archive.is_empty() {
                    // Lock and archive strictly active caller-owned candidates in canonical `id ASC` order.
                    let updated: HashSet<Uuid> = sqlx::query_scalar::<_, Uuid>(
                        "WITH locked AS (
                           SELECT id
                           FROM context.items
                           WHERE id = ANY($1::uuid[])
                             AND archived_at IS NULL
                             AND context.my_item_access(id) = 3
                           ORDER BY id ASC
                           FOR UPDATE
                         )
                         UPDATE context.items i
                         SET archived_at = now()
                         FROM locked
                         WHERE i.id = locked.id
                         RETURNING i.id",
                    )
                    .bind(&to_archive)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                    .into_iter()
                    .collect();

                    // Re-classify any candidate missed due to a concurrent archive or ownership change.
                    let missed: Vec<Uuid> = to_archive
                        .into_iter()
                        .filter(|id| !updated.contains(id))
                        .collect();
                    if !missed.is_empty() {
                        let recheck_archived: Vec<Uuid> = sqlx::query_scalar(
                            "SELECT id
                             FROM context.items
                             WHERE id = ANY($1::uuid[])
                               AND archived_at IS NOT NULL
                               AND context.my_item_access(id) = 3",
                        )
                        .bind(&missed)
                        .fetch_all(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                        already_archived_set.extend(recheck_archived);
                    }

                    updated
                } else {
                    HashSet::new()
                };

                let mut archived_ids = Vec::with_capacity(archived_set.len());
                let mut already_archived_ids = Vec::with_capacity(already_archived_set.len());
                let mut skipped_ids = Vec::new();
                for id in dedup_ids {
                    if archived_set.contains(&id) {
                        archived_ids.push(id);
                    } else if already_archived_set.contains(&id) {
                        already_archived_ids.push(id);
                    } else {
                        skipped_ids.push(id);
                    }
                }
                if sort_output {
                    archived_ids.sort();
                    already_archived_ids.sort();
                    skipped_ids.sort();
                }

                Ok(BulkArchiveResult {
                    archived_ids,
                    already_archived_ids,
                    skipped_ids,
                })
            })
        })
        .await
}

// ============================================================================
// Item Links
// ============================================================================

async fn require_item_visible(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    err_msg: &'static str,
) -> Result<(), AppError> {
    let exists: Option<i32> = sqlx::query_scalar("SELECT 1 FROM context.items WHERE id = $1::uuid")
        .bind(id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;
    if exists.is_none() {
        return Err(AppError::tool(McpErrorCode::NotFound, err_msg));
    }
    Ok(())
}

/// Create or update an explicit typed directional link in `context.item_links`.
pub async fn upsert_item_link(
    pools: &DbPools,
    ctx: &TxContext,
    from_id: Uuid,
    to_id: Uuid,
    relation: String,
    note: String,
    reject_archived_source: bool,
) -> Result<ItemLinkMutationResult, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let from_row = sqlx::query(
                    "SELECT archived_at IS NOT NULL AS is_archived,
                            context.my_item_access(id) AS my_access
                     FROM context.items WHERE id = $1::uuid",
                )
                .bind(from_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| {
                    AppError::tool(McpErrorCode::NotFound, "Source item `from_id` not found.")
                })?;

                if from_row.get::<i16, _>("my_access") < 2 {
                    return Err(AppError::tool(
                        McpErrorCode::WriteAccessDenied,
                        "You need write or owner access on `from_id` to manage its outgoing links.",
                    ));
                }

                if reject_archived_source {
                    if from_row.get::<bool, _>("is_archived") {
                        return Err(AppError::tool(
                            McpErrorCode::ItemArchived,
                            "Cannot add links on an archived item.",
                        ));
                    }
                    lock_active_item_for_share(
                        tx,
                        from_id,
                        "Cannot add links on an archived item.",
                    )
                    .await?;
                }

                require_item_visible(tx, to_id, "Target item `to_id` not found.").await?;

                // PostgreSQL 18 `RETURNING old/new` atomically reports whether the link was inserted or modified.
                let row = sqlx::query(
                    "INSERT INTO context.item_links (from_id, to_id, relation, note)
                     VALUES ($1::uuid, $2::uuid, $3, $4)
                     ON CONFLICT (from_id, to_id, relation) DO UPDATE SET note = EXCLUDED.note
                     RETURNING from_id, to_id, relation, note, created_by, created_at,
                               (old.note IS DISTINCT FROM new.note) AS changed",
                )
                .bind(from_id)
                .bind(to_id)
                .bind(&relation)
                .bind(&note)
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                Ok(ItemLinkMutationResult {
                    from_id: row.get("from_id"),
                    to_id: row.get("to_id"),
                    relation: row.get("relation"),
                    note: row.get("note"),
                    created_by: row.get("created_by"),
                    created_at: row.get("created_at"),
                    changed: row.get("changed"),
                })
            })
        })
        .await
}

/// Remove an explicit typed directional link from `context.item_links`.
pub async fn delete_item_link(
    pools: &DbPools,
    ctx: &TxContext,
    from_id: Uuid,
    to_id: Uuid,
    relation: String,
    check_to_id_first: bool,
    check_to_id_after: bool,
) -> Result<(), AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                if check_to_id_first {
                    require_item_visible(tx, to_id, "Item not found.").await?;
                }

                let from_access: Option<i16> = sqlx::query_scalar(
                    "SELECT context.my_item_access(id) FROM context.items WHERE id = $1::uuid",
                )
                .bind(from_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                match from_access {
                    None => {
                        return Err(AppError::tool(
                            McpErrorCode::NotFound,
                            "Source item `from_id` not found.",
                        ));
                    }
                    Some(acc) if acc < 2 => {
                        return Err(AppError::tool(
                            McpErrorCode::WriteAccessDenied,
                            "You need write or owner access on the source item to remove this link.",
                        ));
                    }
                    Some(_) => {}
                }

                if check_to_id_after {
                    require_item_visible(tx, to_id, "Target item `to_id` not found.").await?;
                }

                let res = sqlx::query(
                    "DELETE FROM context.item_links
                     WHERE from_id = $1::uuid AND to_id = $2::uuid AND relation = $3",
                )
                .bind(from_id)
                .bind(to_id)
                .bind(&relation)
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                if res.rows_affected() == 0 {
                    return Err(AppError::tool(McpErrorCode::NotFound, "Link not found."));
                }
                Ok(())
            })
        })
        .await
}
