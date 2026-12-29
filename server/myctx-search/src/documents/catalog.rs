//! Overview counts, tags and prefixes under the caller's RLS policies.
use std::collections::{HashMap, HashSet};

use jiff::Timestamp;
use myctx_access::{MyCircleRow, check_access_once, load_my_circles, load_whoami};
use myctx_caller::{Caller, ServiceError};
use myctx_db::tx::UserTx;
use myctx_db::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};
use myctx_types::{RecordKind, RecordPrefix, RecordUuid, SpaceName};
use sqlx::Row;

use crate::Search;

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

pub async fn overview(
    Search { pools, .. }: &Search,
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
    Search { pools, .. }: &Search,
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
pub struct RecentRecordRow {
    pub id: RecordUuid,
    pub kind: RecordKind,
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

/// Load the ten records in use that changed last, in a space or linked to that circle. Files on a document that the
/// caller can find are left out, because one mail can bring many.
pub async fn load_recent_records(
    tx: &mut UserTx,
    space: Option<&str>,
) -> Result<Vec<RecentRecordRow>, ServiceError> {
    sqlx::query(
        "SELECT r.id, r.kind, r.space, r.title, r.tags,
                context.record_key(r.id, r.space, r.external_key) AS external_key,
                r.ends_on, r.revision, r.updated_at
         FROM context.records r
         WHERE r.archived_at IS NULL AND r.deleted_at IS NULL
           AND ($1::text IS NULL OR r.space = $1 OR EXISTS (
                 SELECT FROM context.record_circles c WHERE c.record_id = r.id AND c.circle = $1))
           AND NOT EXISTS (
                 SELECT FROM context.record_links l WHERE l.to_id = r.id AND l.relation = 'attachment')
         ORDER BY r.updated_at DESC, r.id DESC
         LIMIT 10",
    )
    .bind(space)
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?
    .into_iter()
    .map(|r| {
        Ok(RecentRecordRow {
            id: r.entity_uuid("id")?,
            kind: r.validated("kind")?,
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

/// Load the next ten documents and files that expire within [`super::DEFAULT_EXPIRING_DAYS`], and whether there are more.
pub async fn load_expiring_soon(
    tx: &mut UserTx,
    space: Option<&str>,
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
    .bind(super::DEFAULT_EXPIRING_DAYS)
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
