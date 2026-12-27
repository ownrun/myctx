pub mod catalog;
pub mod history;
pub mod relations;
pub mod save;

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::time::Instant;

use jiff::Timestamp;
use myctx_config::{Config, EmbeddingMode};
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::{RowEntityUuid, RowTimestamp, RowValidated, to_raw_uuids};
pub use myctx_types::DocumentSortOrder;
use myctx_types::{
    AclRole, DocumentUuid, FieldVersionUuid, FileUuid, LinkRelation, OriginFilter, SearchMatch,
    SecretFileRef, SourcePrefix, SpaceName,
};
use serde::Serialize;
use sqlx::{Postgres, Row, Transaction};

use crate::{
    DocumentCircleRow, DocumentMemberRow, MemberOrder, RawFileRow, VaultSecretPrivileges,
    VersionConflictDetails, VersionedMutationError, access_role, can_read_vault,
    load_document_acl_rows, load_document_files, lock_active_document_for_share,
    vault_secret_privileges,
};

/// An instruction for the final, version-checked read. Never includes body text.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum SearchPreview {
    Headline { terms: String },
    Title,
    Browse,
    Passage { start_char: i32, end_char: i32 },
}

/// Unified row returned by search, expiring, and browse document queries.
#[derive(Debug, Clone)]
pub struct DocumentListRow {
    pub id: DocumentUuid,
    pub space: SpaceName,
    pub title: String,
    pub snippet: Option<String>,
    pub(crate) preview: Option<SearchPreview>,
    // Internal search hints must never be serialized as public matches.
    pub(crate) evidence: Option<serde_json::Value>,
    pub(crate) semantic_evidence: Option<serde_json::Value>,
    pub tags: Vec<String>,
    pub external_key: Option<String>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    pub days_left: Option<i32>,
    pub version: i32,
    pub updated_at: Timestamp,
    pub updated_by: String,
    pub archived_at: Option<Timestamp>,
    pub my_access: Option<AclRole>,
    pub(crate) exact_title: bool,
    pub score: Option<f64>,
    pub match_type: Option<String>,
    pub matches: Option<Vec<SearchMatch>>,
}

impl DocumentListRow {
    fn needs_preview(&self) -> bool {
        self.preview.is_some() || self.evidence.is_some() || self.semantic_evidence.is_some()
    }
}

pub const MAX_EXPIRING_FILTER_DAYS: i32 = 3_650;
pub const DEFAULT_EXPIRING_DAYS: i32 = 90;

/// Expiry window filter for `query_search_documents`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiringSearchFilter {
    /// Console semantics matching `context.expiring_soon`: `days_left <= days`, excluding overdue `'travel'` documents.
    ConsoleWindow { days: i32 },
    /// MCP semantics: `ends_on <= now() + make_interval(days => days)` with optional overdue inclusion.
    McpWindow { days: i32, include_overdue: bool },
}

/// Shared retrieval window for console pagination and hybrid rank fusion.
/// Matches the upper bound of context.search.
pub const SEARCH_CANDIDATES: i32 = 100;

/// Parameters for `query_search_documents`.
#[derive(Clone)]
pub struct SearchDocumentsQuery {
    pub query: Option<String>,
    pub space: Option<String>,
    pub tags: Option<Vec<String>>,
    pub include_archived: bool,
    pub sql_limit: i32,
    pub expiring: Option<ExpiringSearchFilter>,
    pub origin: Option<OriginFilter>,
    pub source_prefix: Option<SourcePrefix>,
    pub sort: DocumentSortOrder,
}

/// Parameters for `query_expiring_documents` (`context.expiring_soon`).
pub struct ExpiringDocumentsQuery<'a> {
    pub days: i32,
    pub include_overdue: bool,
    pub include_snippet: bool,
    pub space: Option<&'a str>,
    pub tags: Option<&'a [String]>,
    pub origin: Option<OriginFilter>,
    pub source_prefix: Option<&'a SourcePrefix>,
    pub sort: DocumentSortOrder,
    pub limit: i64,
    pub offset: i64,
}

/// Parameters for `query_browse_documents` (`context.documents`).
pub struct BrowseDocumentsQuery<'a> {
    pub include_archived: bool,
    pub space: Option<&'a str>,
    pub tags: Option<&'a [String]>,
    pub origin: Option<OriginFilter>,
    pub source_prefix: Option<&'a SourcePrefix>,
    pub sort: DocumentSortOrder,
    pub limit: i64,
    pub offset: i64,
}

/// Lookup key for fetching a document.
#[derive(Debug, Clone)]
pub enum DocumentLookup {
    ById {
        id: DocumentUuid,
        include_archived: bool,
    },
    ByExternalKey {
        space: String,
        external_key: String,
    },
}

/// Parameters for `get_document_detail`.
#[derive(Debug, Clone)]
pub struct GetDocumentParams {
    pub lookup: DocumentLookup,
    pub body_offset: i32,
    pub max_body_chars: i32,
    pub requested_version: Option<i32>,
    pub member_order: MemberOrder,
    pub include_links: bool,
    pub files_newest_first: bool,
    pub focus_file: Option<FileUuid>,
    pub include_secret_privileges: bool,
}

/// Typed directional link row joined with its target/source document metadata.
#[derive(Debug, Clone)]
pub struct DocumentLinkDetailRow {
    pub document_id: DocumentUuid,
    pub space: SpaceName,
    pub title: String,
    pub external_key: Option<String>,
    pub version: i32,
    pub updated_at: Timestamp,
    pub archived_at: Option<Timestamp>,
    pub relation: LinkRelation,
    pub note: String,
    pub created_by: String,
    pub created_at: Timestamp,
}

/// Historical version snapshot row from `context.document_versions`.
#[derive(Debug, Clone)]
pub struct DocumentVersionDetailRow {
    pub version: i32,
    pub changed_at: Timestamp,
    pub changed_by: String,
    pub actor_app: Option<String>,
    pub change_reason: Option<String>,
    pub changed_fields: Vec<String>,
    pub space: SpaceName,
    pub title: String,
    pub body: String,
    pub body_total_chars: i32,
    pub tags: Vec<String>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    pub days_left: Option<i32>,
    pub archived_at: Option<Timestamp>,
}

/// Complete document detail record returned by `get_document_detail`.
#[derive(Debug, Clone)]
pub struct DocumentDetailRecord {
    pub id: DocumentUuid,
    pub space: SpaceName,
    pub title: String,
    pub body: String,
    pub body_total_chars: i32,
    pub tags: Vec<String>,
    pub external_key: Option<String>,
    pub starts_on: Option<Timestamp>,
    pub ends_on: Option<Timestamp>,
    pub days_left: Option<i32>,
    pub version: i32,
    pub latest_version: i32,
    pub is_historical: bool,
    pub created_by: String,
    pub updated_by: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub archived_at: Option<Timestamp>,
    pub changed_at: Option<Timestamp>,
    pub changed_by: Option<String>,
    pub actor_app: Option<String>,
    pub change_reason: Option<String>,
    pub changed_fields: Option<Vec<String>>,
    pub my_access: AclRole,
    pub can_access_vault: bool,
    pub secret_privileges: VaultSecretPrivileges,
    pub field_entries: SecretFields,
    pub has_secret: Option<bool>,
    pub secret_files: Vec<SecretFileRef>,
    pub secret_fields: Vec<String>,
    pub members: Vec<DocumentMemberRow>,
    pub circles: Vec<DocumentCircleRow>,
    pub outgoing_links: Vec<DocumentLinkDetailRow>,
    pub incoming_links: Vec<DocumentLinkDetailRow>,
    pub files: Vec<RawFileRow>,
}

/// The secret fields that the caller can open. Only loaded for the console.
#[derive(Debug, Clone, Default)]
pub struct SecretFields {
    pub current: Vec<FieldVersionUuid>,
    /// Also true if only earlier versions are left.
    pub any: bool,
}

/// Outcome of `archive_document` or `restore_document`.
#[derive(Debug, Clone)]
pub struct DocumentArchiveStateResult {
    pub id: DocumentUuid,
    pub space: SpaceName,
    pub title: String,
    pub version: i32,
    pub archived_at: Option<Timestamp>,
    pub changed: bool,
}

/// Outcome of `bulk_archive_documents`.
#[derive(Debug, Clone)]
pub struct BulkArchiveResult {
    pub archived_ids: Vec<DocumentUuid>,
    pub already_archived_ids: Vec<DocumentUuid>,
    pub skipped_ids: Vec<DocumentUuid>,
}

/// Outcome of `upsert_document_link`.
#[derive(Debug, Clone)]
pub struct DocumentLinkMutationResult {
    pub from_id: DocumentUuid,
    pub to_id: DocumentUuid,
    pub relation: LinkRelation,
    pub note: String,
    pub created_by: String,
    pub created_at: Timestamp,
    pub changed: bool,
}

/// Batch vault attachment counts and secret presence for a list of document IDs.
#[derive(Debug, Default)]
pub struct DocumentsVaultCounts {
    pub file_counts: HashMap<DocumentUuid, i64>,
    pub secret_ids: HashSet<DocumentUuid>,
}

// ============================================================================
// Search, Expiring & Browse Queries
// ============================================================================

pub(crate) fn map_document_list_row(
    r: sqlx::postgres::PgRow,
    with_search_meta: bool,
) -> Result<DocumentListRow, AppError> {
    Ok(DocumentListRow {
        id: r.entity_uuid("id")?,
        space: r.validated("space")?,
        title: r.get("title"),
        snippet: if with_search_meta {
            None
        } else {
            r.get("snippet")
        },
        preview: None,
        evidence: None,
        semantic_evidence: None,
        tags: r.get("tags"),
        external_key: r.get("external_key"),
        starts_on: r.opt_timestamp("starts_on"),
        ends_on: r.opt_timestamp("ends_on"),
        days_left: r.get("days_left"),
        version: r.get("version"),
        updated_at: r.timestamp("updated_at"),
        updated_by: r.get("updated_by"),
        archived_at: r.opt_timestamp("archived_at"),
        my_access: AclRole::from_level(r.get("my_access_level")),
        exact_title: with_search_meta && r.get("exact_title"),
        score: if with_search_meta {
            Some(r.get("score"))
        } else {
            None
        },
        matches: None,
        match_type: if with_search_meta {
            Some(r.get("match_type"))
        } else {
            None
        },
    })
}

/// Both clients rank the same hybrid candidates before applying page limits.
/// Only rows in `preview_range` get snippets, excluding pagination lookahead.
/// Each branch uses its own short user transaction. No connection is held
/// waiting for the encoder, even when the pool has only one connection.
pub async fn query_search_documents(
    pools: &DbPools,
    ctx: &TxContext,
    cfg: &Config,
    mut q: SearchDocumentsQuery,
    preview_range: Range<usize>,
) -> Result<Vec<DocumentListRow>, AppError> {
    let plain = q
        .query
        .as_deref()
        .is_some_and(crate::embeddings::plain_text);
    let mode = if plain
        && q.expiring.is_none()
        && q.origin.is_none()
        && q.source_prefix.is_none()
        && q.sort == DocumentSortOrder::Relevance
    {
        cfg.embeddings.mode
    } else {
        EmbeddingMode::Off
    };
    let limit = q.sql_limit as usize;
    if mode == EmbeddingMode::Hybrid {
        q.sql_limit = SEARCH_CANDIDATES;
    }
    let keywords = q.clone();
    let query = q.query.clone();
    let start = Instant::now();
    let mut semantic_times = crate::embeddings::QueryTimes::default();
    let mut keyword_us = None;
    let mut access_us = None;
    let lexical = async {
        let started = Instant::now();
        let result = pools
            .with_user_tx(ctx, move |tx| {
                Box::pin(async move { lexical_with_timing(tx, &keywords, plain).await })
            })
            .await;
        keyword_us = Some(started.elapsed().as_micros() as u64);
        let (rows, access) = result?;
        access_us = access;
        Ok::<_, AppError>(rows)
    };
    let semantic = crate::embeddings::search(cfg, pools, ctx, q, &mut semantic_times);
    let mut preview_us = None;
    let result = async {
        let mut rows = match mode {
            EmbeddingMode::Off => lexical.await?,
            EmbeddingMode::Fallback => {
                let rows = lexical.await?;
                if rows.is_empty() {
                    semantic.await
                } else {
                    rows
                }
            }
            EmbeddingMode::Hybrid => {
                let (rows, dense) = tokio::join!(lexical, semantic);
                crate::embeddings::fuse(rows?, dense, limit)
            }
        };

        // Preserve the complete candidate list for facets and pagination, but
        // never render off-page hits or the extra row used to detect more hits.
        let end = preview_range.end.min(rows.len());
        let Some(page) = rows.get_mut(preview_range.start..end) else {
            return Ok(rows);
        };
        if page.iter().any(DocumentListRow::needs_preview) {
            let started = Instant::now();
            let page = pools
                .with_user_tx(ctx, move |tx| {
                    Box::pin(async move {
                        load_search_previews(
                            tx,
                            &mut rows[preview_range.start..end],
                            query.as_deref(),
                        )
                        .await?;
                        Ok(rows)
                    })
                })
                .await;
            preview_us = Some(started.elapsed().as_micros() as u64);
            return page;
        }
        Ok(rows)
    }
    .await;

    // Opt-in diagnostics. Never attach the query, IDs, terms or encoder responses.
    // Hybrid branches overlap. Access time is a subset of keyword time.
    tracing::debug!(
        target: "myctx::search",
        mode = ?mode,
        success = result.is_ok(),
        total_us = start.elapsed().as_micros() as u64,
        keyword_us, access_us,
        readiness_us = semantic_times.readiness.map(|d| d.as_micros() as u64),
        budget_us = semantic_times.budget.map(|d| d.as_micros() as u64),
        encode_us = semantic_times.encode.map(|d| d.as_micros() as u64),
        scoring_us = semantic_times.scoring.map(|d| d.as_micros() as u64),
        semantic = semantic_times.outcome,
        profile = semantic_times.profile,
        preview_us,
        "document search"
    );
    result
}

/// Fetch document snippets and attachment evidence for the final page together.
/// Access revoked or a version changed since ranking leaves the snippet absent.
pub async fn load_search_previews(
    tx: &mut Transaction<'_, Postgres>,
    rows: &mut [DocumentListRow],
    query: Option<&str>,
) -> Result<(), AppError> {
    #[derive(Serialize)]
    struct Request {
        id: DocumentUuid,
        version: i32,
        #[serde(flatten)]
        preview: Option<SearchPreview>,
        evidence: Option<serde_json::Value>,
        semantic_evidence: Option<serde_json::Value>,
    }

    let requests: Vec<_> = rows
        .iter_mut()
        .filter(|row| row.needs_preview())
        .map(|row| Request {
            id: row.id,
            version: row.version,
            preview: row.preview.take(),
            evidence: row.evidence.take(),
            semantic_evidence: row.semantic_evidence.take(),
        })
        .collect();
    if requests.is_empty() {
        return Ok(());
    }
    let mut previews: HashMap<DocumentUuid, _> = sqlx::query(include_str!("search_previews.sql"))
        .bind(sqlx::types::Json(requests))
        .bind(query)
        .bind(myctx_types::FILE_EXTRACTOR_VERSION)
        .bind(myctx_types::IMPORTED_OCR_VERSION)
        .fetch_all(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?
        .into_iter()
        .map(|r| Ok((r.entity_uuid("id")?, r)))
        .collect::<Result<HashMap<_, _>, AppError>>()?;
    rows.iter_mut()
        .try_for_each(|row| -> Result<(), AppError> {
            if let Some(preview) = previews.remove(&row.id) {
                row.snippet = preview.get("snippet");
                if let Some(raw_matches) = preview.get::<Option<serde_json::Value>, _>("matches") {
                    let parsed = parse_search_matches(raw_matches)?;
                    let previous = row.matches.take();
                    row.matches = parsed;
                    crate::embeddings::merge_targets(row, previous);
                }
                // Preserve keyword order and let semantic hits fill missing pages.
                let semantic = preview
                    .get::<Option<serde_json::Value>, _>("semantic_matches")
                    .map(parse_search_matches)
                    .transpose()?
                    .flatten();
                crate::embeddings::merge_targets(row, semantic);
            }
            Ok(())
        })?;
    Ok(())
}

fn parse_search_matches(raw: serde_json::Value) -> Result<Option<Vec<SearchMatch>>, AppError> {
    let serde_json::Value::Array(arr) = raw else {
        return Err(AppError::Internal(anyhow::anyhow!(
            "unexpected non-array search matches payload from database"
        )));
    };
    let parsed: Vec<SearchMatch> = arr
        .into_iter()
        .map(serde_json::from_value::<SearchMatch>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| {
            AppError::Internal(anyhow::anyhow!(
                "invalid search match payload from database: {err}"
            ))
        })?;
    Ok((!parsed.is_empty()).then_some(parsed))
}

/// Execute the keyword branch in the caller's transaction. The grant
/// lookup is shared only within this statement.
pub async fn query_lexical_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    q: &SearchDocumentsQuery,
    plain: bool,
) -> Result<Vec<DocumentListRow>, AppError> {
    lexical_with_timing(tx, q, plain)
        .await
        .map(|(rows, _)| rows)
}

async fn lexical_with_timing(
    tx: &mut Transaction<'_, Postgres>,
    q: &SearchDocumentsQuery,
    plain: bool,
) -> Result<(Vec<DocumentListRow>, Option<i64>), AppError> {
    let (expiring_days, include_overdue, console_window) = match q.expiring {
        None => (None, false, false),
        Some(ExpiringSearchFilter::ConsoleWindow { days }) => (Some(days), true, true),
        Some(ExpiringSearchFilter::McpWindow {
            days,
            include_overdue,
        }) => (Some(days), include_overdue, false),
    };

    let rows = sqlx::query(include_str!("search_documents.sql"))
        .bind(q.query.as_deref())
        .bind(q.space.as_deref())
        .bind(q.tags.as_deref())
        .bind(q.include_archived)
        .bind(q.sql_limit)
        .bind(expiring_days)
        .bind(include_overdue)
        .bind(console_window)
        .bind(q.origin.map(OriginFilter::as_str))
        .bind(
            q.source_prefix
                .as_ref()
                .map(SourcePrefix::email_external_key_prefix),
        )
        .bind(myctx_types::FILE_EXTRACTOR_VERSION)
        .bind(plain)
        .bind(q.sort.as_str())
        .fetch_all(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;

    let access_us = rows.first().map(|r| r.get("access_us"));
    let hits = rows
        .into_iter()
        .map(|r| -> Result<DocumentListRow, AppError> {
            let terms: Option<String> = r.get("terms");
            let raw_evidence: Option<serde_json::Value> = r.get("matches");
            let mut row = map_document_list_row(r, true)?;
            if let Some(serde_json::Value::Array(hints)) = raw_evidence {
                if hints.iter().any(|hit| hit["kind"] == "file") {
                    // Only ordinary files need a second read. Keep the protected
                    // names already authorized by ranking, just as for a result
                    // with no ordinary file. Preserve the complete hint order
                    // for the successful read and subsequent semantic merge.
                    let names: Vec<SearchMatch> = hints
                        .iter()
                        .filter(|hit| {
                            matches!(hit["kind"].as_str(), Some("secret_file" | "secret_field"))
                        })
                        .cloned()
                        .map(serde_json::from_value::<SearchMatch>)
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|err| {
                            AppError::Internal(anyhow::anyhow!(
                                "invalid protected search match from database: {err}"
                            ))
                        })?;
                    row.evidence = Some(serde_json::Value::Array(hints));
                    if !names.is_empty() {
                        row.matches = Some(names);
                    }
                } else {
                    row.matches = parse_search_matches(serde_json::Value::Array(hints))?;
                }
            }
            row.preview = match (terms, row.match_type.as_deref()) {
                (Some(terms), _) => Some(SearchPreview::Headline { terms }),
                (None, Some("title+fts")) => Some(SearchPreview::Title),
                (None, Some("filter")) => Some(SearchPreview::Browse),
                _ => None,
            };
            Ok(row)
        })
        .collect::<Result<Vec<_>, AppError>>()?;
    Ok((hits, access_us))
}

/// Execute `context.expiring_soon` (joined with `context.documents` only when snippets or extra filters/sorts are needed).
pub async fn query_expiring_documents(
    tx: &mut Transaction<'_, Postgres>,
    q: &ExpiringDocumentsQuery<'_>,
) -> Result<Vec<DocumentListRow>, AppError> {
    if !q.include_snippet
        && q.origin.is_none()
        && q.source_prefix.is_none()
        && matches!(
            q.sort,
            DocumentSortOrder::Expiring | DocumentSortOrder::Relevance
        )
    {
        let rows = sqlx::query(
            "SELECT
               e.id, e.space, e.title,
               NULL::text AS snippet,
               e.tags, NULL::text AS external_key, e.starts_on, e.ends_on, e.days_left,
               0::integer AS version, e.updated_at, ''::text AS updated_by,
               NULL::timestamptz AS archived_at,
               context.my_document_access(e.id) AS my_access_level
             FROM context.expiring_soon e
             WHERE e.days_left <= $1
               AND ($2::boolean OR e.days_left >= 0)
               AND ($3::text IS NULL OR e.space = $3 OR EXISTS (
                     SELECT 1 FROM context.document_circles ic
                     WHERE ic.document_id = e.id AND ic.circle = $3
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

        return rows
            .into_iter()
            .map(|r| map_document_list_row(r, false))
            .collect();
    }

    macro_rules! expiring_sql {
        ($snippet:literal, $order:literal) => {
            concat!(
                "SELECT
                   e.id, e.space, e.title, ",
                $snippet,
                " AS snippet,
                   e.tags, context.document_key(i.id, i.space, i.external_key) AS external_key, e.starts_on, e.ends_on, e.days_left,
                   i.version, e.updated_at, context.person_name(i.updated_by) AS updated_by, i.archived_at,
                   context.my_document_access(i.id) AS my_access_level
                 FROM context.expiring_soon e
                 JOIN context.documents i ON i.id = e.id
                 WHERE e.days_left <= $1
                   AND ($2::boolean OR e.days_left >= 0)
                   AND ($3::text IS NULL OR e.space = $3 OR EXISTS (
                         SELECT 1 FROM context.document_circles ic
                         WHERE ic.document_id = e.id AND ic.circle = $3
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
                DocumentSortOrder::Expiring | DocumentSortOrder::Relevance => {
                    expiring_sql!($snippet, "e.ends_on ASC, e.id ASC")
                }
                DocumentSortOrder::Updated => {
                    expiring_sql!($snippet, "i.updated_at DESC, i.id DESC")
                }
                DocumentSortOrder::Created => {
                    expiring_sql!($snippet, "i.created_at DESC, i.id DESC")
                }
                DocumentSortOrder::Title => expiring_sql!($snippet, "lower(i.title) ASC, i.id ASC"),
                DocumentSortOrder::Version => {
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
        .bind(q.origin.map(OriginFilter::as_str))
        .bind(q.source_prefix.map(SourcePrefix::email_external_key_prefix))
        .bind(q.limit)
        .bind(q.offset)
        .fetch_all(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;

    rows.into_iter()
        .map(|r| map_document_list_row(r, false))
        .collect()
}

/// Execute browse query on `context.documents` with space/circle, tag, origin, and sort filters.
pub async fn query_browse_documents(
    tx: &mut Transaction<'_, Postgres>,
    q: &BrowseDocumentsQuery<'_>,
) -> Result<Vec<DocumentListRow>, AppError> {
    macro_rules! browse_sql {
        ($order:literal) => {
            concat!(
                "SELECT
                   i.id, i.space, i.title,
                   left(regexp_replace(i.body, E'[\\r\\n\\t ]+', ' ', 'g'), 240) AS snippet,
                   i.tags, context.document_key(i.id, i.space, i.external_key) AS external_key, i.starts_on, i.ends_on,
                   CASE WHEN i.ends_on IS NOT NULL
                     THEN FLOOR(EXTRACT(EPOCH FROM (i.ends_on - now())) / 86400)::integer
                     ELSE NULL
                   END AS days_left,
                   i.version, i.updated_at, context.person_name(i.updated_by) AS updated_by, i.archived_at,
                   context.my_document_access(i.id) AS my_access_level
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
                 ORDER BY ",
                $order,
                " LIMIT $6 OFFSET $7"
            )
        };
    }

    let sql: &'static str = match q.sort {
        DocumentSortOrder::Updated | DocumentSortOrder::Relevance => {
            browse_sql!("i.updated_at DESC, i.id DESC")
        }
        DocumentSortOrder::Created => browse_sql!("i.created_at DESC, i.id DESC"),
        DocumentSortOrder::Title => browse_sql!("lower(i.title) ASC, i.id ASC"),
        DocumentSortOrder::Expiring => {
            browse_sql!("i.ends_on ASC NULLS LAST, i.updated_at DESC, i.id DESC")
        }
        DocumentSortOrder::Version => browse_sql!("i.version DESC, i.updated_at DESC, i.id DESC"),
    };

    let rows = sqlx::query(sql)
        .bind(q.include_archived)
        .bind(q.space)
        .bind(q.tags)
        .bind(q.origin.map(OriginFilter::as_str))
        .bind(q.source_prefix.map(SourcePrefix::email_external_key_prefix))
        .bind(q.limit)
        .bind(q.offset)
        .fetch_all(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;

    rows.into_iter()
        .map(|r| map_document_list_row(r, false))
        .collect()
}

// ============================================================================
// Document Detail, Versions, Links & Vault Counts
// ============================================================================

/// Load a single historical version snapshot from `context.document_versions` (omitting `old_data`).
pub async fn load_document_version_detail(
    tx: &mut Transaction<'_, Postgres>,
    document_id: DocumentUuid,
    version: i32,
    body_offset: i32,
    max_body_chars: i32,
) -> Result<Option<DocumentVersionDetailRow>, AppError> {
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
         FROM context.document_versions
         WHERE document_id = $1::uuid AND version = $2::integer
           AND EXISTS (SELECT 1 FROM context.documents WHERE id = $1::uuid)
         ORDER BY changed_at DESC
         LIMIT 1",
    )
    .bind(document_id.as_uuid())
    .bind(version)
    .bind(body_offset)
    .bind(max_body_chars)
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    row.map(|r| {
        Ok(DocumentVersionDetailRow {
            version: r.get("version"),
            changed_at: r.timestamp("changed_at"),
            changed_by: r.get("changed_by"),
            actor_app: r.get("actor_app"),
            change_reason: r.get("change_reason"),
            changed_fields: r.get("changed_fields"),
            space: r.validated("space")?,
            title: r.get("title"),
            body: r.get("body"),
            body_total_chars: r.get("body_total_chars"),
            tags: r.get("tags"),
            starts_on: r.opt_timestamp("starts_on"),
            ends_on: r.opt_timestamp("ends_on"),
            days_left: r.get("days_left"),
            archived_at: r.opt_timestamp("archived_at"),
        })
    })
    .transpose()
}

/// Load outgoing and incoming explicit links from `context.document_links` (two-sided RLS applies).
pub async fn load_document_links_by_dir(
    tx: &mut Transaction<'_, Postgres>,
    document_id: DocumentUuid,
    order_by_created_desc: bool,
) -> Result<(Vec<DocumentLinkDetailRow>, Vec<DocumentLinkDetailRow>), AppError> {
    const MAX_LINKS_PER_DIRECTION: i64 = 50;
    macro_rules! link_sql {
        ($join_col:literal, $where_col:literal, $order:literal) => {
            concat!(
                "SELECT l.relation, l.note, context.person_name(l.created_by) AS created_by, l.created_at,
                        i.id AS document_id, i.space, i.title,
                        context.document_key(i.id, i.space, i.external_key) AS external_key,
                        i.version, i.updated_at, i.archived_at
                 FROM context.document_links l
                 JOIN context.documents i ON i.id = l.",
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

    let map_row = |r: sqlx::postgres::PgRow| -> Result<DocumentLinkDetailRow, AppError> {
        Ok(DocumentLinkDetailRow {
            document_id: r.entity_uuid("document_id")?,
            space: r.validated("space")?,
            title: r.get("title"),
            external_key: r.get("external_key"),
            version: r.get("version"),
            updated_at: r.timestamp("updated_at"),
            archived_at: r.opt_timestamp("archived_at"),
            relation: r.validated("relation")?,
            note: r.get("note"),
            created_by: r.get("created_by"),
            created_at: r.timestamp("created_at"),
        })
    };

    let outgoing = sqlx::query(out_sql)
        .bind(document_id.as_uuid())
        .bind(MAX_LINKS_PER_DIRECTION)
        .fetch_all(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?
        .into_iter()
        .map(map_row)
        .collect::<Result<Vec<_>, AppError>>()?;

    let incoming = sqlx::query(in_sql)
        .bind(document_id.as_uuid())
        .bind(MAX_LINKS_PER_DIRECTION)
        .fetch_all(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?
        .into_iter()
        .map(map_row)
        .collect::<Result<Vec<_>, AppError>>()?;

    Ok((outgoing, incoming))
}

/// Batch-load active file counts and secret existence (NEVER touching secret data) for a slice of document IDs.
pub async fn load_documents_vault_counts(
    tx: &mut Transaction<'_, Postgres>,
    ids: &[DocumentUuid],
) -> Result<DocumentsVaultCounts, AppError> {
    if ids.is_empty() {
        return Ok(DocumentsVaultCounts::default());
    }
    let raw_ids = to_raw_uuids(ids);

    let file_counts = if can_read_vault(tx).await? {
        sqlx::query(
            "SELECT document_id, COUNT(*)::bigint AS cnt
             FROM vault.entries
             WHERE document_id = ANY($1::uuid[]) AND kind = 'file' AND archived_at IS NULL GROUP BY document_id",
        )
        .bind(&raw_ids)
        .fetch_all(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?
        .into_iter()
        .map(|r| Ok((r.entity_uuid("document_id")?, r.get("cnt"))))
        .collect::<Result<HashMap<_, _>, AppError>>()?
    } else {
        HashMap::new()
    };

    // Existence-only check via SECURITY DEFINER helper (works even without `vault:read`).
    let secret_ids = sqlx::query(
        "SELECT id FROM unnest($1::uuid[]) AS id WHERE context.document_has_secret(id)",
    )
    .bind(&raw_ids)
    .fetch_all(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .into_iter()
    .map(|r| r.entity_uuid("id"))
    .collect::<Result<HashSet<_>, AppError>>()?;

    Ok(DocumentsVaultCounts {
        file_counts,
        secret_ids,
    })
}

/// Load a full document record (current or historical version) with ACLs, optional links, and vault metadata.
pub async fn get_document_detail(
    pools: &DbPools,
    ctx: &TxContext,
    params: GetDocumentParams,
) -> Result<DocumentDetailRecord, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(get_document_detail_in_tx(tx, params))
        })
        .await
}

/// Load the document while a caller still holds its write lock.
pub async fn get_document_detail_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    params: GetDocumentParams,
) -> Result<DocumentDetailRecord, AppError> {
    macro_rules! document_select {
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
                   tags, context.document_key(id, space, external_key) AS external_key,
                   starts_on, ends_on,
                   CASE WHEN ends_on IS NOT NULL
                     THEN FLOOR(EXTRACT(EPOCH FROM (ends_on - now())) / 86400)::integer
                     ELSE NULL
                   END AS days_left,
                   version, ",
                $arch_expr,
                " AS archived_at,
                   context.person_name(created_by) AS created_by,
                   context.person_name(updated_by) AS updated_by, created_at, updated_at,
                   context.my_document_access(id) AS my_access_level,
                   context.has_scope('vault:read') AS can_access_vault,
                   context.document_has_secret(id) AS has_secret, context.secret_file_names(id) AS secret_files,
                   context.secret_field_names(id) AS secret_fields
                 FROM ",
                $from_where
            )
        };
    }

    let row = match params.lookup {
        DocumentLookup::ById {
            id,
            include_archived,
        } => sqlx::query(document_select!(
            "2",
            "3",
            "archived_at",
            "context.documents WHERE id = $1::uuid AND ($4::boolean OR archived_at IS NULL)"
        ))
        .bind(id.as_uuid())
        .bind(params.body_offset)
        .bind(params.max_body_chars)
        .bind(include_archived)
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?,
        DocumentLookup::ByExternalKey {
            space,
            external_key,
        } => sqlx::query(document_select!(
            "3",
            "4",
            "NULL::timestamptz",
            "context.active_documents
             WHERE id = (SELECT f.document_id FROM context.find_document_by_key($1, $2) f)"
        ))
        .bind(space)
        .bind(external_key)
        .bind(params.body_offset)
        .bind(params.max_body_chars)
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?,
    }
    .ok_or_else(|| AppError::tool(ErrorCode::NotFound, "Document not found."))?;

    let document_id: DocumentUuid = row.entity_uuid("id")?;
    let latest_version: i32 = row.get("version");
    let my_access = access_role(row.get("my_access_level"));
    let can_access_vault: bool = row.get("can_access_vault");
    let has_secret_flag: bool = row.get("has_secret");

    let (members, circles) = load_document_acl_rows(tx, document_id, params.member_order).await?;
    let (outgoing_links, incoming_links) = if params.include_links {
        load_document_links_by_dir(tx, document_id, false).await?
    } else {
        (Vec::new(), Vec::new())
    };

    // Only query vault.* when caller has vault schema USAGE and `vault:read` scope.
    // `has_secret` is already resolved via `context.document_has_secret(id)` even without `vault:read`.
    let (secret_privileges, field_entries, has_secret, files) = if can_access_vault {
        let files = load_document_files(
            tx,
            document_id,
            params.files_newest_first,
            params.focus_file,
        )
        .await?;
        if params.include_secret_privileges {
            let privs = vault_secret_privileges(tx).await?;
            let versions = sqlx::query(
                "SELECT v.id, v.replaced_at IS NULL AND e.archived_at IS NULL AS current
                 FROM vault.entries e JOIN vault.field_versions v ON v.entry_id = e.id
                 WHERE e.document_id = $1 ORDER BY v.id",
            )
            .bind(document_id.as_uuid())
            .fetch_all(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?;
            let fields = SecretFields {
                any: !versions.is_empty(),
                current: versions
                    .iter()
                    .filter(|row| row.get("current"))
                    .map(|row| row.entity_uuid("id"))
                    .collect::<Result<_, AppError>>()?,
            };
            (privs, fields, Some(has_secret_flag), files)
        } else {
            (
                VaultSecretPrivileges::default(),
                SecretFields::default(),
                Some(has_secret_flag),
                files,
            )
        }
    } else {
        (
            VaultSecretPrivileges::default(),
            SecretFields::default(),
            Some(has_secret_flag),
            Vec::new(),
        )
    };

    let raw_secret_files: serde_json::Value = row.get("secret_files");
    let secret_files: Vec<SecretFileRef> =
        serde_json::from_value(raw_secret_files).map_err(|err| {
            AppError::Internal(anyhow::anyhow!(
                "invalid secret_files payload from context.secret_file_names: {err}"
            ))
        })?;

    let mut rec = DocumentDetailRecord {
        id: document_id,
        space: row.validated("space")?,
        title: row.get("title"),
        body: row.get("body"),
        body_total_chars: row.get("body_total_chars"),
        tags: row.get("tags"),
        external_key: row.get("external_key"),
        starts_on: row.opt_timestamp("starts_on"),
        ends_on: row.opt_timestamp("ends_on"),
        days_left: row.get("days_left"),
        version: latest_version,
        latest_version,
        is_historical: false,
        created_by: row.get("created_by"),
        updated_by: row.get("updated_by"),
        created_at: row.timestamp("created_at"),
        updated_at: row.timestamp("updated_at"),
        archived_at: row.opt_timestamp("archived_at"),
        changed_at: None,
        changed_by: None,
        actor_app: None,
        change_reason: None,
        changed_fields: None,
        my_access,
        can_access_vault,
        secret_privileges,
        field_entries,
        has_secret,
        secret_files,
        secret_fields: row.get("secret_fields"),
        members,
        circles,
        outgoing_links,
        incoming_links,
        files,
    };

    if let Some(req_ver) = params.requested_version {
        let ver = load_document_version_detail(
            tx,
            document_id,
            req_ver,
            params.body_offset,
            params.max_body_chars,
        )
        .await?
        .ok_or_else(|| {
            AppError::tool(ErrorCode::NotFound, "Requested document version not found.")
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
}

/// Apply a partial edit, preserving omitted fields and checking the caller's version.
pub async fn patch_document_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    document_id: DocumentUuid,
    expected_version: i32,
    title: Option<&str>,
    body: Option<&str>,
    tags: Option<&[String]>,
) -> Result<(), AppError> {
    let updated = sqlx::query(
        "UPDATE context.documents
         SET
           title = COALESCE($3::text, title),
           body  = COALESCE($4::text, body),
           tags  = COALESCE($5::text[], tags)
         WHERE id = $1::uuid
           AND version = $2::integer
           AND archived_at IS NULL",
    )
    .bind(document_id.as_uuid())
    .bind(expected_version)
    .bind(title)
    .bind(body)
    .bind(tags)
    .execute(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    if updated.rows_affected() == 1 {
        return Ok(());
    }
    let conflict = refused_edit(tx, document_id, expected_version).await?;
    Err(conflict.into_app_error(Some("Reload and try again.")))
}

/// Why a version-checked edit matched no row. Only a version conflict is returned as `Ok`, so the
/// caller can add its own recovery advice.
async fn refused_edit(
    tx: &mut Transaction<'_, Postgres>,
    document_id: DocumentUuid,
    expected_version: i32,
) -> Result<VersionConflictDetails, AppError> {
    let row = fetch_document_diag(tx, document_id).await?;
    if row.get::<i16, _>("my_access") < 2 {
        return Err(AppError::tool(
            ErrorCode::WriteAccessDenied,
            "You only have read access to this document and cannot edit it.",
        ));
    }
    if row.opt_timestamp("archived_at").is_some() {
        return Err(AppError::tool(
            ErrorCode::DocumentArchived,
            "Document is archived and cannot be edited directly.",
        ));
    }
    Ok(version_conflict(expected_version, &row))
}

// ============================================================================
// Archive, Restore & Bulk Archive
// ============================================================================

async fn fetch_document_diag(
    tx: &mut Transaction<'_, Postgres>,
    document_id: DocumentUuid,
) -> Result<sqlx::postgres::PgRow, AppError> {
    sqlx::query(
        "SELECT id, space, title, version, archived_at, updated_at,
                context.person_name(updated_by) AS updated_by,
                context.my_document_access(id) AS my_access
         FROM context.documents WHERE id = $1::uuid",
    )
    .bind(document_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?
    .ok_or_else(|| AppError::tool(ErrorCode::NotFound, "Document not found."))
}

fn version_conflict(expected_version: i32, row: &sqlx::postgres::PgRow) -> VersionConflictDetails {
    VersionConflictDetails {
        expected_version,
        current_version: row.get("version"),
        updated_by: row.get("updated_by"),
        updated_at: row.timestamp("updated_at"),
    }
}

fn version_conflict_err(expected_version: i32, row: &sqlx::postgres::PgRow) -> AppError {
    version_conflict(expected_version, row).into_app_error(None)
}

fn map_archive_row(
    row: &sqlx::postgres::PgRow,
    changed: bool,
) -> Result<DocumentArchiveStateResult, AppError> {
    Ok(DocumentArchiveStateResult {
        id: row.entity_uuid("id")?,
        space: row.validated("space")?,
        title: row.get("title"),
        version: row.get("version"),
        archived_at: row.opt_timestamp("archived_at"),
        changed,
    })
}

fn check_archive_diag(
    row: &sqlx::postgres::PgRow,
    archive: bool,
    expected_version: i32,
    owner_msg: &'static str,
) -> Result<Option<DocumentArchiveStateResult>, AppError> {
    if row.get::<i16, _>("my_access") < 3 {
        return Err(AppError::tool(ErrorCode::OwnerAccessRequired, owner_msg));
    }
    let archived_at: Option<Timestamp> = row.opt_timestamp("archived_at");
    if archive == archived_at.is_some() {
        return Ok(Some(map_archive_row(row, false)?));
    }
    if row.get::<i32, _>("version") != expected_version {
        return Err(version_conflict_err(expected_version, row));
    }
    Ok(None)
}

/// Soft-archive (`archive = true`) or restore (`archive = false`) a single document with owner check,
/// idempotency, and optimistic version lock.
pub async fn set_document_archived(
    pools: &DbPools,
    ctx: &TxContext,
    document_id: DocumentUuid,
    expected_version: i32,
    archive: bool,
) -> Result<DocumentArchiveStateResult, VersionedMutationError> {
    let out = pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let (owner_msg, update_sql) = if archive {
                    (
                        "Only a document owner can archive a document.",
                        "UPDATE context.documents SET archived_at = now()
                         WHERE id = $1::uuid AND version = $2::integer AND archived_at IS NULL
                         RETURNING id, space, title, version, archived_at",
                    )
                } else {
                    (
                        "Only a document owner can restore a document.",
                        "UPDATE context.documents SET archived_at = NULL
                         WHERE id = $1::uuid AND version = $2::integer AND archived_at IS NOT NULL
                         RETURNING id, space, title, version, archived_at",
                    )
                };

                // Plain SELECT first so read-only / non-owner callers get OwnerAccessRequired (403).
                let existing = fetch_document_diag(tx, document_id).await?;
                if let Some(noop) =
                    check_archive_diag(&existing, archive, expected_version, owner_msg)?
                {
                    return Ok(noop);
                }

                let updated = sqlx::query(update_sql)
                    .bind(document_id.as_uuid())
                    .bind(expected_version)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                if let Some(row) = updated {
                    return map_archive_row(&row, true);
                }

                // Diagnostic re-check on concurrent modification
                let recheck = fetch_document_diag(tx, document_id).await?;
                if let Some(noop) =
                    check_archive_diag(&recheck, archive, expected_version, owner_msg)?
                {
                    return Ok(noop);
                }
                Err(version_conflict_err(expected_version, &recheck))
            })
        })
        .await
        .map_err(VersionedMutationError::from_tx_error)?;
    if out.changed {
        if archive {
            pools.wake_embeddings();
        } else {
            pools.wake_file_indexing();
        }
    }
    Ok(out)
}

/// Bulk-archive caller-owned documents in canonical `ORDER BY id ASC` lock order without leaking
/// non-owned or hidden document existence, and without locking already-archived rows.
pub async fn bulk_archive_documents(
    pools: &DbPools,
    ctx: &TxContext,
    dedup_ids: Vec<DocumentUuid>,
    sort_output: bool,
) -> Result<BulkArchiveResult, AppError> {
    let out = pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                // Plain SELECT first so already-archived rows are classified without acquiring
                // row locks and non-owned/invisible rows remain indistinguishable.
                let owned_rows = sqlx::query(
                    "SELECT id, archived_at IS NOT NULL AS is_archived
                     FROM context.documents
                     WHERE id = ANY($1::uuid[]) AND context.my_document_access(id) = 3
                     ORDER BY id ASC",
                )
                .bind(to_raw_uuids(&dedup_ids))
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let (archived_rows, active_rows): (Vec<_>, Vec<_>) = owned_rows
                    .iter()
                    .partition(|row| row.get::<bool, _>("is_archived"));
                let to_archive: Vec<DocumentUuid> = active_rows
                    .iter()
                    .map(|row| row.entity_uuid("id"))
                    .collect::<Result<Vec<_>, AppError>>()?;
                let mut already_archived_set: HashSet<DocumentUuid> = archived_rows
                    .iter()
                    .map(|row| row.entity_uuid("id"))
                    .collect::<Result<HashSet<_>, AppError>>()?;

                let archived_set: HashSet<DocumentUuid> = if !to_archive.is_empty() {
                    // Lock and archive strictly active caller-owned candidates in canonical `id ASC` order.
                    let updated: HashSet<DocumentUuid> = sqlx::query(
                        "WITH locked AS (
                           SELECT id
                           FROM context.documents
                           WHERE id = ANY($1::uuid[])
                             AND archived_at IS NULL
                             AND context.my_document_access(id) = 3
                           ORDER BY id ASC
                           FOR UPDATE
                         )
                         UPDATE context.documents i
                         SET archived_at = now()
                         FROM locked
                         WHERE i.id = locked.id
                         RETURNING i.id",
                    )
                    .bind(to_raw_uuids(&to_archive))
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                    .into_iter()
                    .map(|r| r.entity_uuid("id"))
                    .collect::<Result<HashSet<_>, AppError>>()?;

                    // Re-classify any candidate missed due to a concurrent archive or ownership change.
                    let missed: Vec<DocumentUuid> = to_archive
                        .into_iter()
                        .filter(|id| !updated.contains(id))
                        .collect();
                    if !missed.is_empty() {
                        let recheck = sqlx::query(
                            "SELECT id
                             FROM context.documents
                             WHERE id = ANY($1::uuid[])
                               AND archived_at IS NOT NULL
                               AND context.my_document_access(id) = 3",
                        )
                        .bind(to_raw_uuids(&missed))
                        .fetch_all(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                        .into_iter()
                        .map(|r| r.entity_uuid::<DocumentUuid>("id"))
                        .collect::<Result<Vec<_>, AppError>>()?;
                        already_archived_set.extend(recheck);
                    }

                    updated
                } else {
                    HashSet::new()
                };

                let mut archived_ids = Vec::with_capacity(archived_set.len());
                let mut already_archived_ids = Vec::with_capacity(already_archived_set.len());
                let mut skipped_ids = Vec::new();
                dedup_ids.into_iter().for_each(|id| {
                    if archived_set.contains(&id) {
                        archived_ids.push(id);
                    } else if already_archived_set.contains(&id) {
                        already_archived_ids.push(id);
                    } else {
                        skipped_ids.push(id);
                    }
                });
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
        .await?;
    if !out.archived_ids.is_empty() {
        pools.wake_embeddings();
    }
    Ok(out)
}

// ============================================================================
// Document Links
// ============================================================================

async fn require_document_visible(
    tx: &mut Transaction<'_, Postgres>,
    id: DocumentUuid,
    err_msg: &'static str,
) -> Result<(), AppError> {
    let exists: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM context.documents WHERE id = $1::uuid")
            .bind(id.as_uuid())
            .fetch_optional(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?;
    if exists.is_none() {
        return Err(AppError::tool(ErrorCode::NotFound, err_msg));
    }
    Ok(())
}

/// Create or update an explicit typed directional link in `context.document_links`.
pub async fn upsert_document_link(
    pools: &DbPools,
    ctx: &TxContext,
    from_id: DocumentUuid,
    to_id: DocumentUuid,
    relation: String,
    note: String,
    reject_archived_source: bool,
) -> Result<DocumentLinkMutationResult, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let from_row = sqlx::query(
                    "SELECT archived_at IS NOT NULL AS is_archived,
                            context.my_document_access(id) AS my_access
                     FROM context.documents WHERE id = $1::uuid",
                )
                .bind(from_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .ok_or_else(|| {
                    AppError::tool(ErrorCode::NotFound, "Source document `from_id` not found.")
                })?;

                if from_row.get::<i16, _>("my_access") < 2 {
                    return Err(AppError::tool(
                        ErrorCode::WriteAccessDenied,
                        "You need write or owner access on `from_id` to manage its outgoing links.",
                    ));
                }

                if reject_archived_source {
                    if from_row.get::<bool, _>("is_archived") {
                        return Err(AppError::tool(
                            ErrorCode::DocumentArchived,
                            "Cannot add links on an archived document.",
                        ));
                    }
                    lock_active_document_for_share(
                        tx,
                        from_id,
                        "Cannot add links on an archived document.",
                    )
                    .await?;
                }

                require_document_visible(tx, to_id, "Target document `to_id` not found.").await?;

                // PostgreSQL 18 `RETURNING old/new` atomically reports whether the link was inserted or modified.
                let row = sqlx::query(
                    "INSERT INTO context.document_links (from_id, to_id, relation, note)
                     VALUES ($1::uuid, $2::uuid, $3, $4)
                     ON CONFLICT (from_id, to_id, relation) DO UPDATE SET note = EXCLUDED.note
                     RETURNING from_id, to_id, relation, note,
                               context.person_name(created_by) AS created_by, created_at,
                               (old.note IS DISTINCT FROM new.note) AS changed",
                )
                .bind(from_id.as_uuid())
                .bind(to_id.as_uuid())
                .bind(&relation)
                .bind(&note)
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                Ok(DocumentLinkMutationResult {
                    from_id: row.entity_uuid("from_id")?,
                    to_id: row.entity_uuid("to_id")?,
                    relation: row.validated("relation")?,
                    note: row.get("note"),
                    created_by: row.get("created_by"),
                    created_at: row.timestamp("created_at"),
                    changed: row.get("changed"),
                })
            })
        })
        .await
}

/// Remove an explicit typed directional link from `context.document_links`.
pub async fn delete_document_link(
    pools: &DbPools,
    ctx: &TxContext,
    from_id: DocumentUuid,
    to_id: DocumentUuid,
    relation: String,
    check_to_id_first: bool,
    check_to_id_after: bool,
) -> Result<(), AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                if check_to_id_first {
                    require_document_visible(tx, to_id, "Document not found.").await?;
                }

                let from_access: Option<i16> = sqlx::query_scalar(
                    "SELECT context.my_document_access(id) FROM context.documents WHERE id = $1::uuid",
                )
                .bind(from_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                match from_access {
                    None => {
                        return Err(AppError::tool(
                            ErrorCode::NotFound,
                            "Source document `from_id` not found.",
                        ));
                    }
                    Some(acc) if acc < 2 => {
                        return Err(AppError::tool(
                            ErrorCode::WriteAccessDenied,
                            "You need write or owner access on the source document to remove this link.",
                        ));
                    }
                    Some(_) => {}
                }

                if check_to_id_after {
                    require_document_visible(tx, to_id, "Target document `to_id` not found.").await?;
                }

                let res = sqlx::query(
                    "DELETE FROM context.document_links
                     WHERE from_id = $1::uuid AND to_id = $2::uuid AND relation = $3",
                )
                .bind(from_id.as_uuid())
                .bind(to_id.as_uuid())
                .bind(&relation)
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                if res.rows_affected() == 0 {
                    return Err(AppError::tool(ErrorCode::NotFound, "Link not found."));
                }
                Ok(())
            })
        })
        .await
}

#[cfg(test)]
mod tests {
    use myctx_types::PageNumber;

    use super::*;

    #[test]
    fn parse_search_matches_decodes_known_variants_and_rejects_malformed() -> anyhow::Result<()> {
        let file_id = FileUuid::now_v7();
        let parsed = parse_search_matches(serde_json::json!([
            { "kind": "secret_field", "key": "pin" },
            { "kind": "secret_file", "file_id": file_id, "filename": "id.pdf", "page": 2 },
            { "kind": "file", "file_id": file_id, "filename": "note.pdf", "excerpt": "hello" }
        ]))?;
        assert_eq!(
            parsed,
            Some(vec![
                SearchMatch::SecretField {
                    key: "pin".to_string(),
                },
                SearchMatch::SecretFile {
                    file_id,
                    filename: "id.pdf".to_string(),
                    page: PageNumber::try_new(2).ok(),
                },
                SearchMatch::File {
                    file_id,
                    filename: "note.pdf".to_string(),
                    page: None,
                    excerpt: Some("hello".to_string()),
                },
            ])
        );

        assert_eq!(parse_search_matches(serde_json::json!([]))?, None);
        assert!(matches!(
            parse_search_matches(serde_json::json!({"kind": "file"})),
            Err(AppError::Internal(_))
        ));
        assert!(matches!(
            parse_search_matches(serde_json::json!([{"kind": "unknown_variant"}])),
            Err(AppError::Internal(_))
        ));
        Ok(())
    }
}
