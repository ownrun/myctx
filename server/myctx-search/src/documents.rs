//! The search by words and by meaning in documents and files.

use std::ops::Range;
use std::time::Instant;

use myctx_database::search::documents::{
    SEARCH_CANDIDATES, SearchDocumentsQuery, SearchHits, load_shown, search_by_words,
};
use myctx_database::{Caller, ServiceError};
use myctx_types::{DocumentSortOrder, RecordKind};

use crate::Search;
use crate::options::EmbeddingMode;

/// Both clients rank the same hybrid candidates before applying page limits.
/// Only rows in `preview_range` get snippets and the details of files.
/// Each branch uses its own short user transaction. No connection is held
/// waiting for the encoder, even when the pool has only one connection.
pub async fn query_search_documents(
    Search {
        database, options, ..
    }: &Search,
    caller: &Caller,
    mut q: SearchDocumentsQuery,
    preview_range: Range<usize>,
) -> Result<SearchHits, ServiceError> {
    let plain = q
        .query
        .as_deref()
        .is_some_and(crate::embeddings::plain_text);
    let mode = if plain && q.filter.works_by_meaning() && q.sort == DocumentSortOrder::Relevance {
        options.mode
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
    let mut unreadable_left_out = false;
    let lexical = async {
        let started = Instant::now();
        let result = search_by_words(database, caller, keywords).await;
        keyword_us = Some(started.elapsed().as_micros() as u64);
        let found = result?;
        access_us = found.access_us;
        unreadable_left_out = found.unreadable_left_out;
        Ok::<_, ServiceError>(found.rows)
    };
    // Boxed, because every caller would hold its large state, also for a search by words only.
    let semantic = Box::pin(crate::embeddings::search(
        options,
        database,
        caller,
        q,
        &mut semantic_times,
    ));
    let mut preview_us = None;
    let result: Result<Vec<_>, ServiceError> = async {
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

        // Preserve the complete candidate list for facets and pagination, but never render off-page hits.
        let end = preview_range.end.min(rows.len());
        let page = rows.get(preview_range.start..end).unwrap_or_default();
        if page
            .iter()
            .any(|row| row.preview.is_some() || row.kind == RecordKind::File)
        {
            let started = Instant::now();
            let shown = load_shown(database, caller, rows, preview_range, query).await;
            preview_us = Some(started.elapsed().as_micros() as u64);
            rows = shown?;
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
    result.map(|rows| SearchHits {
        at_limit: rows.len() >= limit,
        unreadable_left_out,
        rows,
    })
}
