//! The search by meaning. It compares vectors, and the caller brings the one of the query. Between these steps the caller
//! asks the model, so each step has a transaction of its own.

use myctx_types::{EmbeddingModelKey, RecordKind, RecordPrefix};
use sqlx::Row;

use crate::records::quotas;
use crate::search::documents::{
    DocumentListRow, SearchDocumentsQuery, SearchPreview, map_document_list_row, shown_page,
};
use crate::tx::UserTx;
use crate::{Caller, Database, ServiceError, from_sqlx};

/// The model that is active, with vectors that the caller can search. Only [`ready_model`] makes one.
pub struct ReadyModel {
    name: String,
    key: EmbeddingModelKey,
    trusted: bool,
}

impl ReadyModel {
    /// The profile that it has in the settings.
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn key(&self) -> &EmbeddingModelKey {
        &self.key
    }

    /// Whether its profile is `trusted_local`: a program on this machine that keeps all texts here. Not even such a model
    /// gets a sensitive text.
    pub fn trusted(&self) -> bool {
        self.trusted
    }
}

enum Selection<'a> {
    Active {
        default: Option<&'a EmbeddingModelKey>,
        trusted: bool,
    },
    Pinned {
        key: &'a EmbeddingModelKey,
        trusted: bool,
    },
}

async fn set_search_scope(
    tx: &mut UserTx,
    selection: Selection<'_>,
    q: &SearchDocumentsQuery,
) -> Result<Option<ReadyModel>, ServiceError> {
    let (key, trusted, resolve) = match selection {
        Selection::Active { default, trusted } => (default, trusted, true),
        Selection::Pinned { key, trusted } => (Some(key), trusted, false),
    };
    let scope: Option<(String, String, bool)> = sqlx::query_as(include_str!("meaning/scope.sql"))
        .bind(key.map(EmbeddingModelKey::as_str))
        .bind(trusted)
        .bind(resolve)
        .bind(&q.filter.space)
        .bind(q.filter.prefix.as_ref().map(RecordPrefix::as_str))
        .bind(q.filter.kind.map(RecordKind::as_str))
        .bind(&q.filter.tags)
        .bind(q.filter.archived().as_str())
        .fetch_optional(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    scope
        .map(|(name, key, trusted)| {
            Ok(ReadyModel {
                name,
                key: EmbeddingModelKey::try_new(key)?,
                trusted,
            })
        })
        .transpose()
        .map_err(ServiceError::Internal)
}

/// The model to ask for the vector of this query. Nothing may be sent without one. `default` and `trusted` are those of
/// the settings, for an installation where no model is registered.
pub async fn ready_model(
    Database { pools, .. }: &Database,
    caller: &Caller,
    default: Option<EmbeddingModelKey>,
    trusted: bool,
    q: SearchDocumentsQuery,
) -> Result<Option<ReadyModel>, ServiceError> {
    pools
        .with_read_tx(caller, move |tx| {
            Box::pin(async move {
                let selection = Selection::Active {
                    default: default.as_ref(),
                    trusted,
                };
                let Some(model) = set_search_scope(tx, selection, &q).await? else {
                    return Ok(None);
                };
                let ready = sqlx::query_scalar::<_, bool>(include_str!("meaning/ready.sql"))
                    .bind(model.key.as_str())
                    .bind(myctx_types::FILE_EXTRACTOR_VERSION)
                    .bind(myctx_types::IMPORTED_OCR_VERSION)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(from_sqlx)?;
                Ok(ready.then_some(model))
            })
        })
        .await
}

/// Take the bytes of a query from the budget of the caller before it is sent. False if the budget does not allow it.
pub async fn reserve_query(
    Database { pools, .. }: &Database,
    caller: &Caller,
    bytes: usize,
) -> Result<bool, ServiceError> {
    quotas::reserve_embedding_bytes(pools, caller, None, bytes).await
}

/// The records that are closest to `vector`, which `model` made from the query.
pub async fn search_by_vector(
    Database { pools, .. }: &Database,
    caller: &Caller,
    q: SearchDocumentsQuery,
    model: ReadyModel,
    vector: Vec<f32>,
) -> Result<Vec<DocumentListRow>, ServiceError> {
    let rows = pools
        .with_read_tx(caller, move |tx| {
            Box::pin(async move {
                let selection = Selection::Pinned {
                    key: &model.key,
                    trusted: model.trusted,
                };
                set_search_scope(tx, selection, &q).await?;
                sqlx::query(include_str!("meaning/rank.sql"))
                    .bind(vector)
                    .bind(model.key.as_str())
                    .bind(q.sql_limit)
                    .bind(myctx_types::FILE_EXTRACTOR_VERSION)
                    .bind(myctx_types::IMPORTED_OCR_VERSION)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(from_sqlx)
            })
        })
        .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let start_char: i32 = r.get("start_char");
            let end_char: i32 = r.get("end_char");
            let page: Option<i32> = r.get("page");
            let extractor: i32 = r.get("extractor");
            let mut row = map_document_list_row(r, true)?;
            row.page = shown_page(page, Some(extractor))?;
            // Nobody reads a sensitive text without an entry in its log.
            row.preview = (!row.sensitive).then_some(match page {
                None => SearchPreview::Passage {
                    start_char,
                    end_char,
                },
                Some(page) => SearchPreview::PagePassage {
                    extractor,
                    page,
                    start_char,
                    end_char,
                },
            });
            Ok(row)
        })
        .filter_map(|row: Result<_, ServiceError>| {
            row.map_err(
                |e| tracing::error!(error = %e, "left out a search result that cannot be read"),
            )
            .ok()
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use myctx_test_database::enroll_embeddings;
    use myctx_types::{FILE_EXTRACTOR_VERSION, IMPORTED_OCR_VERSION};
    use serde_json::Value;
    use sqlx::Executor as _;

    use crate::search::documents::SEARCH_CANDIDATES;
    use crate::workload::{DOCUMENTS, MODEL, StoreFixture, checks, with_many_records};

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL 18 and pgvector"]
    async fn the_work_does_not_grow_with_the_chunks() -> Result<()> {
        with_many_records(async |env| {
            enroll_embeddings(&env.ephemeral_admin_pool, env.alice_id.as_uuid()).await?;
            searchable_records(env).await?;
            // Same records and top hits, with eight times as many chunks.
            let short = rank(env, 1, None, None).await?;
            let long = rank(env, 8, None, None).await?;
            assert_eq!(short, long);
            let filtered = rank(env, 8, None, Some("needle")).await?;
            assert_eq!(filtered, serde_json::json!([long[1]]));
            assert_eq!(rank(env, 8, Some("alice"), None).await?, long);
            Ok(())
        })
        .await
    }

    // Search by meaning never compares each record with all others, whatever the filters of the plan promise.
    async fn searchable_records(env: &StoreFixture) -> Result<()> {
        fn compared(plan: &Value) -> f64 {
            let below = plan["Plans"].as_array().into_iter().flatten();
            plan["Rows Removed by Join Filter"].as_f64().unwrap_or(0.0)
                + below.map(compared).sum::<f64>()
        }
        let mut tx = env.begin_vault_tx().await?;
        // The plan inside of a function is not visible, so run its text. With many records the wrong plan looks as cheap as
        // a hash join. Without hash joins, these few are enough to see it.
        tx.execute("RESET ROLE; SET LOCAL enable_hashjoin=off")
            .await?;
        let body: String = sqlx::query_scalar(
        "SELECT prosrc FROM pg_proc WHERE oid='context.embedding_search_records()'::regprocedure",
    )
    .fetch_one(&mut *tx)
    .await?;
        let plan: Value = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "EXPLAIN (ANALYZE, FORMAT JSON) {body}"
        )))
        .fetch_one(&mut *tx)
        .await?;
        let plan = &plan[0]["Plan"];
        assert_eq!(
            plan["Actual Rows"].as_f64(),
            Some(2.0 * f64::from(DOCUMENTS))
        );
        let compared = compared(plan);
        assert!(
            compared < 10.0 * f64::from(DOCUMENTS),
            "threw away {compared} pairs of records"
        );
        tx.rollback().await?;
        Ok(())
    }

    async fn rank(
        env: &StoreFixture,
        chunks: i32,
        space: Option<&str>,
        tag: Option<&str>,
    ) -> Result<Value> {
        let mut tx = env.begin_vault_tx().await?;
        // Bulk seed synthetic vectors as administrator. Match the first chunk of one file and the last chunk of a
        // document. The vectors of the previous model must never be scored.
        tx.execute("RESET ROLE; SET LOCAL track_functions='none'")
            .await?;
        sqlx::query(
        "INSERT INTO context.record_chunks
            (version_id,record_id,model,extractor,page_no,chunk_no,start_char,end_char,embedding)
         SELECT v.id,v.record_id,$1,p,p,n,n,n+1,
                CASE WHEN n=0 AND v.title='Scan 1' THEN ARRAY[1,0,0]
                     WHEN n=$2-1 AND v.title='Review 2' THEN ARRAY[1,0,1] ELSE ARRAY[0,1,0] END::real[]
         FROM context.record_versions v CROSS JOIN LATERAL (VALUES (CASE v.kind WHEN 'file' THEN 1 ELSE 0 END)) x (p)
         CROSS JOIN generate_series(0,$2-1) n
         UNION ALL
         SELECT v.id,v.record_id,'compatible/v1/3/old',0,0,0,0,0,ARRAY[1,0,0]::real[] FROM context.record_versions v",
    )
    .bind(MODEL)
    .bind(chunks)
    .execute(&mut *tx)
    .await?;
        tx.execute(
        "ANALYZE context.record_chunks; SET LOCAL track_functions='all'; SET LOCAL work_mem='4MB'",
    )
    .await?;
        let before = checks(&mut tx).await?;
        let spaces = "SELECT coalesce(pg_stat_get_xact_function_calls('context.embedding_access(text)'::regprocedure),0)";
        let asked: i64 = sqlx::query_scalar(spaces).fetch_one(&mut *tx).await?;
        let distances = "SELECT coalesce(pg_stat_get_xact_function_calls(
        'public.cosine_distance(public.vector,public.vector)'::regprocedure),0)";
        let initial: i64 = sqlx::query_scalar(distances).fetch_one(&mut *tx).await?;
        tx.execute(
            "SET LOCAL ROLE myctx_request; SET LOCAL myctx.scopes='context:read,vault:read'",
        )
        .await?;
        sqlx::query(include_str!("meaning/scope.sql"))
            .bind(MODEL)
            .bind(false)
            .bind(true) // resolve the model during readiness
            .bind(space)
            .bind(None::<&str>)
            .bind(None::<&str>)
            .bind(tag.map(|tag| vec![tag]))
            .bind(false)
            .execute(&mut *tx)
            .await?;
        let ready: bool = sqlx::query_scalar(include_str!("meaning/ready.sql"))
            .bind(MODEL)
            .bind(FILE_EXTRACTOR_VERSION)
            .bind(IMPORTED_OCR_VERSION)
            .fetch_one(&mut *tx)
            .await?;
        assert!(ready);

        let started = std::time::Instant::now();
        let hits = ranked(&mut tx, &[1.0, 0.0, 0.0], 10).await?;
        let elapsed = started.elapsed();
        if tag.is_none() {
            assert_eq!(hits.as_array().map(Vec::len), Some(2));
            assert_eq!(
                (&hits[0]["title"], &hits[0]["page"]),
                (&"Scan 1".into(), &1.into())
            );
            assert_eq!(
                (&hits[1]["title"], &hits[1]["page"]),
                (&"Review 2".into(), &Value::Null)
            );
            assert_eq!(hits[1]["my_access_level"], 3);
        }
        tx.execute("RESET ROLE").await?;
        let after = checks(&mut tx).await?;
        let scored: i64 = sqlx::query_scalar(distances).fetch_one(&mut *tx).await?;
        let visible = if tag.is_some() {
            chunks
        } else {
            2 * DOCUMENTS * chunks
        };
        assert_eq!(
            scored - initial,
            i64::from(visible),
            "score each visible passage exactly once"
        );
        println!(
            "Space={space:?}, tag={tag:?}, chunks={chunks}, {} batches, {} single checks, {elapsed:?}",
            after.1 - before.1,
            after.0 - before.0
        );
        let asked = sqlx::query_scalar::<_, i64>(spaces)
            .fetch_one(&mut *tx)
            .await?
            - asked;
        assert!(
            asked <= 8,
            "asked {asked} times whether one space is indexed"
        );
        // Only the role of each hit is looked up on its own.
        assert_eq!(
            after.0 - before.0,
            hits.as_array().map_or(0, Vec::len) as i64
        );
        assert!(after.1 - before.1 <= 4, "{} batches", after.1 - before.1);

        // A prepared statement on a generic plan keeps the query vector as a parameter. Every record matches now,
        // and the full window needs no more batches than one result.
        if tag.is_none() && space.is_none() && chunks > 1 {
            let casts = "SELECT coalesce(pg_stat_get_xact_function_calls(
            'public.array_to_vector(real[],integer,boolean)'::regprocedure),0)";
            tx.execute("SET LOCAL plan_cache_mode=force_generic_plan")
                .await?;
            let mut counts = Vec::new();
            for limit in [1, SEARCH_CANDIDATES] {
                let (cast, start): (i64, _) = (
                    sqlx::query_scalar(casts).fetch_one(&mut *tx).await?,
                    checks(&mut tx).await?,
                );
                tx.execute("SET LOCAL ROLE myctx_request").await?;
                let rows = ranked(&mut tx, &[0.0, 1.0, 0.0], limit).await?;
                assert_eq!(rows.as_array().map(Vec::len), Some(limit as usize));
                tx.execute("RESET ROLE").await?;
                let end = checks(&mut tx).await?;
                let total: i64 = sqlx::query_scalar(casts).fetch_one(&mut *tx).await?;
                assert_eq!(total - cast, 1, "convert the query once on a cached plan");
                assert_eq!(
                    end.0 - start.0,
                    i64::from(limit),
                    "checks of single records"
                );
                counts.push(end.1 - start.1);
            }
            assert_eq!(counts[0], counts[1], "the batches grew with the window");
        }
        tx.rollback().await?;
        Ok(hits)
    }

    async fn ranked(conn: &mut sqlx::PgConnection, vector: &[f32], limit: i32) -> Result<Value> {
        Ok(sqlx::query_scalar(concat!(
        "SELECT jsonb_agg(r - 'start_char' - 'end_char' ORDER BY (r->>'score')::float8 DESC) FROM (SELECT to_jsonb(x) r FROM (",
        include_str!("meaning/rank.sql"),
        ") x) y"
    ))
    .bind(vector)
    .bind(MODEL)
    .bind(limit)
    .bind(FILE_EXTRACTOR_VERSION)
    .bind(IMPORTED_OCR_VERSION)
    .fetch_one(conn)
    .await?)
    }
}
