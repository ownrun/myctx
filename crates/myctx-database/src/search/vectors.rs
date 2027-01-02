//! The queue of records that need vectors, and the vectors that the search by meaning compares.
//!
//! Only for the worker of a model. It claims a job, and then reads, sends and saves one step of a text. It asks the model
//! between two of these functions, so no transaction waits for it. What reads or saves a text checks again that the job
//! is still its own and that the text may go to a model.

use std::time::Duration;

use myctx_types::{EmbeddingModelKey, EmbeddingProfile, RecordUuid, UserId, VersionUuid};
use sqlx::Row;
use uuid::Uuid;

use crate::db::DbPools;
use crate::tx::UserTx;
use crate::{Caller, RowEntityUuid, ServiceError, collect_entity_uuids, from_sqlx};

/// The model that a worker asks, as it is in the settings.
pub struct WorkerModel {
    pub profile: EmbeddingProfile,
    pub key: EmbeddingModelKey,
    /// Whether its profile is `trusted_local`. Not even such a model gets a sensitive text.
    pub trusted: bool,
}

/// A record that one worker may index for some minutes, with the model that it claimed the record for.
pub struct VectorJob {
    ticket: Uuid,
    model: EmbeddingModelKey,
    /// Whose rights the worker takes. Without one, nobody can have the record indexed any more.
    pub writer: Option<UserId>,
}

/// A text with parts that have no vectors yet. It stays as it was read, because [`save_passages`] compares it with the
/// text that the record has then.
pub struct TextToIndex {
    record: RecordUuid,
    version: VersionUuid,
    extractor: i32,
    /// 0 is the title and text of a document, or the name and description of a file. The others are pages.
    page: i32,
    title: String,
    body: String,
    next_chunk: i32,
    indexed_to: i32,
}

impl TextToIndex {
    pub fn record(&self) -> RecordUuid {
        self.record
    }

    /// Empty for a page.
    pub fn title(&self) -> &str {
        &self.title
    }

    pub fn body(&self) -> &str {
        &self.body
    }

    /// The character up to which there are vectors.
    pub fn indexed_to(&self) -> i32 {
        self.indexed_to
    }
}

/// A part of a text with its vector. The positions count characters.
pub struct Passage {
    pub start: i32,
    pub end: i32,
    pub vector: Vec<f32>,
}

/// Whether the worker may go on. It may not once its model is retired.
pub async fn is_enabled(pools: &DbPools, model: &WorkerModel) -> Result<bool, ServiceError> {
    sqlx::query_scalar("SELECT mcp.embedding_worker_enabled($1,$2,$3)")
        .bind(model.profile.as_str())
        .bind(model.key.as_str())
        .bind(model.trusted)
        .fetch_one(pools.system())
        .await
        .map_err(from_sqlx)
}

/// Count a failure of the worker, for the owner of the server to see.
pub async fn count_failure(pools: &DbPools, model: &WorkerModel) -> Result<(), ServiceError> {
    sqlx::query("SELECT mcp.embedding_worker_failed($1)")
        .bind(model.key.as_str())
        .execute(pools.system())
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

/// Take the next job. Give it back with [`finish_job`]. Otherwise another worker gets it after its time.
pub async fn claim_job(
    pools: &DbPools,
    model: &WorkerModel,
) -> Result<Option<VectorJob>, ServiceError> {
    let job = sqlx::query("SELECT ticket,writers FROM mcp.claim_embedding_work($1,$2,$3,$4,$5)")
        .bind(model.profile.as_str())
        .bind(model.key.as_str())
        .bind(model.trusted)
        .bind(model.trusted)
        .bind([
            myctx_types::FILE_EXTRACTOR_VERSION,
            myctx_types::IMPORTED_OCR_VERSION,
        ])
        .fetch_optional(pools.system())
        .await
        .map_err(from_sqlx)?;
    let Some(job) = job else {
        return Ok(None);
    };
    // PostgreSQL chooses the widest eligible writer and checks again
    // when acknowledging the lease. A second writer has the same quota.
    let writers = job.try_get::<Vec<Uuid>, _>("writers").map_err(from_sqlx)?;
    let writers: Vec<UserId> = collect_entity_uuids(writers)?;
    Ok(Some(VectorJob {
        ticket: job.try_get("ticket").map_err(from_sqlx)?,
        model: model.key.clone(),
        writer: writers.first().copied(),
    }))
}

/// Give a job back. With `retry` it is due again after this time. Without, it is done, unless the record has another
/// writer now. Nothing happens if another worker has the job meanwhile.
pub async fn finish_job(
    pools: &DbPools,
    job: VectorJob,
    retry: Option<Duration>,
) -> Result<(), ServiceError> {
    let retry = retry
        .map(|time| i32::try_from(time.as_secs()))
        .transpose()
        .map_err(|err| ServiceError::Internal(err.into()))?;
    sqlx::query("SELECT mcp.finish_embedding_work($1,$2)")
        .bind(job.ticket)
        .bind(retry)
        .execute(pools.system())
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

/// The next text of the job. PostgreSQL decides whether this person can read it for indexing. It never gives a sensitive
/// one.
pub async fn next_text(
    pools: &DbPools,
    caller: &Caller,
    job: &VectorJob,
) -> Result<Option<TextToIndex>, ServiceError> {
    let ticket = job.ticket;
    let model = job.model.clone();
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                sqlx::query(include_str!("vectors/next_text.sql"))
                    .bind(ticket)
                    .bind(model.as_str())
                    .bind(myctx_types::FILE_EXTRACTOR_VERSION)
                    .bind(myctx_types::IMPORTED_OCR_VERSION)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(from_sqlx)?
                    .map(|r| {
                        Ok(TextToIndex {
                            record: r.entity_uuid("id")?,
                            version: r.entity_uuid("version_id")?,
                            extractor: r.get("extractor"),
                            page: r.get("page_no"),
                            title: r.get("title"),
                            body: r.get("body"),
                            next_chunk: r.get("next_chunk"),
                            indexed_to: r.get("indexed_to"),
                        })
                    })
                    .transpose()
            })
        })
        .await
}

/// Whether the claim still holds and the text may still go to a model. Ask before each request.
pub async fn may_send(
    pools: &DbPools,
    caller: &Caller,
    job: &VectorJob,
) -> Result<bool, ServiceError> {
    let ticket = job.ticket;
    pools
        .with_read_tx(caller, move |tx| {
            Box::pin(async move {
                sqlx::query_scalar("SELECT context.embedding_work_record($1) IS NOT NULL")
                    .bind(ticket)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(from_sqlx)
            })
        })
        .await
}

/// Save the passages that follow the ones in `text`. Nothing is saved, and that is no error, if somebody changed the text
/// while the model worked, if the worker may no longer index it, if the claim is over, or if the model was retired.
pub async fn save_passages(
    pools: &DbPools,
    caller: &Caller,
    job: &VectorJob,
    text: TextToIndex,
    passages: Vec<Passage>,
) -> Result<(), ServiceError> {
    let ticket = job.ticket;
    let model = job.model.clone();
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move { save_in_tx(tx, ticket, &model, &text, passages).await })
        })
        .await
}

async fn save_in_tx(
    tx: &mut UserTx,
    ticket: Uuid,
    model: &EmbeddingModelKey,
    target: &TextToIndex,
    passages: Vec<Passage>,
) -> Result<(), ServiceError> {
    let current: Option<i32> = sqlx::query_scalar(
        "SELECT 1 FROM context.records r
         JOIN context.record_versions v ON v.record_id = r.id AND v.replaced_at IS NULL
         JOIN context.record_texts t ON t.record_id = r.id
         WHERE r.id = $1 AND v.id = $2 AND ($3 > 0 OR r.title = $4 AND t.body = $5) FOR SHARE OF r",
    )
    .bind(target.record.as_uuid())
    .bind(target.version.as_uuid())
    .bind(target.page)
    .bind(&target.title)
    .bind(&target.body)
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    if current.is_none() {
        return Ok(());
    }
    if target.page > 0 {
        let live: bool = sqlx::query_scalar("SELECT context.lock_embedding_page($1, $2, $3, $4)")
            .bind(ticket)
            .bind(target.version.as_uuid())
            .bind(target.extractor)
            .bind(target.page)
            .fetch_one(&mut **tx)
            .await
            .map_err(from_sqlx)?;
        if !live {
            return Ok(());
        }
    }
    // Lock the job last, after all checks of the source, and hold it through every insert.
    let claimed: bool = sqlx::query_scalar("SELECT context.lock_embedding_claim($1, $2, $3)")
        .bind(ticket)
        .bind(target.record.as_uuid())
        .bind(model.as_str())
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    if !claimed {
        return Ok(());
    }
    for (n, passage) in (target.next_chunk..).zip(passages) {
        sqlx::query(
            "INSERT INTO context.record_chunks
             (version_id, record_id, model, extractor, page_no, chunk_no, start_char, end_char, embedding)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::real[]) ON CONFLICT DO NOTHING",
        )
        .bind(target.version.as_uuid())
        .bind(target.record.as_uuid())
        .bind(model.as_str())
        .bind(target.extractor)
        .bind(target.page)
        .bind(n)
        .bind(passage.start)
        .bind(passage.end)
        .bind(passage.vector)
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use myctx_test_database::enroll_embeddings;
    use myctx_types::{FILE_EXTRACTOR_VERSION, IMPORTED_OCR_VERSION};
    use sqlx::Executor as _;
    use uuid::Uuid;

    use crate::tx::UserTx;
    use crate::workload::{DOCUMENTS, MODEL, StoreFixture, with_many_records};

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL 18 and pgvector"]
    async fn the_queue_reads_only_its_next_job() -> Result<()> {
        with_many_records(async |env| {
            enroll_embeddings(&env.ephemeral_admin_pool, env.alice_id.as_uuid()).await?;
            queue_work(env).await?;
            replacing_page(env).await
        })
        .await
    }

    // Hold a replacement open after its invalidation triggers have run. The
    // publishing worker must wait for that transaction and then lose its lease.
    async fn replacing_page(env: &StoreFixture) -> Result<()> {
        let db = &env.ephemeral_admin_pool;
        let (file, ticket): (Uuid, Uuid) = sqlx::query_as(
        "INSERT INTO context.embedding_work(profile,record_id,lease)
         SELECT 'default',v.record_id,gen_random_uuid() FROM context.record_versions v WHERE v.title='Scan 1'
         ON CONFLICT (profile,record_id) DO UPDATE SET lease=excluded.lease
         RETURNING (SELECT id FROM context.record_versions WHERE title='Scan 1'),lease",
    )
    .fetch_one(db)
    .await?;
        let mut editor = db.begin().await?;
        sqlx::query("UPDATE context.record_pages SET body='new' WHERE version_id=$1 AND page_no=1")
            .bind(file)
            .execute(&mut *editor)
            .await?;
        let mut worker = env.begin_vault_tx().await?;
        worker
            .execute("SET LOCAL myctx.actor='embedding-worker'")
            .await?;
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *worker)
            .await?;
        let replace = async {
            while !sqlx::query_scalar::<_, bool>(
                "SELECT pg_backend_pid()=ANY(pg_blocking_pids($1))",
            )
            .bind(pid)
            .fetch_one(&mut *editor)
            .await?
            {
                tokio::task::yield_now().await;
            }
            editor.commit().await?;
            Ok(())
        };
        let publish = async {
            let locked: bool = sqlx::query_scalar("SELECT context.lock_embedding_page($1,$2,1,1)")
                .bind(ticket)
                .bind(file)
                .fetch_one(&mut *worker)
                .await?;
            assert!(locked);
            let active: Option<Uuid> =
                sqlx::query_scalar("SELECT context.embedding_work_record($1)")
                    .bind(ticket)
                    .fetch_one(&mut *worker)
                    .await?;
            assert!(active.is_none(), "an old page could be published");
            worker.rollback().await?;
            anyhow::Ok(())
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::try_join!(replace, publish)
        })
        .await??;
        Ok(())
    }

    // Simulate two workers and an editor without relying on scheduling or timers.
    async fn queue_work(env: &StoreFixture) -> Result<()> {
        let mut tx = env.begin_vault_tx().await?;
        tx.execute("RESET ROLE; SET LOCAL track_functions='all'")
            .await?;
        let claim = "SELECT ticket,writers FROM mcp.claim_embedding_work(
        'default','compatible/v1/3/workload',false,false,ARRAY[1,2])";
        let outstanding = "SELECT count(*) FROM context.embedding_work";
        let (_, writers): (Uuid, Vec<Uuid>) = sqlx::query_as(claim).fetch_one(&mut *tx).await?;
        assert_eq!(writers, vec![env.alice_id.as_uuid()]);
        let count: i64 = sqlx::query_scalar(outstanding).fetch_one(&mut *tx).await?;
        assert_eq!(count, 2 * i64::from(DOCUMENTS));
        tx.execute("DELETE FROM context.embedding_work").await?;
        let calls = "SELECT coalesce(pg_stat_get_xact_function_calls(
        'context._account_record_access(uuid,uuid)'::regprocedure),0)";
        let before: i64 = sqlx::query_scalar(calls).fetch_one(&mut *tx).await?;
        assert!(sqlx::query(claim).fetch_optional(&mut *tx).await?.is_none());
        let after: i64 = sqlx::query_scalar(calls).fetch_one(&mut *tx).await?;
        assert_eq!(before, after, "idle polls should skip document permissions");

        tx.execute(
            "SET LOCAL ROLE myctx_request; SET LOCAL myctx.scopes='console:full';
        SET LOCAL myctx.actor='embedding-worker'",
        )
        .await?;
        let file: Uuid = sqlx::query_scalar(
            "SELECT id FROM context.records WHERE title='Scan 1'
           AND context.save_record(id,revision,NULL,NULL,p_body=>'edit')>1",
        )
        .fetch_one(&mut *tx)
        .await?;
        tx.execute("RESET ROLE").await?;
        let first: Uuid = sqlx::query_scalar(claim).fetch_one(&mut *tx).await?;
        // A competing extractor during a rolling upgrade must not cancel
        // this worker's claim or re-enqueue the other documents.
        let competing = "SELECT ticket,writers FROM mcp.claim_embedding_work(
        'default','compatible/v1/3/workload',false,false,ARRAY[3,2])";
        assert!(
            sqlx::query(competing)
                .fetch_optional(&mut *tx)
                .await?
                .is_none()
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>(outstanding)
                .fetch_one(&mut *tx)
                .await?,
            1
        );
        assert_eq!(
            sqlx::query_scalar::<_, Uuid>("SELECT lease FROM context.embedding_work")
                .fetch_one(&mut *tx)
                .await?,
            first
        );
        assert!(sqlx::query(claim).fetch_optional(&mut *tx).await?.is_none());
        tx.execute("UPDATE context.embedding_work SET ready_at='-infinity'")
            .await?;
        let second: Uuid = sqlx::query_scalar(claim).fetch_one(&mut *tx).await?;
        assert_ne!(first, second, "a crashed worker's lease is replaced");
        // A delayed acknowledgement must leave the successor's claim intact.
        let finish = "SELECT mcp.finish_embedding_work($1,NULL)";
        sqlx::query(finish).bind(first).execute(&mut *tx).await?;
        tx.execute("SET LOCAL ROLE myctx_request").await?;
        let parent = "SELECT context.embedding_work_record($1)";
        let superseded: Option<Uuid> = sqlx::query_scalar(parent)
            .bind(first)
            .fetch_one(&mut *tx)
            .await?;
        assert_eq!(superseded, None);
        let active: Option<Uuid> = sqlx::query_scalar(parent)
            .bind(second)
            .fetch_one(&mut *tx)
            .await?;
        assert_eq!(active, Some(file));
        check_target_lookup(&mut tx, second).await?;
        sqlx::query(
            "SELECT context.replace_file(record_id,2,mime_type,checksum,p_title=>'changed.pdf')
         FROM context.record_versions WHERE record_id=$1 AND replaced_at IS NULL",
        )
        .bind(file)
        .execute(&mut *tx)
        .await?;
        let stale: Option<Uuid> = sqlx::query_scalar(parent)
            .bind(second)
            .fetch_one(&mut *tx)
            .await?;
        assert_eq!(stale, None);
        tx.execute("RESET ROLE").await?;
        sqlx::query(finish).bind(second).execute(&mut *tx).await?;
        let current: Uuid = sqlx::query_scalar(claim).fetch_one(&mut *tx).await?;
        sqlx::query(finish).bind(current).execute(&mut *tx).await?;
        assert!(sqlx::query(claim).fetch_optional(&mut *tx).await?.is_none());
        tx.execute("UPDATE context.embedding_users SET include_files=false")
            .await?;
        assert!(sqlx::query(claim).fetch_optional(&mut *tx).await?.is_some());
        tx.rollback().await?;
        Ok(())
    }

    // Use the worker query against a fully indexed collection. Count rows read
    // both by the outer query and by the visibility policy in the same transaction.
    async fn check_target_lookup(tx: &mut UserTx, ticket: Uuid) -> Result<()> {
        tx.execute(
        "RESET ROLE;
         INSERT INTO context.record_chunks
            (version_id,record_id,model,extractor,page_no,chunk_no,start_char,end_char,embedding)
         SELECT v.id,v.record_id,'compatible/v1/3/workload',least(p,1),p,0,0,100,ARRAY[1,0,0]::real[]
         FROM context.record_versions v CROSS JOIN generate_series(0,2) p
         WHERE v.replaced_at IS NULL AND (v.kind='file' OR p=0);
         ANALYZE context.record_chunks;
         SET LOCAL plan_cache_mode=force_generic_plan;
         SET LOCAL ROLE myctx_request",
    )
    .await?;
        let reads = "SELECT pg_stat_get_xact_tuples_returned('context.record_chunks'::regclass)
        + pg_stat_get_xact_tuples_fetched('context.record_chunks'::regclass)";
        let before: i64 = sqlx::query_scalar(reads).fetch_one(&mut **tx).await?;
        let next = sqlx::query(include_str!("vectors/next_text.sql"))
            .bind(ticket)
            .bind(MODEL)
            .bind(FILE_EXTRACTOR_VERSION)
            .bind(IMPORTED_OCR_VERSION)
            .fetch_optional(&mut **tx)
            .await?;
        assert!(next.is_none(), "the leased file is already indexed");
        let after: i64 = sqlx::query_scalar(reads).fetch_one(&mut **tx).await?;
        assert!(
            after - before < 20,
            "one lease read {} chunks",
            after - before
        );
        Ok(())
    }
}
