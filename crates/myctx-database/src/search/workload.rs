//! Measure work in the caller's transaction. Wall time is diagnostic only.
use std::ops::AsyncFnOnce;
use std::time::Duration;

use anyhow::Result;
use myctx_caller::Caller;
use myctx_sealing::Keys;
use myctx_test_database::{enroll_embeddings, isolated, new_data_key, store_blob};
use myctx_types::{
    CircleName, DocumentSortOrder, EffectiveScopes, FILE_EXTRACTOR_VERSION, FileKind,
    IMPORTED_OCR_VERSION, OriginFilter, PageNumber, RecordKind, RecordPrefix, RecordUuid,
    SnippetSegment, SpaceName, UserId,
};
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Executor as _, PgPool};
use uuid::Uuid;

use crate::access::circles::{CircleDetailOptions, load_circle_detail};
use crate::access::{MemberOrder, load_my_circles};
use crate::db::DbPools;
use crate::from_sqlx;
use crate::records::sensitive::set_sensitive_in_tx;
use crate::search::documents::{
    SEARCH_CANDIDATES, SearchDocumentsQuery, load_file_counts, load_search_previews,
    query_lexical_in_tx,
};
use crate::search::lists::{ListQuery, RecordFilter, SharedWith, browse_in_tx};
use crate::search::relations;
use crate::tx::UserTx;

#[expect(clippy::disallowed_methods, reason = "a caller of the tests")]
fn caller(user: UserId, scopes: EffectiveScopes, actor: &str) -> Caller {
    Caller::new(user, scopes, actor)
}

/// Work for a person on a connection of the administrator, so that a test can go back to it with `RESET ROLE`.
async fn begin_as(admin: &PgPool, user: UserId, scopes: EffectiveScopes) -> Result<UserTx> {
    let timeout = Duration::from_secs(30);
    let pools = DbPools::from_pools(admin.clone(), admin.clone(), timeout, timeout);
    Ok(pools.begin_write_tx(&caller(user, scopes, "test")).await?)
}

struct StoreFixture {
    ephemeral_admin_pool: PgPool,
    pools: DbPools,
    alice_id: UserId,
}

impl StoreFixture {
    async fn begin_vault_tx(&self) -> Result<UserTx> {
        let scopes = EffectiveScopes::console_full().for_background();
        begin_as(&self.ephemeral_admin_pool, self.alice_id, scopes).await
    }
}

async fn with_store(run: impl AsyncFnOnce(&StoreFixture) -> Result<()>) -> Result<()> {
    isolated(async |db| {
        let timeout = Duration::from_secs(30);
        let env = StoreFixture {
            pools: DbPools::from_pools(db.admin.clone(), db.admin.clone(), timeout, timeout),
            ephemeral_admin_pool: db.admin.clone(),
            alice_id: UserId::from_non_nil(db.create_user("alice").await?)?,
        };
        run(&env).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn search_workload() -> Result<()> {
    with_store(run).await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn lists_read_one_page() -> Result<()> {
    with_store(one_page).await
}

/// So many documents, and as many files.
const DOCUMENTS: i32 = 2048;
const MODEL: &str = "compatible/v1/3/workload";

fn plain(text: &str) -> SnippetSegment {
    SnippetSegment {
        text: text.to_string(),
        highlight: false,
    }
}

async fn run(env: &StoreFixture) -> Result<()> {
    let contents = store_blob(&env.ephemeral_admin_pool, "abcdefgh").await?;
    let mut tx = env.begin_vault_tx().await?;
    // PostgreSQL plans for the empty tables, and would then read them completely for each record.
    tx.execute("SET LOCAL enable_seqscan = off").await?;
    sqlx::query(
        "SELECT context.add_record('document',context.acting_user(),'Review '||n,'abcdefgh',
                p_tags=>CASE WHEN n=2 THEN ARRAY['needle'] ELSE '{}'::text[] END,
                p_prefix=>'House/Room '||n%20),
                context.add_record('file',context.acting_user(),'Scan '||n,
                p_mime=>'application/pdf',p_checksum=>$2,p_prefix=>'House/Room '||n%20)
         FROM generate_series(1,$1) n",
    )
    .bind(DOCUMENTS)
    .bind(contents)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO context.record_pages(version_id,record_id,extractor,page_no,body)
         SELECT v.id,v.record_id,$1,p,'zircon page '||p
         FROM context.record_versions v CROSS JOIN generate_series(1,2) p WHERE v.kind='file'",
    )
    .bind(FILE_EXTRACTOR_VERSION)
    .execute(&mut *tx)
    .await?;
    let space: String = sqlx::query_scalar("SELECT context.acting_user()")
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    env.ephemeral_admin_pool.execute("ANALYZE").await?;

    compilation(env).await?;
    keyword_search(env).await?;
    page_search(env).await?;
    one_document(env).await?;
    circle_lists(env).await?;
    lists(env).await?;
    passage_search(env).await?;
    enroll_embeddings(&env.ephemeral_admin_pool, env.alice_id.as_uuid()).await?;
    searchable_records(env).await?;
    queue_work(env).await?;

    // Same records and top hits, with eight times as many chunks.
    let short = rank(env, 1, None, None).await?;
    let long = rank(env, 8, None, None).await?;
    assert_eq!(short, long);
    let filtered = rank(env, 8, None, Some("needle")).await?;
    assert_eq!(filtered, serde_json::json!([long[1]]));
    assert_eq!(rank(env, 8, Some(&space), None).await?, long);
    replacing_page(env).await?;
    Ok(())
}

fn relevance(text: &str, limit: i32) -> SearchDocumentsQuery {
    SearchDocumentsQuery {
        query: Some(text.into()),
        filter: RecordFilter::default(),
        sql_limit: limit,
        sort: DocumentSortOrder::Relevance,
    }
}

// Permission checks push cost estimates past the server's JIT threshold.
// Compiling took most of a search, so user transactions must not do it.
async fn compilation(env: &StoreFixture) -> Result<()> {
    let caller = caller(env.alice_id, EffectiveScopes::console_full(), "jit-test");
    let plan: Value = env
        .pools
        .with_read_tx(&caller, |tx| {
            Box::pin(async move {
                tx.execute("SET LOCAL jit_above_cost=0")
                    .await
                    .map_err(from_sqlx)?;
                sqlx::query_scalar(
                    "EXPLAIN (ANALYZE, FORMAT JSON) SELECT count(*) FROM context.records",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(from_sqlx)
            })
        })
        .await?;
    assert_eq!(plan[0]["Plan"]["Actual Rows"].as_f64(), Some(1.0));
    assert!(plan[0]["JIT"].is_null(), "compiled {}", plan[0]["JIT"]);
    Ok(())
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
        while !sqlx::query_scalar::<_, bool>("SELECT pg_backend_pid()=ANY(pg_blocking_pids($1))")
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
        let active: Option<Uuid> = sqlx::query_scalar("SELECT context.embedding_work_record($1)")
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
        "SET LOCAL ROLE myctx_user; SET LOCAL myctx.scopes='console:full';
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
    tx.execute("SET LOCAL ROLE myctx_user").await?;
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
         SET LOCAL ROLE myctx_user",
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

// Use the application's prepared page read, including its parent version
// guard. A long note with a title-only match needs no body highlighting.
async fn passage_search(env: &StoreFixture) -> Result<()> {
    let mut tx = env.begin_vault_tx().await?;
    tx.execute("RESET ROLE; SET LOCAL track_functions = 'all'; SET LOCAL plan_cache_mode = force_generic_plan")
        .await?;
    tx.execute("SET LOCAL ROLE myctx_user; SET LOCAL myctx.scopes = 'context:read,context:write'")
        .await?;
    tx.execute(
        "SELECT context.add_record('document',context.acting_user(),'Observatory',repeat('quiet garden path ',800)),
                context.add_record('document',context.acting_user(),'Garden',repeat('quiet garden path ',800)||'Observatory')",
    )
    .await?;
    // A reused backend can have unflushed function counts from a prior
    // transaction. Count only the work performed by this search.
    let calls = "SELECT coalesce(pg_stat_get_xact_function_calls(
             'context.preview_window(text,tsquery,regconfig[],context.preview_passages)'::regprocedure),0),
             coalesce(pg_stat_get_xact_function_calls(
             'context.search_headline(text,tsquery,regconfig[])'::regprocedure),0)";
    let before: (i64, i64) = sqlx::query_as(calls).fetch_one(&mut *tx).await?;
    let query = relevance("observatory", 10);
    let mut hits = query_lexical_in_tx(&mut tx, &query).await?;
    assert_eq!(hits.len(), 2);
    let mut stale = hits.clone();
    stale[0].revision -= 1;
    load_search_previews(&mut tx, &mut stale[..1], query.query.as_deref()).await?;
    assert!(stale[0].snippet.is_none());
    load_search_previews(&mut tx, &mut hits, query.query.as_deref()).await?;
    assert_eq!(hits[0].title, "Observatory");
    assert_eq!(
        hits[0].snippet,
        Some(vec![plain(&"quiet garden path ".repeat(14)[..240])])
    );
    assert!(
        hits[1]
            .snippet
            .as_deref()
            .is_some_and(|s| s.iter().any(|s| s.highlight && s.text == "Observatory"))
    );
    let after: (i64, i64) = sqlx::query_as(calls).fetch_one(&mut *tx).await?;
    assert_eq!(
        (after.0 - before.0, after.1 - before.1),
        (2, 1),
        "two visible previews, only one headline"
    );
    tx.rollback().await?;
    Ok(())
}

/// How often the policies looked up the access to single records, and to all of them at once.
async fn checks(conn: &mut sqlx::PgConnection) -> Result<(i64, i64)> {
    Ok(sqlx::query_as(
        "SELECT coalesce(pg_stat_get_xact_function_calls('context._record_access_for_user(uuid,uuid)'::regprocedure),0),
                coalesce(pg_stat_get_xact_function_calls('context.my_records()'::regprocedure),0)",
    )
    .fetch_one(conn)
    .await?)
}

async fn version_scans(conn: &mut sqlx::PgConnection) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "SELECT (pg_stat_get_xact_numscans(oid) + (SELECT sum(pg_stat_get_xact_numscans(indexrelid))
                                                   FROM pg_index WHERE indrelid = c.oid))::bigint
         FROM pg_class c WHERE oid = 'context.record_versions'::regclass",
    )
    .fetch_one(conn)
    .await?)
}

// All titles match. One batch ranks every record. Point policies still check the winners on a generic plan.
async fn keyword_search(env: &StoreFixture) -> Result<()> {
    let mut tx = env.begin_vault_tx().await?;
    tx.execute(
        "RESET ROLE; SET LOCAL track_functions='all'; SET LOCAL plan_cache_mode=force_generic_plan",
    )
    .await?;
    let before = checks(&mut tx).await?;
    tx.execute("SET LOCAL ROLE myctx_user; SET LOCAL myctx.scopes='context:read,vault:read'")
        .await?;
    let query = relevance("review", 10);
    let mut hits = query_lexical_in_tx(&mut tx, &query).await?;
    assert_eq!(hits.len(), query.sql_limit as usize);
    assert!(
        hits.iter()
            .all(|hit| hit.snippet.is_none() && hit.my_access.is_some())
    );
    let calls = "SELECT coalesce(pg_stat_get_xact_function_calls(
         'context.search_headline(text,tsquery,regconfig[])'::regprocedure),0),
         coalesce(pg_stat_get_xact_function_calls('context.search_norm(text)'::regprocedure),0)";
    let (rendered, _): (i64, i64) = sqlx::query_as(calls).fetch_one(&mut *tx).await?;
    assert_eq!(rendered, 0, "ranking must not render headlines");

    tx.execute("RESET ROLE").await?;
    let ranked = checks(&mut tx).await?;
    assert_eq!(ranked.1 - before.1, 1, "one batch for all keyword sources");
    assert!(
        ranked.0 - before.0 <= 2 * i64::from(query.sql_limit),
        "{} checks of single records",
        ranked.0 - before.0
    );
    tx.execute("SET LOCAL ROLE myctx_user").await?;

    // Only the selected page should render, even with a cached plan.
    load_search_previews(&mut tx, &mut hits[3..5], query.query.as_deref()).await?;
    // A changed revision or narrower read scope must suppress the second read.
    hits[5].revision -= 1;
    load_search_previews(&mut tx, &mut hits[5..6], query.query.as_deref()).await?;
    tx.execute("SET LOCAL myctx.scopes='vault:read'").await?;
    load_search_previews(&mut tx, &mut hits[6..7], query.query.as_deref()).await?;
    hits.iter().enumerate().for_each(|(pos, hit)| {
        let shown = (3..5).contains(&pos).then(|| vec![plain("abcdefgh")]);
        assert_eq!(hit.snippet, shown);
        assert_eq!(hit.match_type.as_deref(), Some("title+fts"));
    });
    let (rendered, normalized): (i64, i64) = sqlx::query_as(calls).fetch_one(&mut *tx).await?;
    assert_eq!(rendered, 2, "render one headline per visible page row");
    assert!(normalized < 20, "normalized stored text {normalized} times");
    tx.rollback().await?;
    Ok(())
}

// Both pages of every file match. Only the files that are shown read a page again.
async fn page_search(env: &StoreFixture) -> Result<()> {
    let mut tx = env.begin_vault_tx().await?;
    tx.execute(
        "RESET ROLE; SET LOCAL track_functions='all'; SET LOCAL plan_cache_mode=force_generic_plan",
    )
    .await?;
    let excerpts = "SELECT coalesce(pg_stat_get_xact_function_calls(
        'context.page_excerpt(text,text,tsvector[])'::regprocedure),0)";
    let before = checks(&mut tx).await?;
    tx.execute("SET LOCAL ROLE myctx_user; SET LOCAL myctx.scopes='context:read,vault:read'")
        .await?;
    let mut query = relevance("zircon", 2);
    query.sort = DocumentSortOrder::Title;
    let mut hits = query_lexical_in_tx(&mut tx, &query).await?;
    let pages: Vec<_> = hits
        .iter()
        .map(|hit| (hit.title.as_str(), hit.page))
        .collect();
    let first = PageNumber::try_new(1).ok();
    assert_eq!(pages, [("Scan 1", first), ("Scan 10", first)]);
    assert_eq!(
        sqlx::query_scalar::<_, i64>(excerpts)
            .fetch_one(&mut *tx)
            .await?,
        0
    );

    // A new extraction keeps the revision. Do not show other text as the match.
    let mut stale = hits.clone();
    load_search_previews(&mut tx, &mut hits[..1], query.query.as_deref()).await?;
    assert_eq!(hits[0].excerpt.as_deref(), Some("zircon page 1"));
    assert_eq!(
        sqlx::query_scalar::<_, i64>(excerpts)
            .fetch_one(&mut *tx)
            .await?,
        1
    );
    tx.execute("RESET ROLE; UPDATE context.record_pages SET body='different text'; SET LOCAL ROLE myctx_user")
        .await?;
    load_search_previews(&mut tx, &mut stale, query.query.as_deref()).await?;
    assert!(stale.iter().all(|hit| hit.excerpt.is_none()));
    tx.execute("RESET ROLE").await?;
    let after = checks(&mut tx).await?;
    assert_eq!(after.1 - before.1, 1, "one batch for all pages");
    assert!(
        after.0 - before.0 <= 30,
        "{} checks of single records",
        after.0 - before.0
    );
    tx.rollback().await?;
    Ok(())
}

// A list checks access in batches, never for each record, whatever the filter.
async fn lists(env: &StoreFixture) -> Result<()> {
    // The batch mode must end with the transaction, not stay on the pooled connection. Only a commit can leak it.
    let one = PgPoolOptions::new()
        .max_connections(1)
        .connect_with((*env.ephemeral_admin_pool.connect_options()).clone())
        .await?;
    one.execute("INSERT INTO context.users(username) VALUES ('bob')")
        .await?;
    let mut tx = begin_as(&one, env.alice_id, EffectiveScopes::console_full()).await?;
    // The newest files are on a document, and Bob can open many documents.
    tx.execute(
        "INSERT INTO context.record_links(from_id,to_id,relation)
         SELECT d.id,f.id,'attachment' FROM context.records d, context.records f
         WHERE d.title='Review 3' AND f.title LIKE 'Scan 20%';
         INSERT INTO context.record_members(record_id,user_id,role)
         SELECT r.id,context.resolve_user_id('bob'),'read' FROM context.records r WHERE r.title LIKE 'Review 1%';
         RESET ROLE; ANALYZE context.record_links; ANALYZE context.record_members;
         SET LOCAL track_functions='all'; SET LOCAL ROLE myctx_user",
    )
    .await?;
    let mut before = (checks(&mut tx).await?, version_scans(&mut tx).await?);
    let any = RecordFilter::default;
    let filters = [
        (any(), 20),
        // All records have a prefix, and an empty one is no filter.
        (
            RecordFilter {
                prefix: Some(RecordPrefix::default()),
                ..any()
            },
            20,
        ),
        (
            RecordFilter {
                file_type: Some(FileKind::Pdf),
                ..any()
            },
            20,
        ),
        (
            RecordFilter {
                file_type: Some(FileKind::Image),
                ..any()
            },
            0,
        ),
        (
            RecordFilter {
                attached: Some(false),
                ..any()
            },
            20,
        ),
        (
            RecordFilter {
                attached: Some(true),
                ..any()
            },
            20,
        ),
        (
            RecordFilter {
                origin: Some(OriginFilter::Note),
                ..any()
            },
            20,
        ),
        (
            RecordFilter {
                shared_with: Some(SharedWith::Me),
                ..any()
            },
            0,
        ),
        (
            RecordFilter {
                shared_with: Some(SharedWith::Name(SpaceName::try_new("bob")?)),
                ..any()
            },
            20,
        ),
    ];
    for (filter, rows) in filters {
        let (attached, origin) = (filter.attached, filter.origin);
        let what = format!("{filter:?}");
        let page = browse_in_tx(
            &mut tx,
            ListQuery {
                filter,
                limit: 20,
                ..ListQuery::default()
            },
        )
        .await?;
        assert_eq!(page.rows.len(), rows, "{what}");
        // Files come from no mailbox, so nobody wrote them as a note either.
        assert!(
            origin.is_none() || page.rows.iter().all(|row| row.kind == RecordKind::Document),
            "{what}"
        );
        assert!(
            page.rows
                .iter()
                .all(|row| row.file.is_some() == (row.kind == RecordKind::File)),
            "{what}"
        );
        assert!(
            attached.is_none_or(|on| page
                .rows
                .iter()
                .filter_map(|row| row.file.as_ref())
                .all(|file| file.attached_to.is_empty() != on)),
            "{what}"
        );
        let after = (checks(&mut tx).await?, version_scans(&mut tx).await?);
        // Only the details of the files that are shown check a record on its own.
        let single = after.0.0 - before.0.0;
        let batches = after.0.1 - before.0.1;
        // A type that no file has does not look up each file.
        let scans = after.1 - before.1;
        assert!(single <= 400, "{what}: {single} checks of single records");
        assert!(batches <= 10, "{what}: {batches} batches");
        assert!(scans <= 100, "{what}: {scans} scans of versions");
        before = after;
    }
    tx.execute("RESET ROLE").await?;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    let after: (i32, Option<String>) = sqlx::query_as(
        "SELECT pg_backend_pid(), nullif(current_setting('myctx.keyword_search',true),'')",
    )
    .fetch_one(&one)
    .await?;
    assert_eq!(after, (pid, None));
    one.close().await;
    Ok(())
}

/// A list checks the access once and reads the texts of one page, however many records there are.
async fn one_page(env: &StoreFixture) -> Result<()> {
    let mut tx = env.begin_vault_tx().await?;
    tx.execute("SELECT context.add_record('document', 'alice', 'Note ' || n) FROM generate_series(1, 300) n")
        .await?;
    tx.execute("RESET ROLE; SET LOCAL track_functions = 'all'; SET LOCAL ROLE myctx_user")
        .await?;
    let calls = "SELECT coalesce(sum(calls), 0)::bigint FROM pg_stat_xact_user_functions
                 WHERE funcname IN ('my_record_access', 'may_read', 'person_name', 'record_key')";
    let before: i64 = sqlx::query_scalar(calls).fetch_one(&mut *tx).await?;
    let list = ListQuery {
        filter: RecordFilter {
            space: Some("alice".into()),
            ..RecordFilter::default()
        },
        limit: 10,
        ..ListQuery::default()
    };
    assert_eq!(browse_in_tx(&mut tx, list).await?.rows.len(), 10);
    let after: i64 = sqlx::query_scalar(calls).fetch_one(&mut *tx).await?;
    // Each of the four once or twice for a row that is shown.
    assert!(
        (1..=100).contains(&(after - before)),
        "{} calls",
        after - before
    );
    Ok(())
}

// What belongs to one document, and a document with a key, does not check the access to every other record.
async fn one_document(env: &StoreFixture) -> Result<()> {
    let mut tx = env.begin_vault_tx().await?;
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "INSERT INTO context.record_links(from_id,to_id,relation)
         SELECT d.id,f.id,'attachment' FROM context.records d, context.records f
         WHERE d.title='Review 2' AND f.title LIKE 'Scan 1%' RETURNING from_id",
    )
    .fetch_all(&mut *tx)
    .await?;
    let id: RecordUuid = ids[0].try_into()?;
    sqlx::query("SELECT context.set_record_key($1,'needle')")
        .bind(ids[0])
        .execute(&mut *tx)
        .await?;
    tx.execute("RESET ROLE; ANALYZE context.record_links; SET LOCAL track_functions='all'; SET LOCAL ROLE myctx_user")
        .await?;
    let before = checks(&mut tx).await?;
    let by_key: Uuid = sqlx::query_scalar(
        "SELECT d.id FROM context.find_record_by_key(context.acting_user(),'needle') f
         JOIN context.records d ON d.id=f.record_id",
    )
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!(by_key, ids[0]);
    let found = checks(&mut tx).await?;
    assert!(
        found.0 - before.0 < 10,
        "{} checks for one key",
        found.0 - before.0
    );
    assert_eq!(
        load_file_counts(&mut tx, &[id]).await?[&id],
        ids.len() as i64
    );
    tx.execute("SET LOCAL myctx.keyword_search='off'").await?;
    assert!(
        relations::load_in_tx(&mut tx, id, &Keys::default())
            .await?
            .is_some()
    );
    let after = checks(&mut tx).await?;
    assert!(
        after.0 - found.0 < 50,
        "{} checks for one document",
        after.0 - found.0
    );
    tx.rollback().await?;
    Ok(())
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

// Lists and counts of a circle with all records check the access in batches. Changing a document with its files reads
// the words of all texts once.
async fn circle_lists(env: &StoreFixture) -> Result<()> {
    let mut tx = env.begin_vault_tx().await?;
    tx.execute(
        "INSERT INTO context.circles(name) VALUES ('big_circle');
         INSERT INTO context.record_circles(record_id,circle,access) SELECT id,'big_circle','read' FROM context.records;
         RESET ROLE; ANALYZE context.record_circles; SET LOCAL track_functions='all'; SET LOCAL ROLE myctx_user",
    )
    .await?;
    let circle = CircleName::try_new("big_circle")?;
    let all = i64::from(DOCUMENTS);
    let start = checks(&mut tx).await?;
    let mine = load_my_circles(&mut tx).await?;
    assert_eq!((mine[0].document_count, mine[0].file_count), (all, all));
    let lists = checks(&mut tx).await?;
    tx.execute("SET LOCAL myctx.keyword_search='off'").await?;
    let options = CircleDetailOptions::new(MemberOrder::UsernameAsc, true);
    load_circle_detail(&mut tx, &circle, env.alice_id, options).await?;
    let detail = checks(&mut tx).await?;
    tx.execute("SET LOCAL myctx.keyword_search='off'").await?;
    let shared = ListQuery {
        filter: RecordFilter {
            shared_with: Some(SharedWith::Name(SpaceName::try_new("big_circle")?)),
            ..RecordFilter::default()
        },
        limit: 10,
        ..ListQuery::default()
    };
    assert_eq!(browse_in_tx(&mut tx, shared).await?.rows.len(), 10);
    let page = checks(&mut tx).await?;
    [
        ("my circles", start, lists),
        ("one circle", lists, detail),
        ("what a circle can see", detail, page),
    ]
    .into_iter()
    .for_each(|(what, before, after)| {
        let single = after.0 - before.0;
        assert!(single <= 50, "{what}: {single} checks of single records");
    });

    tx.execute(
        "SET LOCAL myctx.keyword_search='off'; SET LOCAL myctx.scopes='console:full';
         INSERT INTO context.record_links(from_id,to_id,relation) SELECT d.id,f.id,'attachment'
         FROM context.records d, context.records f WHERE d.title='Review 3' AND f.title IN ('Scan 1','Scan 2','Scan 3')",
    )
    .await?;
    let (document, revision): (Uuid, i32) =
        sqlx::query_as("SELECT id,revision FROM context.records WHERE title='Review 3'")
            .fetch_one(&mut *tx)
            .await?;
    let files: Vec<(Uuid, i32)> = sqlx::query_as(
        "SELECT r.id,r.revision FROM context.record_links l JOIN context.records r ON r.id=l.to_id WHERE l.from_id=$1",
    )
    .bind(document)
    .fetch_all(&mut *tx)
    .await?;
    let records = files
        .into_iter()
        .chain([(document, revision)])
        .map(|(id, revision)| Ok((RecordUuid::try_from(id)?, Some(revision))))
        .collect::<Result<_>>()?;
    set_sensitive_in_tx(&mut tx, &records, true, &Keys::from(new_data_key()?.1)).await?;
    let (marked, rebuilt): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM context.records WHERE sensitive),
                pg_stat_get_xact_function_calls('context.rebuild_vocabulary()'::regprocedure)",
    )
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!((marked, rebuilt), (4, 1));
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
    tx.execute("SET LOCAL ROLE myctx_user; SET LOCAL myctx.scopes='context:read,vault:read'")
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
            tx.execute("SET LOCAL ROLE myctx_user").await?;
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
