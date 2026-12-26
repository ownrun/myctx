//! Measure work in the caller's transaction. Wall time is diagnostic only.
use anyhow::{Context, Result};
use myctx_core::db::TxContext;
use myctx_core::error::AppError;
use myctx_core::types::{FILE_EXTRACTOR_VERSION, IMPORTED_OCR_VERSION};
use myctx_postgres_tests::{allow_temporary_objects, enroll_embeddings};
use myctx_store::documents::{
    BrowseDocumentsQuery, DocumentSortOrder, ExpiringDocumentsQuery, SEARCH_CANDIDATES,
    SearchDocumentsQuery, load_search_previews, query_browse_documents, query_expiring_documents,
    query_lexical_in_tx,
};
use myctx_store::{FileSearch, browse_files};
use myctx_types::EffectiveScopes;
use serde_json::Value;
use sqlx::{Connection as _, Executor as _};
use uuid::Uuid;

use super::StoreFixture;

const DOCUMENTS: i32 = 2048;
const MODEL: &str = "compatible/v1/3/workload";

pub async fn run(env: &StoreFixture) -> Result<()> {
    let mut tx = env.begin_vault_tx().await?;
    sqlx::query(
        "INSERT INTO context.documents(space,title,body,tags)
         SELECT context.acting_user(),'Review '||n,'abcdefgh',
                CASE WHEN n=2 THEN ARRAY['needle'] ELSE '{}'::text[] END FROM generate_series(1,$1) n",
    )
    .bind(DOCUMENTS)
    .execute(&mut *tx)
    .await?;
    tx.execute(
        "INSERT INTO vault.files(document_id,filename,mime_type,data)
         SELECT id,'review.txt','text/plain','abcdefgh' FROM context.documents",
    )
    .await?;
    let space: String = sqlx::query_scalar("SELECT context.acting_user()")
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;

    compilation(env).await?;
    keyword_search(env).await?;
    attachment_window(env).await?;
    files_list(env).await?;
    list_previews(env).await?;
    mixed_evidence(env).await?;
    passage_search(env).await?;
    enroll_embeddings(&env.ephemeral_admin_pool, env.alice_id.as_uuid()).await?;
    allow_temporary_objects(&env.ephemeral_admin_pool).await?;
    queue_work(env).await?;

    // Same documents, files and top hits, with eight times as many chunks.
    let short = rank(env, 1, None, None).await?;
    let long = rank(env, 8, None, None).await?;
    assert_eq!(short, long);
    let filtered = rank(env, 8, None, Some(vec!["needle".to_string()])).await?;
    assert_eq!(filtered, serde_json::json!([long[1]]));
    assert_eq!(rank(env, 8, Some(&space), None).await?, long);
    replacing_page(env).await?;
    Ok(())
}

// Permission checks push cost estimates past the server's JIT threshold.
// Compiling took most of a search, so user transactions must not do it.
async fn compilation(env: &StoreFixture) -> Result<()> {
    let ctx = TxContext::read_only(
        env.alice_id,
        EffectiveScopes::console_full(),
        "jit-test".into(),
        std::time::Duration::from_secs(30),
    );
    let plan: Value = env
        .pools
        .with_user_tx(&ctx, |tx| {
            Box::pin(async move {
                tx.execute("SET LOCAL jit_above_cost=0")
                    .await
                    .map_err(AppError::from_sqlx)?;
                sqlx::query_scalar(
                    "EXPLAIN (ANALYZE, FORMAT JSON) SELECT count(*) FROM context.documents",
                )
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)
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
    let file: Uuid = sqlx::query_scalar(
        "INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
         SELECT f.id,f.checksum,1,1,'old' FROM vault.files f JOIN context.documents d
         ON d.id=f.document_id WHERE d.title='Review 1' RETURNING file_id",
    )
    .fetch_one(db)
    .await?;
    let ticket: Uuid = sqlx::query_scalar(
        "UPDATE context.embedding_work SET lease=gen_random_uuid()
         WHERE document_id=(SELECT document_id FROM vault.files WHERE id=$1) RETURNING lease",
    )
    .bind(file)
    .fetch_one(db)
    .await?;
    let mut editor = db.begin().await?;
    sqlx::query("UPDATE vault.file_pages SET body='new' WHERE file_id=$1")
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
        editor.commit().await
    };
    let publish = async {
        let locked: bool = sqlx::query_scalar("SELECT context.lock_embedding_page($1,$2,1,1)")
            .bind(ticket)
            .bind(file)
            .fetch_one(&mut *worker)
            .await?;
        assert!(locked);
        let active: Option<Uuid> = sqlx::query_scalar("SELECT context.embedding_work_document($1)")
            .bind(ticket)
            .fetch_one(&mut *worker)
            .await?;
        assert!(active.is_none(), "an old page could be published");
        worker.rollback().await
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
    assert_eq!(count, i64::from(DOCUMENTS));
    tx.execute("DELETE FROM context.embedding_work").await?;
    let calls = "SELECT coalesce(pg_stat_get_xact_function_calls(
        'context._account_document_access(uuid,uuid)'::regprocedure),0)";
    let before: i64 = sqlx::query_scalar(calls).fetch_one(&mut *tx).await?;
    assert!(sqlx::query(claim).fetch_optional(&mut *tx).await?.is_none());
    let after: i64 = sqlx::query_scalar(calls).fetch_one(&mut *tx).await?;
    assert_eq!(before, after, "idle polls should skip document permissions");

    tx.execute(
        "SET LOCAL ROLE myctx_vault; SET LOCAL myctx.scopes='console:full';
        SET LOCAL myctx.actor='embedding-worker'",
    )
    .await?;
    let doc: Uuid = sqlx::query_scalar(
        "UPDATE context.documents SET body='edit' WHERE title='Review 1' RETURNING id",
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
    tx.execute("SET LOCAL ROLE myctx_vault").await?;
    let parent = "SELECT context.embedding_work_document($1)";
    let superseded: Option<Uuid> = sqlx::query_scalar(parent)
        .bind(first)
        .fetch_one(&mut *tx)
        .await?;
    assert_eq!(superseded, None);
    let active: Option<Uuid> = sqlx::query_scalar(parent)
        .bind(second)
        .fetch_one(&mut *tx)
        .await?;
    assert_eq!(active, Some(doc));
    check_target_lookup(&mut tx, second).await?;
    sqlx::query("UPDATE vault.files SET filename='changed.txt' WHERE document_id=$1")
        .bind(doc)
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
async fn check_target_lookup(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ticket: Uuid,
) -> Result<()> {
    tx.execute("RESET ROLE;
        INSERT INTO context.target_embeddings
            (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
         SELECT document_id,'compatible/v1/3/workload',id,filename,0,0,0,0,0,ARRAY[1,0,0]::real[]
         FROM vault.files;
         ANALYZE context.target_embeddings;
         SET LOCAL plan_cache_mode=force_generic_plan;
         SET LOCAL ROLE myctx_vault").await?;
    sqlx::query("SELECT set_config('myctx.embedding_ticket',$1,true)")
        .bind(ticket.to_string())
        .execute(&mut **tx)
        .await?;
    let reads = "SELECT pg_stat_get_xact_tuples_returned('context.target_embeddings'::regclass)
        + pg_stat_get_xact_tuples_fetched('context.target_embeddings'::regclass)";
    let before: i64 = sqlx::query_scalar(reads).fetch_one(&mut **tx).await?;
    let next = sqlx::query(include_str!(
        "../../../myctx-store/src/embeddings/next_target.sql"
    ))
    .bind(false)
    .bind(FILE_EXTRACTOR_VERSION)
    .bind(MODEL)
    .bind(ticket)
    .bind(IMPORTED_OCR_VERSION)
    .fetch_optional(&mut **tx)
    .await?;
    assert!(next.is_none(), "the leased file is already indexed");
    let after: i64 = sqlx::query_scalar(reads).fetch_one(&mut **tx).await?;
    assert!(
        after - before < 20,
        "one lease read {} target rows",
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
    tx.execute("SET LOCAL ROLE myctx_vault; SET LOCAL myctx.scopes = 'context:read,context:write'")
        .await?;
    tx.execute(
        "INSERT INTO context.documents(space,title,body) VALUES
         (context.acting_user(),'Observatory',repeat('quiet garden path ',800)),
         (context.acting_user(),'Garden',repeat('quiet garden path ',800)||'Observatory')",
    )
    .await?;
    // A reused backend can have unflushed function counts from a prior
    // transaction. Count only the work performed by this search.
    let calls = "SELECT coalesce(pg_stat_get_xact_function_calls(
             'context.preview_window(text,tsquery,regconfig[],context.preview_passages)'::regprocedure),0),
             coalesce(pg_stat_get_xact_function_calls(
             'context.search_headline(text,tsquery,regconfig[])'::regprocedure),0)";
    let before: (i64, i64) = sqlx::query_as(calls).fetch_one(&mut *tx).await?;
    let query = SearchDocumentsQuery {
        query: Some("observatory".into()),
        space: None,
        tags: None,
        include_archived: false,
        sql_limit: 10,
        expiring: None,
        origin: None,
        source_prefix: None,
        sort: DocumentSortOrder::Relevance,
    };
    let mut hits = query_lexical_in_tx(&mut tx, &query, true, true).await?;
    assert_eq!(hits.len(), 2);
    let mut stale = hits.clone();
    stale[0].version -= 1;
    load_search_previews(&mut tx, &mut stale[..1], query.query.as_deref()).await?;
    assert!(stale[0].snippet.is_none());
    load_search_previews(&mut tx, &mut hits, query.query.as_deref()).await?;
    assert_eq!(hits[0].title, "Observatory");
    assert_eq!(
        hits[0].snippet.as_deref(),
        Some(&"quiet garden path ".repeat(14)[..240])
    );
    assert!(
        hits[1]
            .snippet
            .as_deref()
            .is_some_and(|s| s.contains("**Observatory**"))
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

// All titles and filenames match. One batch ranks every source. Point
// policies still check the winning documents and files on a generic plan.
async fn keyword_search(env: &StoreFixture) -> Result<()> {
    let mut tx = env.begin_vault_tx().await?;
    tx.execute("RESET ROLE").await?;
    tx.execute("SET LOCAL track_functions = 'all'").await?;
    tx.execute("SET LOCAL plan_cache_mode = force_generic_plan")
        .await?;
    let batches = "SELECT coalesce(pg_stat_get_xact_function_calls(
        'context._search_access()'::regprocedure),0)";
    let initial: i64 = sqlx::query_scalar(batches).fetch_one(&mut *tx).await?;
    let before = checks(&mut tx).await?;
    tx.execute("SET LOCAL ROLE myctx_vault").await?;
    tx.execute("SET LOCAL myctx.scopes = 'context:read,vault:read'")
        .await?;
    let query = SearchDocumentsQuery {
        query: Some("review".into()),
        space: None,
        tags: None,
        include_archived: false,
        sql_limit: 10,
        expiring: None,
        origin: None,
        source_prefix: None,
        sort: DocumentSortOrder::Relevance,
    };
    let mut hits = query_lexical_in_tx(&mut tx, &query, true, true).await?;
    assert_eq!(hits.len(), query.sql_limit as usize);
    assert!(hits.iter().all(|hit| hit.snippet.is_none()));
    let calls = "SELECT coalesce(pg_stat_get_xact_function_calls(
         'context.search_headline(text,tsquery,regconfig[])'::regprocedure),0)";
    let rendered: i64 = sqlx::query_scalar(calls).fetch_one(&mut *tx).await?;
    assert_eq!(rendered, 0, "ranking must not render headlines");

    tx.execute("RESET ROLE").await?;
    let ranked = checks(&mut tx).await?;
    let total: i64 = sqlx::query_scalar(batches).fetch_one(&mut *tx).await?;
    assert_eq!(
        total - initial,
        1,
        "one document grant batch across all keyword sources"
    );
    // One point policy per returned document. No typo or file point checks.
    assert_eq!(ranked.4 - before.4, i64::from(query.sql_limit));
    assert!(hits.iter().all(|hit| hit.matches.is_none()));
    tx.execute("SET LOCAL ROLE myctx_vault").await?;

    // Only the selected page should render, even with a cached plan.
    load_search_previews(&mut tx, &mut hits[3..5], query.query.as_deref()).await?;
    hits.iter().enumerate().for_each(|(pos, hit)| {
        assert_eq!(
            hit.snippet.as_deref(),
            (3..5).contains(&pos).then_some("abcdefgh")
        );
    });
    // A changed version or narrower read scope must suppress the second read.
    hits[5].version -= 1;
    load_search_previews(&mut tx, &mut hits[5..6], query.query.as_deref()).await?;
    tx.execute("SET LOCAL myctx.scopes = 'vault:read'").await?;
    load_search_previews(&mut tx, &mut hits[6..7], query.query.as_deref()).await?;
    assert!(hits[5].snippet.is_none() && hits[6].snippet.is_none());
    let rendered: i64 = sqlx::query_scalar(calls).fetch_one(&mut *tx).await?;
    assert_eq!(rendered, 2, "render one headline per visible page row");
    tx.execute("RESET ROLE").await?;
    let normalizations: i64 = sqlx::query_scalar(
        "SELECT coalesce(pg_stat_get_xact_function_calls(
        'context.search_norm(text)'::regprocedure),0)",
    )
    .fetch_one(&mut *tx)
    .await?;
    assert!(
        normalizations < 20,
        "normalized stored text {normalizations} times"
    );
    let after = checks(&mut tx).await?;
    tx.rollback().await?;
    hits.iter().enumerate().for_each(|(pos, hit)| {
        assert!(hit.my_access.is_some());
        if !(3..5).contains(&pos) {
            assert!(hit.matches.is_none());
            return;
        }
        assert_eq!(hit.match_type.as_deref(), Some("title+fts"));
        assert_eq!(
            hit.matches.as_deref().and_then(|m| m[0].filename()),
            Some("review.txt")
        );
    });
    assert_eq!(
        after.4 - ranked.4,
        4,
        "check only two documents and their files"
    );
    Ok(())
}

// Both parents have many matching pages. Only one parent's ordinary
// files should reach the invoker's evidence and page policies.
async fn attachment_window(env: &StoreFixture) -> Result<()> {
    const FILES: i32 = 48;
    let mut tx = env.begin_vault_tx().await?;
    tx.execute("RESET ROLE").await?;
    sqlx::query(
        "WITH added AS (
            INSERT INTO vault.files(document_id,filename,mime_type,data)
            SELECT id,'scan-'||n||'.pdf','application/pdf','sample'
            FROM context.documents CROSS JOIN generate_series(1,$1) n
            WHERE title IN ('Review 1','Review 2') RETURNING id,checksum
         )
         INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
         SELECT id,checksum,$2,p,'zircon page '||p FROM added CROSS JOIN generate_series(1,2) p",
    )
    .bind(FILES)
    .bind(FILE_EXTRACTOR_VERSION)
    .execute(&mut *tx)
    .await?;
    tx.execute("SET LOCAL track_functions='all'; SET LOCAL plan_cache_mode=force_generic_plan")
        .await?;
    let counts = "SELECT
        coalesce(pg_stat_get_xact_function_calls('context._search_access()'::regprocedure),0),
        coalesce(pg_stat_get_xact_function_calls('context.keyword_evidence(uuid,jsonb,text,integer)'::regprocedure),0),
        coalesce(pg_stat_get_xact_function_calls('context.vault_parent_document_meta(uuid,boolean)'::regprocedure),0)";
    let before: (i64, i64, i64) = sqlx::query_as(counts).fetch_one(&mut *tx).await?;
    let grants = checks(&mut tx).await?.4;
    tx.execute("SET LOCAL ROLE myctx_vault; SET LOCAL myctx.scopes='context:read,vault:read'")
        .await?;
    let query = SearchDocumentsQuery {
        query: Some("zircon".into()),
        space: None,
        tags: None,
        include_archived: false,
        sql_limit: 2,
        expiring: None,
        origin: None,
        source_prefix: None,
        sort: DocumentSortOrder::Title,
    };
    let mut hits = query_lexical_in_tx(&mut tx, &query, true, true).await?;
    assert_eq!(hits.len(), 2);
    assert!(hits.iter().all(|hit| hit.matches.is_none()));
    assert_eq!(hits[0].title, "Review 1");
    let mut mixed = hits[..1].to_vec();
    load_search_previews(&mut tx, &mut hits[..1], query.query.as_deref()).await?;
    assert!(hits[1].matches.is_none());
    let matches = hits[0].matches.as_deref().context("missing file hits")?;
    assert_eq!(matches.len(), FILES as usize);
    assert!(
        matches
            .iter()
            .all(|m| m.page() == Some(1) && m.excerpt() == Some("zircon page 1"))
    );

    tx.execute("RESET ROLE").await?;
    let after: (i64, i64, i64) = sqlx::query_as(counts).fetch_one(&mut *tx).await?;
    assert_eq!(after.0 - before.0, 1, "one grant batch");
    assert_eq!(
        after.1 - before.1,
        1,
        "only the winning document needs evidence"
    );
    assert_eq!(
        after.2 - before.2,
        i64::from(FILES),
        "one visible page per winning file"
    );
    // Both ranked documents, one selected parent, and at most three
    // access checks per selected file (file, page and page parent).
    let lookups = checks(&mut tx).await?.4 - grants;
    assert!(
        lookups <= 3 + 3 * i64::from(FILES),
        "{lookups} scalar grant lookups"
    );

    // A semantic hit on a different page of the same file must survive
    // fusion as one match, with the first matching keyword page preferred.
    mixed[0].matches = Some(vec![myctx_core::types::SearchMatch::File {
        file_id: matches[0].file_id().context("missing file_id")?,
        filename: matches[0].filename().unwrap_or_default().to_string(),
        page: Some(2),
        excerpt: None,
    }]);
    tx.execute("SET LOCAL ROLE myctx_vault").await?;
    load_search_previews(&mut tx, &mut mixed, query.query.as_deref()).await?;
    assert_eq!(mixed[0].matches, hits[0].matches);

    let mut restricted = hits[1..].to_vec();
    tx.execute("SET LOCAL myctx.scopes='context:read'").await?;
    load_search_previews(&mut tx, &mut restricted, query.query.as_deref()).await?;
    assert!(restricted[0].matches.is_none());

    // A replacement extraction can keep the same checksum and document
    // version. Do not return unrelated text at the old page coordinates.
    tx.execute("RESET ROLE").await?;
    sqlx::query(
        "UPDATE vault.file_pages SET body='different text'
         WHERE file_id IN (SELECT id FROM vault.files WHERE document_id=$1)",
    )
    .bind(hits[1].id.as_uuid())
    .execute(&mut *tx)
    .await?;
    tx.execute("SET LOCAL ROLE myctx_vault; SET LOCAL myctx.scopes='context:read,vault:read'")
        .await?;
    load_search_previews(&mut tx, &mut hits[1..], query.query.as_deref()).await?;
    assert!(hits[1].matches.is_none());
    tx.rollback().await?;
    Ok(())
}

// Files checks access once per file, never once per page. Names and titles
// match like document search, ignoring accents and punctuation.
async fn files_list(env: &StoreFixture) -> Result<()> {
    let mut tx = env.begin_vault_tx().await?;
    tx.execute("RESET ROLE").await?;
    sqlx::query(
        "WITH doc AS (
            INSERT INTO context.documents(space,title)
            VALUES (context.acting_user(),'D\u{e9}m\u{e9}nagement') RETURNING id,title
         ), added AS (
            INSERT INTO vault.files(document_id,filename,description,mime_type,data,is_secret,archived_at)
            SELECT d.id,v.filename,v.description,v.mime,'sample',v.hidden,v.archived
            FROM (SELECT id,title FROM context.documents WHERE title='Review 1'
                  UNION ALL SELECT id,title FROM doc) d
            JOIN (VALUES
                ('Review 1','R\u{e9}sum\u{e9}-2026.pdf','Caf\u{e9} lease','application/pdf',false,NULL),
                ('Review 1','Safe_Code.pdf','quokka','application/pdf',true,NULL),
                ('Review 1','Outdated.pdf','','application/pdf',false,now()),
                ('D\u{e9}m\u{e9}nagement','scan.png','','image/png',false,NULL)
            ) v(title,filename,description,mime,hidden,archived) USING(title)
            RETURNING id,checksum,filename
         )
         INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
         SELECT id,checksum,$1,p,'wombat page '||p FROM added CROSS JOIN generate_series(1,100) p
         WHERE filename<>'scan.png'
         UNION ALL SELECT id,checksum,$2,1,'numbat' FROM added WHERE filename='scan.png'
         UNION ALL SELECT id,checksum,$1+$2,1,'bilby' FROM added WHERE filename='scan.png'",
    )
    .bind(FILE_EXTRACTOR_VERSION)
    .bind(IMPORTED_OCR_VERSION)
    .execute(&mut *tx)
    .await?;
    let meta = "SELECT coalesce(pg_stat_get_xact_function_calls(
        'context.vault_parent_document_meta(uuid,boolean)'::regprocedure),0)";
    let files: i64 = sqlx::query_scalar("SELECT count(*) FROM vault.files")
        .fetch_one(&mut *tx)
        .await?;
    tx.execute("SET LOCAL track_functions='all'").await?;
    let before = (
        checks(&mut tx).await?.0,
        sqlx::query_scalar::<_, i64>(meta)
            .fetch_one(&mut *tx)
            .await?,
    );
    tx.execute("SET LOCAL ROLE myctx_vault; SET LOCAL myctx.scopes='console:full'")
        .await?;
    // Query, kind and space, then the only match with its page.
    let resume = "R\u{e9}sum\u{e9}-2026.pdf";
    let searches = [
        ("wombat", None, None, Some((resume, Some(1)))),
        ("resume 2026", None, None, Some((resume, None))),
        ("CAFE", None, None, Some((resume, None))),
        ("demenagement", None, None, Some(("scan.png", None))),
        ("safe code", None, None, Some(("Safe_Code.pdf", None))),
        // Imported text has no page numbers.
        ("numbat", Some("image"), None, Some(("scan.png", None))),
        ("numbat", Some("pdf"), None, None),
        ("numbat", None, Some("elsewhere"), None),
        // Text from another extractor version, a replaced file, a protected
        // description, an absent word and a query without words.
        ("bilby", None, None, None),
        ("outdated", None, None, None),
        ("quokka", None, None, None),
        ("absentword", None, None, None),
        ("-", None, None, None),
    ];
    for (query, kind, space, expected) in searches {
        let parsed_kind = FileSearch::parse_kind(kind.map(str::to_owned))?;
        let search = FileSearch::new(
            Some(query.into()),
            parsed_kind,
            space.map(str::to_owned),
            None,
            10,
        )?;
        let found = browse_files(&mut tx, search).await?;
        let matches: Vec<_> = found
            .files
            .iter()
            .map(|f| (f.file.filename.as_str(), f.page))
            .collect();
        assert_eq!(
            matches,
            Vec::from_iter(expected),
            "{query} {kind:?} {space:?}"
        );
    }
    tx.execute("RESET ROLE").await?;
    let calls = sqlx::query_scalar::<_, i64>(meta)
        .fetch_one(&mut *tx)
        .await?
        - before.1;
    assert!(calls > 0, "access measurement inactive");
    assert!(
        calls <= files * searches.len() as i64,
        "{calls} parent checks for {files} files"
    );
    assert_eq!(
        checks(&mut tx).await?.0,
        before.0,
        "scalar document access checks"
    );
    tx.rollback().await?;

    // The batch mode must end with the transaction, not stay on the pooled
    // connection. Only a commit can leak it.
    let mut conn = env.ephemeral_admin_pool.acquire().await?;
    let mut tx = conn.begin().await?;
    sqlx::query(
        "SELECT set_config('myctx.user_id',$1,true),set_config('myctx.scopes','console:full',true)",
    )
    .bind(env.alice_id.as_uuid().to_string())
    .execute(&mut *tx)
    .await?;
    tx.execute("SET LOCAL ROLE myctx_vault").await?;
    let page = browse_files(&mut tx, FileSearch::new(None, None, None, None, 1)?).await?;
    assert_eq!(page.files.len(), 1);
    tx.commit().await?;
    let mode: Option<String> =
        sqlx::query_scalar("SELECT nullif(current_setting('myctx.keyword_search',true),'')")
            .fetch_one(&mut *conn)
            .await?;
    assert_eq!(mode, None);
    Ok(())
}

// A list previews one page. It must not read the bodies of all other documents.
async fn list_previews(env: &StoreFixture) -> Result<()> {
    let mut tx = env.begin_vault_tx().await?;
    // Random text stays large, so PostgreSQL stores it outside the table.
    tx.execute(
        "INSERT INTO context.documents(space,title,body,tags,ends_on)
         SELECT context.acting_user(),'Lease '||n,
                (SELECT string_agg(md5(n||':'||k),E'\n\n') FROM generate_series(1,400) k),
                '{lease}',now()+make_interval(days=>n) FROM generate_series(1,40) n",
    )
    .await?;
    let tags = ["lease".to_string()];
    let chunks = "SELECT pg_stat_get_xact_tuples_returned(x.indexrelid)
                  FROM pg_class c JOIN pg_index x ON x.indrelid=c.reltoastrelid
                  WHERE c.oid='context.documents'::regclass";
    for expiring in [false, true] {
        let mut reads = Vec::new();
        for limit in [2, 40] {
            let before: i64 = sqlx::query_scalar(chunks).fetch_one(&mut *tx).await?;
            let rows = if expiring {
                let query = ExpiringDocumentsQuery {
                    days: 60,
                    include_overdue: true,
                    include_snippet: true,
                    space: None,
                    tags: Some(&tags),
                    origin: None,
                    source_prefix: None,
                    sort: DocumentSortOrder::Expiring,
                    limit,
                    offset: 0,
                };
                query_expiring_documents(&mut tx, &query).await?
            } else {
                let query = BrowseDocumentsQuery {
                    include_archived: false,
                    space: None,
                    tags: Some(&tags),
                    origin: None,
                    source_prefix: None,
                    sort: DocumentSortOrder::Expiring,
                    limit,
                    offset: 0,
                };
                query_browse_documents(&mut tx, &query).await?
            };
            let after: i64 = sqlx::query_scalar(chunks).fetch_one(&mut *tx).await?;
            reads.push(after - before);
            assert_eq!(rows.len() as i64, limit);
            assert_eq!(rows[1].title, "Lease 2");
            assert!(rows.iter().all(|row| {
                row.snippet
                    .as_ref()
                    .is_some_and(|text| text.len() == 240 && !text.contains('\n'))
            }));
        }
        assert!(
            reads[0] > 0 && reads[0] * 10 < reads[1],
            "expiring {expiring}: read {reads:?} body chunks for 2 and 40 documents"
        );
    }
    tx.rollback().await?;
    Ok(())
}

// A stale ordinary preview must not erase an independently matched
// protected name. A successful preview must preserve order without duplicates.
async fn mixed_evidence(env: &StoreFixture) -> Result<()> {
    let mut tx = env.begin_vault_tx().await?;
    let doc: Uuid = sqlx::query_scalar(
        "INSERT INTO context.documents(space,title) VALUES (context.acting_user(),'Mixed') RETURNING id",
    )
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO vault.files(document_id,filename,mime_type,data,is_secret)
         VALUES ($1,'cobalt.txt','text/plain','sample',false),
                ($1,'cobalt.pdf','application/pdf','private',true)",
    )
    .bind(doc)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        r#"INSERT INTO vault.secrets(document_id,data) VALUES ($1,'{"cobalt":"v1:0000000000000000:private"}')"#,
    )
    .bind(doc)
    .execute(&mut *tx)
    .await?;
    tx.execute("SET LOCAL myctx.scopes='context:read,vault:read'")
        .await?;
    let query = SearchDocumentsQuery {
        query: Some("cobalt".into()),
        space: None,
        tags: None,
        include_archived: false,
        sql_limit: 1,
        expiring: None,
        origin: None,
        source_prefix: None,
        sort: DocumentSortOrder::Relevance,
    };
    let mut hits = query_lexical_in_tx(&mut tx, &query, true, true).await?;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id.as_uuid(), doc);
    let mut stale = hits.clone();
    stale[0].version -= 1;
    load_search_previews(&mut tx, &mut stale, query.query.as_deref()).await?;
    let names = stale[0]
        .matches
        .as_deref()
        .context("missing protected names")?;
    assert_eq!(names.len(), 2);
    assert_eq!(
        names[0],
        myctx_core::types::SearchMatch::SecretField {
            key: "cobalt".to_string()
        }
    );
    assert!(matches!(
        &names[1],
        myctx_core::types::SearchMatch::SecretFile { filename, .. } if filename == "cobalt.pdf"
    ));
    assert!(names[1].excerpt().is_none());

    load_search_previews(&mut tx, &mut hits, query.query.as_deref()).await?;
    let all = hits[0].matches.as_deref().context("missing mixed hits")?;
    assert_eq!(all.len(), 3);
    assert_eq!(all[0], names[0]);
    assert_eq!(all[1].filename(), Some("cobalt.txt"));
    assert_eq!(all[2], names[1]);
    tx.rollback().await?;
    Ok(())
}

#[expect(
    clippy::print_stderr,
    reason = "timings shown when the test fails, it has no log subscriber"
)]
async fn rank(
    env: &StoreFixture,
    chunks: i32,
    space: Option<&str>,
    tags: Option<Vec<String>>,
) -> Result<Value> {
    // Scale body vectors past work_mem without making the independent
    // attachment permission check spill too.
    let body_chunks = 4 * chunks;
    let mut tx = env.begin_vault_tx().await?;
    // Bulk seed synthetic vectors as administrator. Match the first chunk
    // of one document and the last chunk of a different document's file.
    tx.execute("RESET ROLE").await?;
    tx.execute("SET LOCAL track_functions = 'none'").await?;
    sqlx::query(
        "INSERT INTO context.document_embeddings(document_id,model,chunk_no,start_char,end_char,embedding)
         SELECT id,$1,n,n,n+1,CASE WHEN n=0 AND title='Review 1' THEN ARRAY[1,0,0]
                                   ELSE ARRAY[0,1,0] END::real[]
         FROM context.documents CROSS JOIN generate_series(0,$2-1) n
         WHERE title<>'Review 2'",
    )
    .bind(MODEL)
    .bind(body_chunks)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO context.target_embeddings
            (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
         SELECT d.id,$1,f.id,f.filename,1,$3,n,n,n+1,
                CASE WHEN n=$2-1 AND d.title='Review 2' THEN ARRAY[1,0,1] ELSE ARRAY[0,1,0] END::real[]
         FROM context.documents d JOIN vault.files f ON f.document_id=d.id
         CROSS JOIN generate_series(0,$2-1) n",
    )
    .bind(MODEL)
    .bind(chunks)
    .bind(FILE_EXTRACTOR_VERSION)
    .execute(&mut *tx)
    .await?;
    // The previous model's filenames must not enter passage checks.
    tx.execute(
        "INSERT INTO context.target_embeddings
            (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
         SELECT document_id,'compatible/v1/3/old',id,filename,0,0,0,0,0,ARRAY[1,0,0]::real[]
         FROM vault.files",
    )
    .await?;
    tx.execute("ANALYZE context.documents, context.document_embeddings, context.target_embeddings")
        .await?;
    let before = checks(&mut tx).await?;
    tx.execute("SET LOCAL track_functions = 'all'").await?;
    // Enough for the two hits and their permissions. Buffering every
    // rejected distance for the long fixture would spill to disk.
    tx.execute("SET LOCAL work_mem = '4MB'").await?;
    let distances = "SELECT coalesce(pg_stat_get_xact_function_calls(
        'public.cosine_distance(public.vector,public.vector)'::regprocedure),0)";
    let initial_distances: i64 = sqlx::query_scalar(distances).fetch_one(&mut *tx).await?;
    tx.execute("SET LOCAL ROLE myctx_vault").await?;
    tx.execute("SET LOCAL myctx.scopes = 'context:read,vault:read'")
        .await?;

    sqlx::query(include_str!(
        "../../../myctx-store/src/embeddings/scope.sql"
    ))
    .bind(MODEL)
    .bind(space)
    .bind(&tags)
    .bind(FILE_EXTRACTOR_VERSION)
    .bind(IMPORTED_OCR_VERSION)
    .bind(false)
    .bind(true)
    .bind(true) // resolve the model during readiness
    .bind(true) // secrets enabled
    .execute(&mut *tx)
    .await?;
    // The sole tagged document has no body vectors, forcing the
    // pre-encoder lookup to check access to the file as well.
    if tags.is_some() {
        let ready: bool = sqlx::query_scalar(include_str!(
            "../../../myctx-store/src/embeddings/ready.sql"
        ))
        .bind(MODEL)
        .bind(FILE_EXTRACTOR_VERSION)
        .bind(IMPORTED_OCR_VERSION)
        .fetch_one(&mut *tx)
        .await?;
        assert!(ready);
    }

    // Keep the plan and results so skipping a branch cannot make this test pass.
    let plan: Value = sqlx::query_scalar(concat!(
        "EXPLAIN (ANALYZE, TIMING OFF, FORMAT JSON) CREATE TEMP TABLE ranked AS ",
        include_str!("../../../myctx-store/src/embeddings/rank.sql")
    ))
    .bind(&[1.0_f32, 0.0, 0.0][..])
    .bind(MODEL)
    .bind(10_i32)
    .bind(FILE_EXTRACTOR_VERSION)
    .bind(IMPORTED_OCR_VERSION)
    .fetch_one(&mut *tx)
    .await?;
    let hits: Value =
        sqlx::query_scalar("SELECT jsonb_agg(r ORDER BY score DESC) FROM pg_temp.ranked r")
            .fetch_one(&mut *tx)
            .await?;
    if tags.is_none() {
        assert_eq!(hits[0]["title"], "Review 1");
        assert_eq!(hits[1]["title"], "Review 2");
        assert!(hits[1]["matches"].is_null());
        assert_eq!(hits[1]["semantic_evidence"][0]["label"], "review.txt");
        assert_eq!(hits[1]["my_access_level"], 3);
        assert_eq!(hits.as_array().map(Vec::len), Some(2));
    }

    tx.execute("RESET ROLE").await?;
    let after = checks(&mut tx).await?;
    let scored: i64 = sqlx::query_scalar(distances).fetch_one(&mut *tx).await?;
    // The tagged document has only a file. All other documents have
    // both body and file vectors. Old-model rows must never be scored.
    let visible = if tags.is_some() {
        chunks
    } else {
        (DOCUMENTS - 1) * body_chunks + DOCUMENTS * chunks
    };
    assert_eq!(
        scored - initial_distances,
        i64::from(visible),
        "score each visible passage exactly once"
    );
    assert_eq!(plan[0]["Plan"]["Temp Written Blocks"], 0);

    // EXPLAIN can fold the query vector into a constant. Exercise a real
    // prepared SELECT too, where the parameter survives in the cached plan.
    if tags.is_none() && space.is_none() && chunks > 1 {
        let casts = "SELECT coalesce(pg_stat_get_xact_function_calls(
            'public.array_to_vector(real[],integer,boolean)'::regprocedure),0)";
        let initial: i64 = sqlx::query_scalar(casts).fetch_one(&mut *tx).await?;
        tx.execute("SET LOCAL plan_cache_mode = force_generic_plan")
            .await?;
        tx.execute("SET LOCAL ROLE myctx_vault").await?;
        let cached = cached_rank(&mut tx, &[1.0, 0.0, 0.0], 10).await?;
        assert_eq!(cached, hits);
        tx.execute("RESET ROLE").await?;
        let total: i64 = sqlx::query_scalar(casts).fetch_one(&mut *tx).await?;
        assert_eq!(total - initial, 1, "convert query once on a cached plan");
        let cached_total: i64 = sqlx::query_scalar(distances).fetch_one(&mut *tx).await?;
        assert_eq!(cached_total - scored, scored - initial_distances);
        // Change the query vector to match every file. The full candidate
        // window should require the same grant passes as one result.
        let single = grant_passes(&mut tx, 1).await?;
        let full = grant_passes(&mut tx, SEARCH_CANDIDATES).await?;
        assert_eq!(single, full, "grant passes grew with the window");
    }
    let (parents, sources, enrollments, batches, grants) = (
        after.0 - before.0,
        after.1 - before.1,
        after.2 - before.2,
        after.3 - before.3,
        after.4 - before.4,
    );
    tx.rollback().await?;
    eprintln!(
        "Space={space:?}, tags={tags:?}, chunks={chunks}, {batches} batches, {parents} parent checks, {sources} source checks, {enrollments} enrollment checks, {} ms",
        plan[0]["Execution Time"]
    );
    assert_eq!(parents, 0, "parent RLS must use the batch plan");
    assert_eq!(grants, 0, "no scalar grant lookups during ranking");
    assert_eq!(sources, 0, "no attachment classification before fusion");
    let statements = if tags.is_some() { 2 } else { 1 };
    assert_eq!(enrollments, statements, "one file enrollment per statement");
    assert!(
        (statements..=2 * statements).contains(&batches),
        "{batches} batches"
    );
    Ok(hits)
}

async fn cached_rank(conn: &mut sqlx::PgConnection, vector: &[f32], limit: i32) -> Result<Value> {
    Ok(sqlx::query_scalar(concat!(
        "SELECT jsonb_agg(r ORDER BY score DESC) FROM (",
        include_str!("../../../myctx-store/src/embeddings/rank.sql"),
        ") r"
    ))
    .bind(vector)
    .bind(MODEL)
    .bind(limit)
    .bind(FILE_EXTRACTOR_VERSION)
    .bind(IMPORTED_OCR_VERSION)
    .fetch_one(conn)
    .await?)
}

async fn grant_passes(conn: &mut sqlx::PgConnection, limit: i32) -> Result<i64> {
    let passes = "SELECT coalesce(pg_stat_get_xact_function_calls(
        'context._search_access()'::regprocedure),0)";
    let before = checks(conn).await?;
    let initial: i64 = sqlx::query_scalar(passes).fetch_one(&mut *conn).await?;
    conn.execute("SET LOCAL ROLE myctx_vault").await?;
    let hits = cached_rank(conn, &[0.0, 1.0, 0.0], limit).await?;
    conn.execute("RESET ROLE").await?;
    let rows = hits.as_array().context("missing ranked documents")?;
    assert_eq!(rows.len(), limit as usize);
    assert!(rows.iter().all(|row| row["my_access_level"] == 3
        && row["semantic_evidence"][0]["label"] == "review.txt"
        && row["matches"].is_null()));
    let after = checks(conn).await?;
    assert_eq!(after.0, before.0, "scalar parent checks");
    assert_eq!(after.1, before.1, "source checks before fusion");
    assert_eq!(after.4, before.4, "scalar grant checks");
    let total: i64 = sqlx::query_scalar(passes).fetch_one(conn).await?;
    assert!(total > initial, "grant measurement inactive");
    Ok(total - initial)
}

async fn checks(conn: &mut sqlx::PgConnection) -> Result<(i64, i64, i64, i64, i64)> {
    Ok(sqlx::query_as(
        "SELECT coalesce(pg_stat_get_xact_function_calls('context.my_document_access(uuid)'::regprocedure),0),
                coalesce(pg_stat_get_xact_function_calls('context.search_target_kind(uuid,uuid,text,integer)'::regprocedure),0),
                coalesce(pg_stat_get_xact_function_calls('context.file_embedding_access(text)'::regprocedure),0),
                coalesce(pg_stat_get_xact_function_calls('context.embedding_search_documents(boolean)'::regprocedure),0),
                coalesce(pg_stat_get_xact_function_calls('context._document_access_for_user(uuid,uuid)'::regprocedure),0)",
    )
    .fetch_one(conn)
    .await?)
}
