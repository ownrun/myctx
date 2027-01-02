use std::ops::AsyncFnOnce;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use axum::{Json, Router, http::StatusCode, routing::post};
use myctx_database::db::DbPools;
use myctx_database::options::{DatabaseUrl, PoolOptions};
use myctx_database::search::documents::{DocumentListRow, SearchDocumentsQuery, load_shown};
use myctx_database::search::lists::RecordFilter;
use myctx_database::{Caller, Database};
use myctx_embeddings::{EmbeddingDimensions, EmbeddingProvider, Endpoint, ModelName};
use myctx_sealing::Keys;
use myctx_search::Search;
use myctx_search::documents::query_search_documents;
use myctx_search::embeddings::run_indexer;
use myctx_search::options::{EmbeddingMode, SearchOptions};
use myctx_test_database::{begin_role_tx, enroll_embeddings};
use myctx_types::{
    AgentId, DocumentSortOrder, EffectiveScopes, FILE_EXTRACTOR_VERSION, IMPORTED_OCR_VERSION,
    PageNumber,
};
use rstest::rstest;
use serde_json::{Value, json};
use sqlx::Executor as _;
use tokio::net::TcpListener;
use tokio::sync::{Notify, watch};
use tracing::instrument::WithSubscriber;
use uuid::Uuid;

use crate::{StoreFixture, with_store};

fn search_with(options: SearchOptions, pools: &DbPools) -> Search {
    let database = Database::new(pools.clone(), Keys::default(), 3);
    Search::new(Arc::new(options), database)
}

#[derive(Default)]
struct EncoderGate {
    started: Notify,
    resume: Notify,
    calls: AtomicUsize,
}

/// A piece of a record with a vector, as the worker stores it. Page 0 is its name and text.
async fn chunk(
    env: &StoreFixture,
    model: &str,
    record: Uuid,
    (extractor, page): (i32, i32),
    vector: [f32; 4],
) -> Result<()> {
    sqlx::query(
        "INSERT INTO context.record_chunks
           (version_id, record_id, model, extractor, page_no, chunk_no, start_char, end_char, embedding)
         SELECT id, record_id, $2, $3, $4, 0, 0, 6, $5::real[]
         FROM context.record_versions WHERE record_id = $1 AND replaced_at IS NULL",
    )
    .bind(record)
    .bind(model)
    .bind(extractor)
    .bind(page)
    .bind(&vector[..])
    .execute(&env.ephemeral_admin_pool)
    .await?;
    Ok(())
}

async fn seed_documents(env: &StoreFixture, model: &str) -> Result<(Uuid, Uuid)> {
    enroll_embeddings(&env.ephemeral_admin_pool, env.alice_id.as_uuid()).await?;
    let article = env.add_document("Guide", "Useful steps").await?;
    let retained = env
        .add_document("Message", "Please review repo changes")
        .await?;
    chunk(env, model, article, (0, 0), [0.0, 0.0, 0.0, 1.0]).await?;
    chunk(env, model, retained, (0, 0), [0.0, 0.0, 1.0, 2.0]).await?;
    Ok((article, retained))
}

fn encoder(encoder: Arc<EncoderGate>) -> Router {
    Router::new().route(
        "/embeddings",
        post(move |Json(body): Json<Value>| {
            let gate = encoder.clone();
            async move {
                gate.calls.fetch_add(1, Ordering::Relaxed);
                match body["input"][0].as_str() {
                    Some("repo changes") => return Err(StatusCode::SERVICE_UNAVAILABLE),
                    Some("changes repo") => return std::future::pending().await,
                    Some("eclipse" | "Eclipse\n") => {
                        gate.started.notify_one();
                        gate.resume.notified().await;
                    }
                    _ => (),
                }
                Ok(Json(json!({"data":[{"index":0,"embedding":[0,0,0,1]}]})))
            }
        }),
    )
}

async fn with_search(
    run: impl AsyncFnOnce(&StoreFixture, &SearchOptions, &EncoderGate, &str, (Uuid, Uuid)) -> Result<()>,
) -> Result<()> {
    with_store(async |env| {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let provider = EmbeddingProvider::OpenAiCompatible {
            endpoint: Endpoint::trusted_local(
                format!("http://{}/embeddings", listener.local_addr()?).parse()?,
            )?,
            model: ModelName::try_new("fixture")?,
            dimensions: EmbeddingDimensions::try_new(4)?,
            token: None,
        };
        let model = provider.model_key()?;
        let options = SearchOptions {
            mode: EmbeddingMode::Hybrid,
            profiles: [("default".parse()?, provider)].into(),
            limits_embeddings: false,
        };
        let documents = seed_documents(env, &model).await?;
        let gate = Arc::new(EncoderGate::default());
        let app = encoder(gate.clone());
        tokio::select! {
            result = run(env, &options, &gate, model.as_str(), documents) => result,
            result = axum::serve(listener, app).into_future() => {
                result?;
                anyhow::bail!("fixture encoder stopped")
            }
        }
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn revoked_document_disappears_during_inference() -> Result<()> {
    with_search(check_revocation).await
}

/// Waits for a request to the provider, then for the end of all transactions, and only then lets the provider answer.
async fn answer_without_transactions(env: &StoreFixture, gate: &EncoderGate) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(10), gate.started.notified())
        .await
        .context("nobody asked the provider")?;
    let ended = async {
        while sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM pg_stat_activity
             WHERE datname = current_database() AND state LIKE 'idle in transaction%')",
        )
        .fetch_one(&env.ephemeral_admin_pool)
        .await?
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        anyhow::Ok(())
    };
    // Shorter than a search waits, because it would end its transaction then.
    let result = tokio::time::timeout(Duration::from_millis(500), ended).await;
    gate.resume.notify_one();
    result.context("a transaction stays open while the provider works")?
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn no_transaction_waits_for_the_provider() -> Result<()> {
    with_search(async |env, options, gate, _, _| {
        let index = search_with(options.clone(), &env.pools);
        let caller = console_caller(env);
        let search = query_search_documents(&index, &caller, search_query("eclipse", 9), 0..9);
        let (found, ended) = tokio::join!(search, answer_without_transactions(env, gate));
        ended.context("search")?;
        found?;

        env.add_document("Eclipse", "").await?;
        let (_shutdown, stop) = watch::channel(false);
        let interval = Duration::from_secs(2);
        tokio::select! {
            () = run_indexer(options.clone(), env.pools.clone(), interval, stop) => {
                anyhow::bail!("indexer stopped early")
            }
            ended = answer_without_transactions(env, gate) => ended.context("worker"),
        }
    })
    .await
}

#[expect(clippy::disallowed_methods, reason = "a caller of the test")]
fn console_caller(env: &StoreFixture) -> Caller {
    Caller::new(env.alice_id, EffectiveScopes::console_full(), "search-test")
}

/// An assistant of Alice that may read everything ordinary.
async fn assistant(env: &StoreFixture) -> Result<(String, Caller)> {
    let scopes = "context:read vault:read";
    let mut tx = begin_role_tx(&env.ephemeral_admin_pool, "myctx_request", env.alice_id).await?;
    tx.execute("SET LOCAL myctx.scopes='context:read,vault:read'")
        .await?;
    let agent: String = sqlx::query_scalar(
        r#"SELECT id FROM context.observe_agent(
            '{"client_id":"search","issuer":"https://example.test","subject":"reader"}',
            extract(epoch FROM now())::bigint+600)"#,
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    #[expect(clippy::disallowed_methods, reason = "a caller of the test")]
    let caller = Caller::new(
        env.alice_id,
        EffectiveScopes::from_external_scope_str(scopes)?
            .with_agent(Some(AgentId::try_new(&agent)?)),
        "search-test",
    );
    Ok((agent, caller))
}

/// Three files that only their vectors find, closest first. A sensitive one gets no vector.
async fn seed_files(env: &StoreFixture, model: &str) -> Result<[Uuid; 3]> {
    let report = env
        .add_file("report.pdf", &["zircon page 1", "other page 2"])
        .await?;
    let secret = env.add_file("secret.pdf", &["hidden page"]).await?;
    let scan = env.add_file("scan.pdf", &[]).await?;
    let name = env.add_file("name.pdf", &[]).await?;
    env.protect(secret, 1).await?;
    let mut tx = begin_role_tx(&env.ephemeral_admin_pool, "myctx_request", env.alice_id).await?;
    // Imported text has no pages of its own.
    sqlx::query(
        "INSERT INTO context.record_pages (version_id, record_id, extractor, page_no, body)
         SELECT id, record_id, $2, 7, 'imported text' FROM context.record_versions WHERE record_id = $1",
    )
    .bind(scan)
    .bind(IMPORTED_OCR_VERSION)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    env.ephemeral_admin_pool
        .execute("DELETE FROM context.record_chunks")
        .await?;
    sqlx::query(
        "INSERT INTO context.embedding_queue_state (profile, model, protected, extractors)
         VALUES ('default', $1, true, ARRAY[$2, $3])",
    )
    .bind(model)
    .bind(FILE_EXTRACTOR_VERSION)
    .bind(IMPORTED_OCR_VERSION)
    .execute(&env.ephemeral_admin_pool)
    .await?;
    let read = FILE_EXTRACTOR_VERSION;
    chunk(env, model, report, (read, 1), [0.0, 0.0, 1.0, 2.0]).await?;
    chunk(env, model, report, (read, 2), [0.0, 0.0, 0.0, 1.0]).await?;
    chunk(env, model, secret, (read, 1), [0.0, 0.0, 1.0, 4.0]).await?;
    chunk(
        env,
        model,
        scan,
        (IMPORTED_OCR_VERSION, 7),
        [0.0, 0.0, 1.0, 3.0],
    )
    .await?;
    chunk(env, model, name, (0, 0), [0.0, 0.0, 1.0, 1.0]).await?;
    Ok([report, scan, name])
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn files_are_found_by_a_page_or_their_name() -> Result<()> {
    with_search(async |env, options, _, model, _| {
        let files @ [report, scan, name] = seed_files(env, model).await?;
        let ctx = console_caller(env);
        let index = search_with(options.clone(), &env.pools);
        let search = async |text: &str| {
            query_search_documents(&index, &ctx, search_query(text, 9), 0..9)
                .await
                .map(|found| found.rows)
        };
        let ids =
            |hits: &[DocumentListRow]| hits.iter().map(|hit| hit.id.as_uuid()).collect::<Vec<_>>();
        let page = |number| PageNumber::try_new(number).ok();

        // The closest page of a file counts. Nobody finds the sensitive file by its meaning.
        sqlx::query(
            "UPDATE context.records SET ends_on = now() + interval '2 days 1 hour' WHERE id = $1",
        )
        .bind(report)
        .execute(&env.ephemeral_admin_pool)
        .await?;
        let hits = search("nebula").await?;
        assert_eq!(ids(&hits), files);
        assert_eq!(hits[0].days_left, Some(2));
        assert_eq!(
            (hits[0].page, hits[0].excerpt.as_deref()),
            (page(2), Some("other "))
        );
        assert_eq!(
            (hits[1].page, hits[1].excerpt.as_deref()),
            (None, Some("import"))
        );
        assert_eq!((hits[2].page, hits[2].excerpt.as_deref()), (None, None));

        // The page with the word counts before a page that is only similar.
        let hits = search("zircon").await?;
        assert_eq!(ids(&hits), files);
        assert_eq!(
            (hits[0].page, hits[0].excerpt.as_deref()),
            (page(1), Some("zircon page 1"))
        );

        let (_, reader) = assistant(env).await?;
        let hits = query_search_documents(&index, &reader, search_query("nebula", 9), 0..0)
            .await?
            .rows;
        assert_eq!(ids(&hits), [report, scan, name]);

        // The passage is read later than the vector. A change in between leaves it out.
        env.protect(scan, 1).await?;
        let mut tx =
            begin_role_tx(&env.ephemeral_admin_pool, "myctx_request", env.alice_id).await?;
        sqlx::query("SELECT context.save_record($1, 1, NULL, NULL, p_title => 'other.pdf')")
            .bind(name)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        let database = Database::new(env.pools.clone(), Keys::default(), 3);
        let previews = load_shown(&database, &reader, hits, 0..3, Some("nebula".into())).await?;
        let excerpts: Vec<_> = previews
            .iter()
            .map(|hit| (hit.excerpt.as_deref(), hit.snippet.as_deref()))
            .collect();
        assert_eq!(
            excerpts,
            [(Some("other "), None), (None, None), (None, None)]
        );
        Ok(())
    })
    .await
}

#[rstest]
#[case::ranked("review repo", "ranked")]
#[case::unavailable("repo changes", "encoder_error")]
#[case::timeout("changes repo", "timeout")]
#[case::quota("review repo", "quota")]
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn search_timing_and_fallback(#[case] text: &str, #[case] outcome: &str) -> Result<()> {
    with_search(async |env, options, gate, _, _| {
        let options = &SearchOptions {
            limits_embeddings: outcome == "quota",
            ..options.clone()
        };
        let quotas = options
            .limits_embeddings
            .then(|| json!({"server": {"embedding_bytes": 0}, "users": {}}).to_string());
        let pools = DbPools::connect(&PoolOptions {
            url: DatabaseUrl::try_new(env.proxy_url.as_str().into())?,
            max_connections: 10,
            file_max_connections: 2,
            statement_timeout: Duration::from_secs(10),
            file_statement_timeout: Duration::from_secs(30),
            quotas,
        })
        .await?;
        let _unobserved = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
        tokio::time::timeout(
            Duration::from_secs(10),
            Box::pin(check_search_timing(env, options, &pools, text, outcome)),
        )
        .await
        .context("search failed to finish")??;
        if options.limits_embeddings {
            check_indexer_waits(env, options, &pools).await?;
        }
        pools.close().await;
        assert_eq!(
            gate.calls.load(Ordering::Relaxed),
            usize::from(outcome != "quota")
        );
        Ok(())
    })
    .await
}

/// The indexer puts a document back for later if the limit does not allow it.
async fn check_indexer_waits(
    env: &StoreFixture,
    options: &SearchOptions,
    pools: &DbPools,
) -> Result<()> {
    let (_shutdown, stop) = watch::channel(false);
    let worker = run_indexer(options.clone(), pools.clone(), Duration::from_secs(2), stop);
    let put_back = async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM context.embedding_work WHERE lease IS NULL AND ready_at > now())",
        )
        .fetch_one(&env.ephemeral_admin_pool)
        .await?
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        anyhow::Ok(())
    };
    tokio::select! {
        () = worker => anyhow::bail!("indexer stopped early"),
        result = tokio::time::timeout(Duration::from_secs(20), put_back) => {
            result.context("the indexer did not try the document")?
        }
    }
}

fn search_query(text: &str, limit: i32) -> SearchDocumentsQuery {
    SearchDocumentsQuery {
        query: Some(text.into()),
        filter: RecordFilter::default(),
        sql_limit: limit,
        sort: DocumentSortOrder::Relevance,
    }
}

// Both queries encode to the same vector and have no lexical matches.
// Remove the stronger hit while the second query is inside the encoder.
// The remaining semantic hit also rules out passing by timing out.
async fn check_revocation(
    env: &StoreFixture,
    options: &SearchOptions,
    gate: &EncoderGate,
    _: &str,
    (article, retained): (Uuid, Uuid),
) -> Result<()> {
    let (agent, ctx) = assistant(env).await?;
    let index = search_with(options.clone(), &env.pools);
    let search = async |text: &str| {
        query_search_documents(&index, &ctx, search_query(text, 2), 0..2)
            .await
            .map(|found| found.rows)
    };
    let before = search("nebula").await?;
    assert_eq!(
        before.iter().map(|r| r.id.as_uuid()).collect::<Vec<_>>(),
        [article, retained]
    );

    let mut tx = begin_role_tx(&env.ephemeral_admin_pool, "myctx_request", env.alice_id).await?;
    let revoke = async {
        tokio::time::timeout(Duration::from_secs(5), gate.started.notified())
            .await
            .context("query did not reach the encoder")?;
        let changed: bool = sqlx::query_scalar(
            "SELECT context.set_agent_access($1,0,true,'edit',ARRAY[$2::uuid],'{}')",
        )
        .bind(agent)
        .bind(retained)
        .fetch_one(&mut *tx)
        .await?;
        assert!(changed);
        tx.commit().await?;
        gate.resume.notify_one();
        Ok::<_, anyhow::Error>(())
    };
    let (after, ()) = tokio::try_join!(
        async { Ok::<_, anyhow::Error>(search("eclipse").await?) },
        revoke
    )?;
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].id.as_uuid(), retained);
    assert_eq!(after[0].match_type.as_deref(), Some("semantic"));
    Ok(())
}

// Subscribe only around the store future, without changing the global
// subscriber or collecting request contents from the rest of the suite.
async fn check_search_timing(
    env: &StoreFixture,
    options: &SearchOptions,
    pools: &DbPools,
    text: &str,
    outcome: &str,
) -> Result<()> {
    // An exact title must beat the existing body match even on a one-result page.
    let winner = env.add_document(text, "Release notes").await?;

    let path = tempfile::NamedTempFile::new()?;
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_env_filter("off,myctx::search=debug")
        .with_writer(path.reopen()?)
        .finish();
    let hits = query_search_documents(
        &search_with(options.clone(), pools),
        &console_caller(env),
        search_query(text, 1),
        0..1,
    )
    .with_subscriber(subscriber)
    .await?
    .rows;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id.as_uuid(), winner, "{outcome}");
    let log = std::fs::read_to_string(path.path())?;
    let events: Vec<Value> = log
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    let (event, warnings) = events
        .split_last()
        .with_context(|| format!("expected a search timing event for {outcome}"))?;
    // Keywords hide a provider failure from the caller, so the log must show it.
    let failed = ["encoder_error", "timeout"].contains(&outcome);
    assert_eq!(warnings.len(), usize::from(failed), "{log}");
    warnings.iter().for_each(|warning| {
        assert_eq!(warning["level"], "WARN");
        assert_eq!(warning["fields"]["stage"], "encoder");
        assert_eq!(warning["fields"]["profile"], "default");
        assert!(
            warning["fields"]["error"]
                .as_str()
                .is_some_and(|e| !e.is_empty())
        );
    });
    let fields = &event["fields"];
    assert_eq!(fields["semantic"], outcome);
    assert_eq!(fields["success"], true);
    if outcome != "ranked" {
        let mut keywords = options.clone();
        keywords.mode = EmbeddingMode::Off;
        let expected = query_search_documents(
            &search_with(keywords, pools),
            &console_caller(env),
            search_query(text, 2),
            0..2,
        )
        .await?
        .rows;
        assert_eq!(
            expected.len(),
            2,
            "expected competing keyword hits for {outcome}"
        );
        assert_eq!(hits[0].id, expected[0].id, "{outcome}");
        assert_eq!(hits[0].match_type, expected[0].match_type, "{outcome}");
        assert_eq!(hits[0].snippet, expected[0].snippet, "{outcome}");
    }
    [
        "keyword_us",
        "access_us",
        "readiness_us",
        "budget_us",
        "preview_us",
        "total_us",
    ]
    .into_iter()
    .for_each(|key| {
        assert!(fields[key].is_u64(), "missing timing for {key}");
    });
    assert_eq!(fields["encode_us"].is_u64(), outcome != "quota");
    assert_eq!(fields["scoring_us"].is_u64(), outcome == "ranked");
    assert!(!log.to_lowercase().contains(text));
    assert!(!log.contains(&env.alice_id.to_string()));
    assert!(!log.contains(&hits[0].id.to_string()));
    Ok(())
}
