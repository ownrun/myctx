use std::ops::AsyncFnOnce;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use axum::{Json, Router, http::StatusCode, routing::post};
use myctx_config::{Config, EmbeddingBackend, EmbeddingMode, RuntimeSecrets};
use myctx_core::db::{DbPools, TxContext};
use myctx_database_tests::enroll_embeddings;
use myctx_store::documents::{
    DocumentListRow, DocumentSortOrder, SearchDocumentsQuery, load_search_previews,
    query_search_documents,
};
use myctx_store::embeddings::model_identity;
use myctx_types::{
    AgentId, EffectiveScopes, FILE_EXTRACTOR_VERSION, IMPORTED_OCR_VERSION, PageNumber,
};
use rstest::rstest;
use serde_json::{Value, json};
use sqlx::Executor as _;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tracing::instrument::WithSubscriber;
use uuid::Uuid;

use super::{StoreFixture, with_store};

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
                    Some("eclipse") => {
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
    run: impl AsyncFnOnce(&StoreFixture, &Config, &EncoderGate, &str, (Uuid, Uuid)) -> Result<()>,
) -> Result<()> {
    with_store(async |env| {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let backend = EmbeddingBackend::OpenAiCompatible {
            endpoint: format!("http://{}/embeddings", listener.local_addr()?).parse()?,
            trusted_local: true,
            model: "fixture".into(),
            dimensions: 4,
            token_file: None,
        };
        let (model, _) = model_identity(&backend)?;
        let mut secrets = RuntimeSecrets::empty_for_db_url(env.proxy_url.clone());
        secrets
            .embedding_profiles
            .insert("default".parse()?, backend);
        let config = Config::from_toml_and_secrets(
            r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
client_id = "myctx-console"
[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read"]
required_scopes = ["context:read"]
[embeddings]
mode = "hybrid"
"#,
            secrets,
        )?;
        let documents = seed_documents(env, &model).await?;
        let gate = Arc::new(EncoderGate::default());
        let app = encoder(gate.clone());
        tokio::select! {
            result = run(env, &config, &gate, model.as_str(), documents) => result,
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

fn console_context(env: &StoreFixture) -> TxContext {
    TxContext::read_only(
        env.alice_id,
        EffectiveScopes::console_full(),
        "search-test".into(),
        env.pools.default_statement_timeout(),
    )
}

/// An assistant of Alice that may read everything ordinary.
async fn assistant(env: &StoreFixture) -> Result<(String, TxContext)> {
    let scopes = "context:read vault:read";
    let mut tx = env.begin_vault_tx().await?;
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
    let ctx = TxContext::read_only(
        env.alice_id,
        EffectiveScopes::from_external_scope_str(scopes)?
            .with_agent(Some(AgentId::try_new(&agent)?)),
        "search-test".into(),
        env.pools.default_statement_timeout(),
    );
    Ok((agent, ctx))
}

/// Four files that only their vectors find, closest first.
async fn seed_files(env: &StoreFixture, model: &str) -> Result<[Uuid; 4]> {
    let report = env
        .add_file("report.pdf", &["zircon page 1", "other page 2"])
        .await?;
    let secret = env.add_file("secret.pdf", &["hidden page"]).await?;
    let scan = env.add_file("scan.pdf", &[]).await?;
    let name = env.add_file("name.pdf", &[]).await?;
    let mut tx = env.begin_vault_tx().await?;
    sqlx::query("SELECT context.set_sensitive($1, 1, true)")
        .bind(secret)
        .execute(&mut *tx)
        .await?;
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
    // The fixture runs on this server, so it may have the sensitive file.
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
    Ok([report, secret, scan, name])
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn files_are_found_by_a_page_or_their_name() -> Result<()> {
    with_search(async |env, config, _, model, _| {
        let files @ [report, _, scan, name] = seed_files(env, model).await?;
        let ctx = console_context(env);
        let search = |text: &str| {
            query_search_documents(&env.pools, &ctx, config, search_query(text, 9), 0..9)
        };
        let ids =
            |hits: &[DocumentListRow]| hits.iter().map(|hit| hit.id.as_uuid()).collect::<Vec<_>>();
        let page = |number| PageNumber::try_new(number).ok();

        // The person finds the sensitive file too, but opens it to read it, so that its log says so. The closest
        // page of a file counts.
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
        assert_eq!((hits[1].page, hits[1].excerpt.as_deref()), (page(1), None));
        assert_eq!(
            (hits[2].page, hits[2].excerpt.as_deref()),
            (None, Some("import"))
        );
        assert_eq!((hits[3].page, hits[3].excerpt.as_deref()), (None, None));

        // The page with the word counts before a page that is only similar.
        let hits = search("zircon").await?;
        assert_eq!(ids(&hits), files);
        assert_eq!(
            (hits[0].page, hits[0].excerpt.as_deref()),
            (page(1), Some("zircon page 1"))
        );

        // An assistant has to ask for the text of a sensitive file, so similarity does not reveal it.
        let (_, reader) = assistant(env).await?;
        let mut hits =
            query_search_documents(&env.pools, &reader, config, search_query("nebula", 9), 0..0)
                .await?;
        assert_eq!(ids(&hits), [report, scan, name]);

        // The passage is read later than the vector. A change in between leaves it out.
        let mut tx = env.begin_vault_tx().await?;
        sqlx::query("SELECT context.set_sensitive($1, 1, true)")
            .bind(scan)
            .execute(&mut *tx)
            .await?;
        sqlx::query("SELECT context.save_record($1, 1, NULL, NULL, p_title => 'other.pdf')")
            .bind(name)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        let previews = env
            .pools
            .with_user_tx(&reader, |tx| {
                Box::pin(async move {
                    load_search_previews(tx, &mut hits, Some("nebula")).await?;
                    Ok(hits)
                })
            })
            .await?;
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
    with_search(async |env, config, gate, _, _| {
        let mut config = config.clone();
        if outcome == "quota" {
            config.quotas.server.embedding_bytes = Some(0);
        }
        let pools = DbPools::connect(&config).await?;
        let _unobserved = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
        tokio::time::timeout(
            Duration::from_secs(10),
            Box::pin(check_search_timing(env, &config, &pools, text, outcome)),
        )
        .await
        .context("search failed to finish")??;
        pools.close().await;
        assert_eq!(
            gate.calls.load(Ordering::Relaxed),
            usize::from(outcome != "quota")
        );
        Ok(())
    })
    .await
}

fn search_query(text: &str, limit: i32) -> SearchDocumentsQuery {
    SearchDocumentsQuery {
        query: Some(text.into()),
        kind: None,
        space: None,
        prefix: None,
        tags: None,
        include_archived: false,
        sql_limit: limit,
        expiring: None,
        origin: None,
        source_prefix: None,
        sort: DocumentSortOrder::Relevance,
    }
}

// Both queries encode to the same vector and have no lexical matches.
// Remove the stronger hit while the second query is inside the encoder.
// The remaining semantic hit also rules out passing by timing out.
async fn check_revocation(
    env: &StoreFixture,
    config: &Config,
    gate: &EncoderGate,
    _: &str,
    (article, retained): (Uuid, Uuid),
) -> Result<()> {
    let (agent, ctx) = assistant(env).await?;
    let search =
        |text: &str| query_search_documents(&env.pools, &ctx, config, search_query(text, 2), 0..2);
    let before = search("nebula").await?;
    assert_eq!(
        before.iter().map(|r| r.id.as_uuid()).collect::<Vec<_>>(),
        [article, retained]
    );

    let mut tx = env.begin_vault_tx().await?;
    let revoke = async {
        tokio::time::timeout(Duration::from_secs(5), gate.started.notified())
            .await
            .context("query did not reach the encoder")?;
        let changed: bool = sqlx::query_scalar(
            "SELECT context.set_agent_access($1,0,true,'edit','edit',ARRAY[$2::uuid],'{}')",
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
    config: &Config,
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
    let ctx = TxContext::read_only(
        env.alice_id,
        EffectiveScopes::console_full(),
        "search-test".into(),
        pools.default_statement_timeout(),
    );
    let hits = query_search_documents(pools, &ctx, config, search_query(text, 1), 0..1)
        .with_subscriber(subscriber)
        .await?;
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
        let mut keywords = config.clone();
        keywords.embeddings.mode = EmbeddingMode::Off;
        let expected =
            query_search_documents(pools, &ctx, &keywords, search_query(text, 2), 0..2).await?;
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
