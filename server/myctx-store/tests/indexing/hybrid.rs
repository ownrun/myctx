use std::ops::AsyncFnOnce;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use axum::{Json, Router, http::StatusCode, routing::post};
use myctx_core::config::{Config, EmbeddingBackend, EmbeddingMode, RuntimeSecrets};
use myctx_core::db::{DbPools, TxContext};
use myctx_core::validated::EffectiveScopes;
use myctx_postgres_tests::enroll_embeddings;
use myctx_store::documents::{DocumentSortOrder, SearchDocumentsQuery, query_search_documents};
use myctx_store::embeddings::model_identity;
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

async fn seed_documents(env: &StoreFixture, model: &str) -> Result<(Uuid, Uuid)> {
    enroll_embeddings(&env.ephemeral_admin_pool, env.alice_id.as_uuid()).await?;
    let mut tx = env.begin_vault_tx().await?;
    let article: Uuid = sqlx::query_scalar(
        "INSERT INTO context.documents(space,title,body)
             VALUES(context.acting_user(),'Guide','Useful steps') RETURNING id",
    )
    .fetch_one(&mut *tx)
    .await?;
    let retained: Uuid = sqlx::query_scalar(
        "INSERT INTO context.documents(space,title,body)
             VALUES(context.acting_user(),'Message','Please review repo changes') RETURNING id",
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    sqlx::query(
            "INSERT INTO context.document_embeddings(document_id,model,chunk_no,start_char,end_char,embedding)
             VALUES ($1,$3,0,0,10,ARRAY[0,0,0,1]::real[]), ($2,$3,0,0,10,ARRAY[0,0,1,2]::real[])"
        ).bind(article).bind(retained).bind(model).execute(&env.ephemeral_admin_pool).await?;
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
    run: impl AsyncFnOnce(&StoreFixture, &Config, &EncoderGate, (Uuid, Uuid)) -> Result<()>,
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
        let (model, _) = model_identity(&backend);
        let mut secrets = RuntimeSecrets::empty_for_db_url(env.proxy_url.clone());
        secrets.embedding_profiles.insert("default".into(), backend);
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
            result = run(env, &config, &gate, documents) => result,
            result = axum::serve(listener, app).into_future() => {
                result?;
                bail!("fixture encoder stopped")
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

#[rstest]
#[case::ranked("review repo", "ranked")]
#[case::unavailable("repo changes", "encoder_error")]
#[case::timeout("changes repo", "timeout")]
#[case::quota("review repo", "quota")]
#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn search_timing_and_fallback(#[case] text: &str, #[case] outcome: &str) -> Result<()> {
    with_search(async |env, config, gate, _| {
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
        space: None,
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
    (article, retained): (Uuid, Uuid),
) -> Result<()> {
    let mut tx = env.begin_vault_tx().await?;
    tx.execute("SET LOCAL myctx.scopes='context:read'").await?;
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
        EffectiveScopes::from_external_scope_str("context:read")?.with_agent(Some(agent.clone())),
        "search-test".into(),
        env.pools.default_statement_timeout_ms(),
    );
    let search =
        |text: &str| query_search_documents(&env.pools, &ctx, config, search_query(text, 2), 0..2);
    let before = search("nebula").await?;
    assert_eq!(
        before.iter().map(|r| r.id).collect::<Vec<_>>(),
        [article, retained]
    );

    let mut tx = env.begin_vault_tx().await?;
    let revoke = async {
        tokio::time::timeout(Duration::from_secs(5), gate.started.notified())
            .await
            .context("query did not reach the encoder")?;
        let changed: bool = sqlx::query_scalar(
            "SELECT vault.set_agent_access($1,0,true,false,ARRAY[$2::uuid],'{}')",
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
    assert_eq!(after[0].id, retained);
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
    let mut tx = env.begin_vault_tx().await?;
    let winner: Uuid = sqlx::query_scalar(
        "INSERT INTO context.documents(space,title,body)
         VALUES(context.acting_user(),$1,'Release notes') RETURNING id",
    )
    .bind(text)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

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
        pools.default_statement_timeout_ms(),
    );
    let hits = query_search_documents(pools, &ctx, config, search_query(text, 1), 0..1)
        .with_subscriber(subscriber)
        .await?;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, winner, "{outcome}");
    let line = std::fs::read_to_string(path.path())?;
    let event: Value = serde_json::from_str(&line)
        .with_context(|| format!("expected one search timing event for {outcome}"))?;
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
    for key in [
        "keyword_us",
        "access_us",
        "readiness_us",
        "budget_us",
        "preview_us",
        "total_us",
    ] {
        assert!(fields[key].is_u64(), "missing timing for {key}");
    }
    assert_eq!(fields["encode_us"].is_u64(), outcome != "quota");
    assert_eq!(fields["scoring_us"].is_u64(), outcome == "ranked");
    assert!(!line.to_lowercase().contains(text));
    assert!(!line.contains(&env.alice_id.to_string()));
    assert!(!line.contains(&hits[0].id.to_string()));
    Ok(())
}
