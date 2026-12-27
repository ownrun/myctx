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
    DocumentSortOrder, SearchDocumentsQuery, load_search_previews, query_search_documents,
};
use myctx_store::embeddings::model_identity;
use myctx_types::{EffectiveScopes, FILE_EXTRACTOR_VERSION, IMPORTED_OCR_VERSION, PageNumber};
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
        "INSERT INTO context.records(space,title,body)
             VALUES(context.acting_user(),'Guide','Useful steps') RETURNING id",
    )
    .fetch_one(&mut *tx)
    .await?;
    let retained: Uuid = sqlx::query_scalar(
        "INSERT INTO context.records(space,title,body)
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
            result = run(env, &config, &gate, documents) => result,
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

async fn seed_attachment_pages(env: &StoreFixture, protected: bool) -> Result<TxContext> {
    let mut tx = env.begin_vault_tx().await?;
    let sample = myctx_database_tests::store_blob(&env.ephemeral_admin_pool, "sample").await?;
    sqlx::query(
        "SELECT vault.save_file(id, 'review.txt', 'text/plain', $2, $1) FROM context.records",
    )
    .bind(protected)
    .bind(sample)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    sqlx::query(
        "INSERT INTO context.target_embeddings
            (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
            SELECT d.document_id,d.model,f.id,f.filename,3,$1,0,0,6,ARRAY[0,0,0,1]::real[]
            FROM context.document_embeddings d JOIN vault.entries e USING (document_id)
            JOIN context.record_versions f ON f.entry_id = e.id",
    )
    .bind(FILE_EXTRACTOR_VERSION)
    .execute(&env.ephemeral_admin_pool)
    .await?;
    Ok(console_context(env))
}

fn console_context(env: &StoreFixture) -> TxContext {
    TxContext::read_only(
        env.alice_id,
        EffectiveScopes::console_full(),
        "search-test".into(),
        env.pools.default_statement_timeout(),
    )
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn file_only_matches_survive_fusion() -> Result<()> {
    with_search(check_file_only).await
}

async fn check_file_only(
    env: &StoreFixture,
    config: &Config,
    _: &EncoderGate,
    (doc, _): (Uuid, Uuid),
) -> Result<()> {
    // No body vectors or matching titles. Only the semantic file references
    // can trigger a page read for the first query.
    let db = &env.ephemeral_admin_pool;
    let model: String =
        sqlx::query_scalar("DELETE FROM context.document_embeddings RETURNING model")
            .fetch_one(db)
            .await?;
    let sample = myctx_database_tests::store_blob(db, "sample").await?;
    sqlx::query(
        "SELECT vault.save_file($1, name, 'application/pdf', $2)
         FROM unnest(ARRAY['report.pdf','scan.pdf','name.pdf']) name",
    )
    .bind(doc)
    .bind(sample)
    .execute(db)
    .await?;
    sqlx::query(
        "INSERT INTO context.record_pages(file_id,checksum,extractor,page_no,body)
         SELECT id,checksum,$1,p,'zircon page '||p FROM context.record_versions CROSS JOIN generate_series(1,2) p
         WHERE filename='report.pdf'",
    )
    .bind(FILE_EXTRACTOR_VERSION)
    .execute(db)
    .await?;
    sqlx::query(
        "INSERT INTO context.target_embeddings
             (document_id,model,file_id,label,page_no,extractor,chunk_no,start_char,end_char,embedding)
         SELECT e.document_id,$2,f.id,f.filename,t.page,t.extractor,0,0,0,t.embedding::real[]
         FROM vault.entries e JOIN context.record_versions f ON f.entry_id=e.id JOIN (VALUES
            ('report.pdf',1,$3,ARRAY[0,0,1,2]),
            ('report.pdf',2,$3,ARRAY[0,0,0,1]),
            ('scan.pdf',7,$4,ARRAY[0,0,1,3]),
            ('name.pdf',0,0,ARRAY[0,0,1,1])
         ) t(name,page,extractor,embedding) ON f.filename=t.name WHERE e.document_id=$1",
    )
    .bind(doc)
    .bind(model)
    .bind(FILE_EXTRACTOR_VERSION)
    .bind(IMPORTED_OCR_VERSION)
    .execute(db)
    .await?;

    let ctx = console_context(env);
    for (query, page) in [("nebula", 2), ("zircon", 1)] {
        let hits =
            query_search_documents(&env.pools, &ctx, config, search_query(query, 2), 0..2).await?;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id.as_uuid(), doc);
        let matches = hits[0].matches.as_deref().context("file-only hits")?;
        assert_eq!(matches.len(), 3);
        assert_eq!(matches[0].filename(), Some("report.pdf"));
        assert_eq!(matches[0].page(), PageNumber::try_new(page).ok());
        if query == "zircon" {
            assert_eq!(matches[0].excerpt(), Some("zircon page 1"));
        } else {
            assert!(matches[0].excerpt().is_none());
        }
        // Keep similarity order and hide synthetic OCR and filename page numbers.
        assert_eq!(matches[1].filename(), Some("scan.pdf"));
        assert_eq!(matches[2].filename(), Some("name.pdf"));
        assert!(matches[1..].iter().all(|m| m.page().is_none()));
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn protected_passage_requires_approval_at_display_time() -> Result<()> {
    with_search(async |env, config, _, _| {
        let ctx = seed_attachment_pages(env, true).await?;
        let mut pending =
            query_search_documents(&env.pools, &ctx, config, search_query("nebula", 2), 0..0)
                .await?;
        assert_eq!(pending.len(), 2);
        let mut tx = env.begin_vault_tx().await?;
        let mut allowed = pending.clone();
        load_search_previews(&mut tx, &mut allowed, Some("nebula")).await?;
        allowed.into_iter().try_for_each(|row| {
            let matches = row.matches.context("missing protected passage")?;
            assert!(matches!(
                matches[0],
                myctx_types::SearchMatch::SecretFile { page: Some(page), .. } if page.into_inner() == 3
            ));
            assert!(matches[0].excerpt().is_none());
            anyhow::Ok(())
        })?;
        // The filename remains discoverable. A passage requires its own approval.
        tx.execute("SET LOCAL myctx.scopes='context:read,vault:read'")
            .await?;
        load_search_previews(&mut tx, &mut pending, Some("nebula")).await?;
        assert!(pending.iter().all(|row| row.matches.is_none()));
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18 and pgvector"]
async fn semantic_attachments_follow_the_fused_page() -> Result<()> {
    with_search(check_attachments).await
}

async fn check_attachments(
    env: &StoreFixture,
    config: &Config,
    _: &EncoderGate,
    _: (Uuid, Uuid),
) -> Result<()> {
    let ctx = seed_attachment_pages(env, false).await?;
    let hits =
        query_search_documents(&env.pools, &ctx, config, search_query("review", 2), 1..2).await?;
    assert_eq!(hits.len(), 2);
    assert!(hits[0].matches.is_none());
    let matches = hits[1].matches.as_deref().context("missing page matches")?;
    let id = matches[0].file_id().context("missing file id")?;
    assert_eq!(
        matches,
        &[myctx_types::SearchMatch::File {
            file_id: id,
            filename: "review.txt".to_string(),
            page: PageNumber::try_new(3).ok(),
            excerpt: None,
        }]
    );

    // Hold the ranked rows while permissions or filenames change before display.
    let pending =
        query_search_documents(&env.pools, &ctx, config, search_query("nebula", 2), 0..0).await?;
    assert_eq!(pending.len(), 2);
    let mut tx = env.begin_vault_tx().await?;
    tx.execute(
        "RESET ROLE; SET LOCAL track_functions='all'; SET LOCAL ROLE myctx_user;
         SET LOCAL myctx.keyword_search='off'",
    )
    .await?;
    let mut page = pending.clone();
    load_search_previews(&mut tx, &mut page, Some("nebula")).await?;
    assert!(page.iter().all(|row| row.matches.is_some()));
    let (batches, sources, grants, flag): (i64, i64, i64, String) = sqlx::query_as(
        "SELECT coalesce(pg_stat_get_xact_function_calls(
                    'context.search_ordinary_files(uuid[])'::regprocedure),0),
                coalesce(pg_stat_get_xact_function_calls(
                    'context.search_target_kind(uuid,uuid,text,integer)'::regprocedure),0),
                coalesce(pg_stat_get_xact_function_calls(
                    'context._document_access_for_user(uuid,uuid)'::regprocedure),0),
                current_setting('myctx.keyword_search')",
    )
    .fetch_one(&mut *tx)
    .await?;
    assert_eq!((batches, sources, flag.as_str()), (1, 0, "off"));
    // The page read can check its parents individually. The files must
    // use the batch policy even inside the invoker function.
    assert!(grants <= page.len() as i64, "{grants} scalar grant checks");

    let mut stale = pending.clone();
    stale[0].version -= 1;
    load_search_previews(&mut tx, &mut stale, Some("nebula")).await?;
    assert!(stale[0].matches.is_none() && stale[0].snippet.is_none());
    assert!(stale[1].matches.is_some() && stale[1].snippet.is_some());

    tx.execute("SET LOCAL myctx.scopes='context:read'").await?;
    let mut restricted = pending.clone();
    load_search_previews(&mut tx, &mut restricted, Some("nebula")).await?;
    assert!(restricted.iter().all(|row| row.matches.is_none()));
    tx.execute(
        "SET LOCAL myctx.scopes='console:full';
         SELECT vault.save_file(e.document_id, 'other.txt', f.mime_type, f.checksum, p_replaces => f.id)
         FROM vault.entries e JOIN context.record_versions f ON f.entry_id = e.id",
    )
    .await?;
    let mut renamed = pending;
    load_search_previews(&mut tx, &mut renamed, Some("nebula")).await?;
    assert!(renamed.iter().all(|row| row.matches.is_none()));
    Ok(())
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
        EffectiveScopes::from_external_scope_str("context:read")?
            .with_agent(Some(myctx_types::AgentId::try_new(&agent)?)),
        "search-test".into(),
        env.pools.default_statement_timeout(),
    );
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
    let mut tx = env.begin_vault_tx().await?;
    let winner: Uuid = sqlx::query_scalar(
        "INSERT INTO context.records(space,title,body)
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
