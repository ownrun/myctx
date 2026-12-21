//! Run the real extraction, indexing and ranking paths. Only the encoder is
//! synthetic. Disjoint vocabulary makes a lexical fallback fail the test.
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use axum::{Json, Router, routing::post};
use http::StatusCode;
use myctx::config::{EmbeddingBackend, EmbeddingMode};
use myctx::db::{DbPools, TxContext};
use myctx::pdf::Extractor;
use myctx::store::documents::{DocumentSortOrder, SearchDocumentsQuery, query_search_documents};
use myctx::store::embeddings::{model_identity, run_indexer};
use myctx::types::{FILE_EXTRACTOR_VERSION, IMPORTED_OCR_VERSION};
use myctx::validated::EffectiveScopes;
use myctx::{ModelAction, run_models};
use myctx_api_tests::fixtures::{
    TestServer, json_str, json_uuid, with_configured_server, with_server,
};
use myctx_blobs::LocalFsBlobStore;
use myctx_postgres_tests::{enroll_embeddings, pgvector_enabled};
use serde_json::{Value, json};
use sqlx::{Connection as _, Executor as _, PgConnection};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify, watch};
use tracing::instrument::WithSubscriber;
use uuid::Uuid;

pub async fn wakeups(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let alice = env.alice_web().await?;
    // Applying ACLs fails after INSERT and must roll back the entire save.
    let failure = env
        .tool_err(
            &jwt,
            "save_document",
            json!({
                "title":"Rolled back", "co_owners":["missinguser"], "reason":"reject missing owner"
            }),
            "INVALID_INPUT",
        )
        .await?;
    assert!(json_str(&failure["error"], "message")?.contains("does not exist"));
    env.check_indexing_wakeups(false, false);

    let mut article = json!({"title":"Review", "external_key":"wakeups", "reason":"test indexing"});
    let created = env.tool_ok(&jwt, "save_document", article.clone()).await?;
    let id = json_str(&created, "id")?;
    env.check_indexing_wakeups(true, false);
    env.tool_ok(&jwt, "save_document", article.clone()).await?;
    env.check_indexing_wakeups(false, false);
    article["body"] = json!("New body");
    let updated = env.tool_ok(&jwt, "save_document", article).await?;
    env.check_indexing_wakeups(true, false);

    let mut version = updated["version"].clone();
    for (patch, embeddings, extraction) in [
        (json!({"tags":["notes"]}), false, false),
        (json!({"title":"Review repo"}), true, false),
        (json!({"tags":["no-embed"]}), false, false),
        (json!({"body":"Updated while excluded"}), false, false),
        (json!({"tags":[]}), true, true),
    ] {
        let mut args = patch;
        args["id"] = json!(id);
        args["expected_version"] = version;
        args["reason"] = json!("test indexing");
        version = env.tool_ok(&jwt, "save_document", args).await?["version"].clone();
        env.check_indexing_wakeups(embeddings, extraction);
    }

    alice.put_secret(id, 0, json!({"code":"first"})).await?;
    env.check_indexing_wakeups(true, false);
    alice.put_secret(id, 1, json!({"code":"second"})).await?;
    env.check_indexing_wakeups(false, false);
    alice
        .put_secret(id, 2, json!({"door_code":"second"}))
        .await?;
    env.check_indexing_wakeups(true, false);

    let upload = |filename: &str, bytes: &str| {
        json!({
            "document_id":id, "filename":filename, "mime_type":"text/plain",
            "content_base64":bytes, "reason":"test indexing"
        })
    };
    let first = env
        .tool_ok(&jwt, "upload_file", upload("one.txt", "YWJj"))
        .await?;
    env.tool_ok(&jwt, "upload_file", upload("two.txt", "ZGVm"))
        .await?;
    env.check_indexing_wakeups(true, true);
    env.check_indexing_wakeups(false, false);
    env.tool_err(
        &jwt,
        "upload_file",
        upload("duplicate.txt", "YWJj"),
        "EXTERNAL_KEY_CONFLICT",
    )
    .await?;
    env.check_indexing_wakeups(false, false);

    let mut replacement = upload("renamed.txt", "Z2hp");
    replacement["replace_file_id"] = first["id"].clone();
    let replaced = env.tool_ok(&jwt, "upload_file", replacement).await?;
    env.check_indexing_wakeups(true, true);

    // Names are searchable before extraction. Only the current revision matches.
    let hits = env
        .tool_ok(&jwt, "search_documents", json!({"query":"renamed.txt"}))
        .await?;
    assert_eq!(
        hits["documents"][0]["matches"][0]["file_id"],
        replaced["id"]
    );
    let old = alice.get_json("/api/content/documents?q=one.txt").await?;
    assert_eq!(old["documents"], json!([]));
    env.check_indexing_wakeups(false, false);
    Ok(())
}

// Exercise title ranking without pgvector or an encoder.
pub async fn titles(env: &TestServer) -> Result<()> {
    let mut tx = env.begin_vault_tx(env.alice_id).await?;
    sqlx::query(
        "INSERT INTO context.documents(space,title,body) VALUES
         (context.acting_user(),'Message','Review repo'),
         (context.acting_user(),'Review a repository',''),
         (context.acting_user(),'How to review repo changes',''),
         (context.acting_user(),'Review repo','')",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let args = json!({"query":"REVIEW repo"});
    let result = env
        .tool_ok(&env.alice_jwt()?, "search_documents", args.clone())
        .await?;
    let titles = result["documents"]
        .as_array()
        .context("title matches")?
        .iter()
        .map(|row| json_str(row, "title"))
        .collect::<Result<Vec<_>>>()?;
    assert_eq!(
        titles,
        [
            "Review repo",
            "How to review repo changes",
            "Review a repository",
            "Message"
        ]
    );
    let bob = env
        .tool_ok(&env.bob_jwt()?, "search_documents", args)
        .await?;
    assert_eq!(bob["documents"], json!([]));

    let alice = env.alice_web().await?;
    let page = alice
        .get_json("/api/content/documents?q=review%20repo&limit=1&offset=2")
        .await?;
    assert_eq!(page["documents"][0]["title"], "Review a repository");
    let later = alice
        .get_json("/api/content/documents?q=review%20repo&limit=1&offset=3")
        .await?;
    assert_eq!(later["documents"][0]["snippet"], "Review repo");
    assert_eq!(later["documents"][0]["id"], result["documents"][3]["id"]);
    assert_eq!(result["documents"][3]["snippet"], "**Review** **repo**");
    assert_eq!(page["next_offset"], 3);
    Ok(())
}

fn vector(text: &str) -> [i32; 4] {
    match text.trim() {
        "boarding pass" | "airfare" => [1, 0, 0, 0],
        "purchase receipt" | "expenses" => [0, 1, 0, 0],
        "door_code" | "combination" => [0, 0, 1, 0],
        _ => [0, 0, 0, 1],
    }
}

#[derive(Default)]
struct EncoderGate {
    started: Notify,
    resume: Notify,
}

pub async fn run(hybrid: bool) -> Result<()> {
    let name = if hybrid {
        "e2e_hybrid_search"
    } else {
        "e2e_semantic_search"
    };
    if !pgvector_enabled(name)? {
        return Ok(());
    }
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let backend = EmbeddingBackend::OpenAiCompatible {
        endpoint: format!("http://{}/embeddings", listener.local_addr()?).parse()?,
        trusted_local: true,
        model: "fixture".into(),
        dimensions: 4,
        token_file: None,
    };
    let mut candidate = backend.clone();
    if let EmbeddingBackend::OpenAiCompatible {
        trusted_local,
        model,
        dimensions,
        ..
    } = &mut candidate
    {
        *trusted_local = false;
        *model = "green".into();
        *dimensions = 5;
    }
    let inputs = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = inputs.clone();
    let gate = Arc::new(EncoderGate::default());
    let encoder_gate = gate.clone();
    let app = Router::new().route(
        "/embeddings",
        post(move |Json(body): Json<Value>| {
            let seen = seen.clone();
            let gate = encoder_gate.clone();
            async move {
                let texts: Vec<String> = serde_json::from_value(body["input"].clone())
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                if texts == ["repo changes"] {
                    return Err(StatusCode::SERVICE_UNAVAILABLE);
                }
                if texts == ["changes repo"] {
                    return std::future::pending().await;
                }
                if texts == ["eclipse"] {
                    gate.started.notify_one();
                    gate.resume.notified().await;
                }
                let green = body["model"] == "green";
                let data: Vec<_> = texts
                    .iter()
                    .enumerate()
                    .map(|(index, text)| {
                        let mut embedding = vector(text).to_vec();
                        if green {
                            embedding.push(0);
                        }
                        json!({"index":index,"embedding":embedding})
                    })
                    .collect();
                seen.lock().await.extend(texts.into_iter().map(|text| {
                    if green {
                        format!("green {}", text.trim())
                    } else {
                        text
                    }
                }));
                Ok::<_, StatusCode>(Json(json!({"data":data})))
            }
        }),
    );
    let test = with_configured_server(
        name,
        if hybrid {
            "[embeddings]\nmode='hybrid'"
        } else {
            "[embeddings]\nmode='fallback'"
        },
        [("default".into(), backend), ("green".into(), candidate)].into(),
        async |env| {
            if hybrid {
                exercise_hybrid(env, &inputs, &gate).await
            } else {
                exercise(env, &inputs).await
            }
        },
    );
    tokio::select! {
        result = test => result,
        result = axum::serve(listener,app).into_future() => {
            result?;
            bail!("fixture encoder stopped")
        }
    }
}

// Block one table unique to each branch in the disposable test database.
// Seeing both waiters at once proves overlap without timing either search.
async fn check_parallel_search(env: &TestServer, jwt: &str) -> Result<()> {
    let mut tx = env.ephemeral_admin_pool.begin().await?;
    tx.execute(
        "LOCK TABLE context.search_settings, context.document_embeddings IN ACCESS EXCLUSIVE MODE",
    )
    .await?;
    let wait_for_both = async {
        loop {
            let both: bool = sqlx::query_scalar(
                "SELECT count(DISTINCT pid) = 2 AND count(DISTINCT relation) = 2
                 FROM pg_locks WHERE NOT granted AND database = (SELECT oid FROM pg_database
                    WHERE datname = current_database()) AND relation IN
                    ('context.search_settings'::regclass,'context.document_embeddings'::regclass)",
            )
            .fetch_one(&mut *tx)
            .await?;
            if both {
                return tx.rollback().await;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let search = env.tool_ok(
        jwt,
        "search_documents",
        json!({"query":"review repo","limit":1}),
    );
    let (_, result) = tokio::try_join!(
        async {
            tokio::time::timeout(Duration::from_secs(5), wait_for_both)
                .await
                .context("keyword and semantic queries never overlapped")??;
            Ok::<_, anyhow::Error>(())
        },
        search,
    )?;
    assert_eq!(
        result["documents"][0]["title"],
        "How to review a repository"
    );
    Ok(())
}

async fn exercise_hybrid(
    env: &TestServer,
    inputs: &Mutex<Vec<String>>,
    gate: &EncoderGate,
) -> Result<()> {
    enroll_embeddings(&env.ephemeral_admin_pool, env.alice_id.as_uuid()).await?;
    let jwt = env.alice_jwt()?;
    // Pause the first queue check. A save during initialization must
    // reach the worker before the next idle poll.
    let mut tx = env.ephemeral_admin_pool.begin().await?;
    tx.execute("LOCK TABLE context.embedding_queue_state IN ACCESS EXCLUSIVE MODE")
        .await?;
    let save = async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted
             AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
             AND relation = 'context.embedding_queue_state'::regclass)",
        )
        .fetch_one(&mut *tx)
        .await?
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let saved = env
            .tool_ok(
                &jwt,
                "save_document",
                json!({
                    "title":"How to review a repository", "body":"Useful steps. ".repeat(80),
                    "reason":"save while the indexer is busy"
                }),
            )
            .await?;
        tx.rollback().await?;
        json_uuid(&saved, "id")
    };
    let (_shutdown, stop) = watch::channel(false);
    let index = run_until(
        env,
        run_indexer(
            env.config.secrets.embedding_profiles.clone(),
            true,
            env.pools.clone(),
            stop,
        ),
        "SELECT count(*) FROM context.document_embeddings",
        1,
    );
    let (article, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::try_join!(save, index)
    })
    .await
    .context("indexer missed the committed article before the next poll")??;
    take_inputs(inputs).await;

    // Full literal body hits can fill even the largest MCP page. Give the
    // last hit a weaker semantic match as well, so it competes in both lists.
    let mut tx = env.begin_vault_tx(env.alice_id).await?;
    sqlx::query(
        "INSERT INTO context.documents(space,title,body)
         SELECT context.acting_user(),'Message '||n,'Please review repo changes'
         FROM generate_series(1,40) n",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    sqlx::query(
        "INSERT INTO context.document_embeddings(document_id,model,chunk_no,start_char,end_char,embedding)
         SELECT i.id,e.model,0,0,10,ARRAY[0,0,1,2]::real[]
         FROM context.documents i CROSS JOIN context.document_embeddings e
         WHERE i.title='Message 40' AND e.document_id=$1",
    )
    .bind(article)
    .execute(&env.ephemeral_admin_pool)
    .await?;

    check_parallel_search(env, &jwt).await?;
    for limit in [1, 10, 30] {
        let result = env
            .tool_ok(
                &jwt,
                "search_documents",
                json!({"query":"review repo","limit":limit}),
            )
            .await?;
        let first = &result["documents"][0];
        assert_eq!(first["id"], article.to_string());
        assert_eq!(first["match_type"], "title+fts");
        assert!(first["score"].as_f64().is_some_and(|s| s > 0.18));
        assert_eq!(result["has_more"], true);
    }
    let alice = env.alice_web().await?;
    let console = alice
        .get_json("/api/content/documents?q=review%20repo")
        .await?;
    assert_eq!(console["documents"][0]["id"], article.to_string());
    assert_eq!(take_inputs(inputs).await, ["review repo"; 5]);

    // The last keyword hit is outside every MCP page. Both clients must
    // still combine it with its semantic match before trimming the results.
    let console = alice.get_json("/api/content/documents?q=changes").await?;
    assert_eq!(console["documents"][0]["title"], "Message 40");
    for limit in [1, 10, 30] {
        let result = env
            .tool_ok(
                &jwt,
                "search_documents",
                json!({"query":"changes","limit":limit}),
            )
            .await?;
        let hits = result["documents"].as_array().context("MCP hits")?;
        assert_eq!(hits.len(), limit);
        for (pos, hit) in hits.iter().enumerate() {
            assert_eq!(hit["id"], console["documents"][pos]["id"]);
            if hit["id"] == article.to_string() {
                assert_eq!(hit["match_type"], "semantic");
                assert!(json_str(hit, "snippet")?.starts_with("Useful steps."));
            } else {
                assert_eq!(hit["snippet"], "Please review repo **changes**");
            }
        }
        assert_eq!(result["has_more"], true);
    }
    assert_eq!(take_inputs(inputs).await, ["changes"; 4]);
    let unavailable = env
        .tool_ok(
            &jwt,
            "search_documents",
            json!({"query":"repo changes","limit":1}),
        )
        .await?;
    assert_eq!(
        unavailable["documents"].as_array().context("hits")?.len(),
        1
    );
    assert_eq!(unavailable["documents"][0]["match_type"], "fts");
    assert_eq!(unavailable["has_more"], true);

    // A prefix expansion must never override search operators or filters.
    for args in [
        json!({"query":"review repo -repository"}),
        json!({"query":"\"review repo\""}),
        json!({"query":"review repo","tags":["absent"]}),
    ] {
        let result = env.tool_ok(&jwt, "search_documents", args).await?;
        assert!(
            result["documents"]
                .as_array()
                .context("hits")?
                .iter()
                .all(|hit| hit["id"] != article.to_string())
        );
    }
    assert!(inputs.lock().await.is_empty());

    // The worker has stopped. An exact title must still beat older hits
    // present in both rankings, even on a single-result page.
    let fresh = env
        .tool_ok(
            &jwt,
            "save_document",
            json!({
                "title":"Review repo", "reason":"check visibility before indexing"
            }),
        )
        .await?;
    let mcp = env
        .tool_ok(
            &jwt,
            "search_documents",
            json!({"query":"REVIEW repo","limit":1}),
        )
        .await?;
    let web = alice
        .get_json("/api/content/documents?q=REVIEW%20repo&limit=1")
        .await?;
    for results in [mcp, web] {
        let first = &results["documents"][0];
        assert_eq!(first["id"], fresh["id"]);
        assert_eq!(first["match_type"], "title+fts");
    }
    check_revocation(env, gate, article).await?;
    // Other tests can hit the same tracing callsite on unsubscribed
    // threads. Register both interests so tracing checks the current
    // subscriber instead of caching whichever thread gets there first.
    let _unobserved = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
    check_search_timing(env, &env.pools, "review repo", "ranked").await?;
    check_search_timing(env, &env.pools, "repo changes", "encoder_error").await?;
    // The test server never replies. Bound the test even if a future change
    // removes the query deadline entirely.
    tokio::time::timeout(
        Duration::from_secs(10),
        check_search_timing(env, &env.pools, "changes repo", "timeout"),
    )
    .await
    .context("search never fell back from a stalled encoder")??;

    let mut limited = (*env.config).clone();
    limited.quotas.server.embedding_bytes = Some(0);
    let pools = DbPools::connect(&limited).await?;
    take_inputs(inputs).await;
    check_search_timing(env, &pools, "review repo", "quota").await?;
    pools.close().await;
    assert!(
        inputs.lock().await.is_empty(),
        "quota must prevent encoding"
    );
    Ok(())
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
async fn check_revocation(env: &TestServer, gate: &EncoderGate, article: Uuid) -> Result<()> {
    let mut tx = env.begin_vault_tx(env.alice_id).await?;
    let retained: Uuid =
        sqlx::query_scalar("SELECT id FROM context.documents WHERE title='Message 40'")
            .fetch_one(&mut *tx)
            .await?;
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
    let search = |text: &str| {
        query_search_documents(&env.pools, &ctx, &env.config, search_query(text, 2), 0..2)
    };
    let before = search("nebula").await?;
    assert_eq!(
        before.iter().map(|r| r.id).collect::<Vec<_>>(),
        [article, retained]
    );

    let mut tx = env.begin_vault_tx(env.alice_id).await?;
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
    env: &TestServer,
    pools: &DbPools,
    text: &str,
    outcome: &str,
) -> Result<()> {
    let path = env.blob_dir.join("search-timing.json");
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_env_filter("off,myctx::search=debug")
        .with_writer(std::fs::File::create(&path)?)
        .finish();
    let ctx = TxContext::read_only(
        env.alice_id,
        EffectiveScopes::console_full(),
        "search-test".into(),
        pools.default_statement_timeout_ms(),
    );
    let hits = query_search_documents(pools, &ctx, &env.config, search_query(text, 1), 0..1)
        .with_subscriber(subscriber)
        .await?;
    assert_eq!(hits.len(), 1);
    let line = std::fs::read_to_string(path)?;
    let event: Value = serde_json::from_str(&line)
        .with_context(|| format!("expected one search timing event for {outcome}"))?;
    let fields = &event["fields"];
    assert_eq!(fields["semantic"], outcome);
    assert_eq!(fields["success"], true);
    if outcome != "ranked" {
        let mut keywords = (*env.config).clone();
        keywords.embeddings.mode = EmbeddingMode::Off;
        let expected =
            query_search_documents(pools, &ctx, &keywords, search_query(text, 1), 0..1).await?;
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

// The extractor signalled only its own process. Abandon a committed claim
// on a second connection, then let a fresh indexer discover the work by polling.
async fn recover_indexing(env: &TestServer, doc: Uuid, backend: EmbeddingBackend) -> Result<()> {
    let mut worker = PgConnection::connect(&env.proxy_url).await?;
    let (model, _) = model_identity(&backend);
    let claim = || {
        sqlx::query_scalar::<_, Uuid>(
            "SELECT ticket FROM mcp.claim_embedding_work('default',$1,false,false,$2)",
        )
        .bind(&model)
        .bind([FILE_EXTRACTOR_VERSION, IMPORTED_OCR_VERSION])
    };
    let ticket = claim().fetch_one(&mut worker).await?;
    worker.close().await?;

    let replacement = DbPools::connect(&env.config).await?;
    assert!(
        claim()
            .fetch_optional(replacement.main_pool())
            .await?
            .is_none()
    );
    // Expire just this claim without waiting for the production timeout.
    let expired = sqlx::query(
        "UPDATE context.embedding_work SET ready_at='-infinity' WHERE lease=$1 AND document_id=$2",
    )
    .bind(ticket)
    .bind(doc)
    .execute(&env.ephemeral_admin_pool)
    .await?;
    assert_eq!(expired.rows_affected(), 1);

    let (_shutdown, stop) = watch::channel(false);
    run_until(
        env,
        run_indexer(
            [("default".into(), backend)].into(),
            true,
            replacement.clone(),
            stop,
        ),
        "SELECT count(*) FROM context.target_embeddings
         WHERE NOT EXISTS (SELECT FROM context.embedding_work)",
        2,
    )
    .await?;
    replacement.close().await;
    Ok(())
}

async fn exercise(env: &TestServer, inputs: &Mutex<Vec<String>>) -> Result<()> {
    enroll_embeddings(&env.ephemeral_admin_pool, env.alice_id.as_uuid()).await?;
    let mut tx = env.begin_vault_tx(env.alice_id).await?;
    let doc: Uuid = sqlx::query_scalar(
        "INSERT INTO context.documents(space,title) VALUES(context.acting_user(),'Records') RETURNING id")
        .fetch_one(&mut *tx).await?;
    sqlx::query(
        "INSERT INTO vault.secrets(document_id,data) VALUES ($1,'{\"door_code\":\"value-sentinel\"}')",
    )
    .bind(doc)
    .execute(&mut *tx)
    .await?;
    let protected: Uuid = sqlx::query_scalar(
        "INSERT INTO vault.files(document_id,filename,mime_type,data,is_secret)
         VALUES($1,'private.txt','text/plain','boarding pass',true) RETURNING id",
    )
    .bind(doc)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO vault.files(document_id,filename,mime_type,data)
                 VALUES($1,'public.txt','text/plain','purchase receipt')",
    )
    .bind(doc)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    // Raw SQL seeds bypass application signals. Only the extractor can
    // wake the embedding worker when its page inserts commit.
    let (_shutdown, stop) = watch::channel(false);
    let extractor = Extractor::configured(true, true)?.context("text extractor")?;
    let blobs = Arc::new(LocalFsBlobStore::open(env.blob_dir.clone())?);
    run_until(
        env,
        extractor.run(env.pools.clone(), blobs, stop.clone()),
        "SELECT count(*) FROM vault.file_pages",
        2,
    )
    .await?;

    env.check_indexing_wakeups(true, false);

    // Both configurations use the same endpoint. Loopback alone must not
    // opt the service into encoding protected inputs.
    let trusted = env
        .config
        .secrets
        .embedding_profiles
        .get("default")
        .cloned()
        .context("encoder")?;
    let mut ordinary = trusted.clone();
    if let EmbeddingBackend::OpenAiCompatible { trusted_local, .. } = &mut ordinary {
        *trusted_local = false;
    }
    let index = |backend| {
        run_indexer(
            [("default".into(), backend)].into(),
            true,
            env.pools.clone(),
            stop.clone(),
        )
    };
    let targets = "SELECT count(*) FROM context.target_embeddings";
    recover_indexing(env, doc, ordinary).await?;
    assert_eq!(
        take_inputs(inputs).await,
        ["Records", "public.txt", "purchase receipt"]
    );

    // Simulate the old deployment going idle before switching the same
    // profile to a different input policy. Do not sleep for the handover.
    env.ephemeral_admin_pool
        .execute("UPDATE context.embedding_queue_state SET last_seen='-infinity'")
        .await?;
    // Reuse the ordinary index. Drop both workers before changing approvals,
    // so live access is the only thing that can change the results.
    run_until(env, index(trusted), targets, 5).await?;
    assert_eq!(
        take_inputs(inputs).await,
        ["boarding pass", "door_code", "private.txt"]
    );

    let alice = env.alice_web().await?;
    let jwt = env.alice_jwt()?;
    let limited = env.mint_jwt_with_scopes("rauthy-sub-alice", "context:read")?;
    let search = |query: &str| env.tool_ok(&jwt, "search_documents", json!({"query":query}));
    let literal = search("receipt").await?;
    assert_eq!(
        literal["documents"][0]["matches"][0]["filename"],
        "public.txt"
    );
    assert!(
        inputs.lock().await.is_empty(),
        "fallback mode encoded a keyword hit"
    );
    // No exact word matches "reco". A plain title prefix is still local.
    let prefix = search("reco").await?;
    assert_eq!(prefix["documents"][0]["id"], doc.to_string());
    assert!(inputs.lock().await.is_empty());
    let filtered = env
        .tool_ok(
            &jwt,
            "search_documents",
            json!({"query":"expenses","tags":["unrelated"]}),
        )
        .await?;
    assert_eq!(filtered["documents"], json!([]));
    assert!(inputs.lock().await.is_empty(), "nothing in scope to rank");
    let ordinary = search("expenses").await?;
    assert_eq!(ordinary["documents"][0]["match_type"], "semantic");
    assert_eq!(
        ordinary["documents"][0]["matches"][0]["filename"],
        "public.txt"
    );
    let limited_result = env
        .tool_ok(&limited, "search_documents", json!({"query":"expenses"}))
        .await?;
    assert_eq!(limited_result["documents"], json!([]));
    let field = search("combination").await?;
    assert_eq!(field["documents"][0]["matches"][0]["key"], "door_code");
    assert!(!field.to_string().contains("value-sentinel"));

    let console = alice.get_json("/api/content/documents?q=airfare").await?;
    let hit = &console["documents"][0]["matches"][0];
    assert_eq!(hit["file_id"], protected.to_string());
    assert_eq!(hit["kind"], "secret_file");
    assert!(hit.get("excerpt").is_none());
    assert_eq!(search("airfare").await?["documents"], json!([]));
    let pending = env
        .tool_ok(&jwt, "get_secret", json!({"id":doc,"file_id":protected}))
        .await?;
    alice.decide_secret(&pending, "always").await?;
    let approved = search("airfare").await?;
    assert_eq!(&approved["documents"][0]["matches"][0], hit);
    assert!(!approved.to_string().contains("boarding pass"));
    let review = json_str(&pending, "approval_url")?
        .split_once("#approval-")
        .context("review ID")?
        .1;
    alice
        .post_json(
            &format!("/api/secret-approvals/{review}"),
            json!({"action":"revoke"}),
            StatusCode::OK,
        )
        .await?;
    assert_eq!(search("airfare").await?["documents"], json!([]));
    take_inputs(inputs).await;
    lifecycle(env, inputs, doc).await
}

async fn lifecycle(env: &TestServer, inputs: &Mutex<Vec<String>>, doc: Uuid) -> Result<()> {
    let db = &env.ephemeral_admin_pool;
    let profiles = &env.config.secrets.embedding_profiles;
    let manage = async |action: ModelAction| run_models(db, &action, profiles, true).await;
    let activate = async |name: &str| manage(ModelAction::Activate { name: name.into() }).await;
    let jwt = env.alice_jwt()?;
    let search = || env.tool_ok(&jwt, "search_documents", json!({"query":"expenses"}));
    let (_shutdown, stop) = watch::channel(false);
    let workers = || run_indexer(profiles.clone(), true, env.pools.clone(), stop.clone());
    let add = async |name: &str| manage(ModelAction::Add { name: name.into() }).await;
    assert!(add("green").await.is_err());
    add("default").await?;
    add("green").await?;
    assert!(activate("green").await.is_err());
    assert_eq!(search().await?["documents"][0]["match_type"], "semantic");
    assert_eq!(take_inputs(inputs).await, ["expenses"]);

    // Green gets the document, public name and public page only. No
    // re-encoding the active model, protected filename, page or field key.
    run_until(
        env,
        workers(),
        "SELECT count(*) FROM context.target_embeddings",
        7,
    )
    .await?;
    assert_eq!(
        take_inputs(inputs).await,
        [
            "green Records",
            "green public.txt",
            "green purchase receipt"
        ]
    );
    manage(ModelAction::Status).await?;
    activate("green").await?;
    for _ in 0..2 {
        assert_eq!(search().await?["documents"][0]["match_type"], "semantic");
    }
    assert_eq!(
        take_inputs(inputs).await,
        ["green expenses", "green expenses"]
    );
    let retire = || {
        manage(ModelAction::Retire {
            name: "green".into(),
        })
    };
    let purge = || {
        manage(ModelAction::Purge {
            name: "green".into(),
            yes: true,
        })
    };
    assert!(retire().await.is_err());
    assert!(purge().await.is_err());

    let mut tx = env.begin_vault_tx(env.alice_id).await?;
    sqlx::query("UPDATE context.documents SET title='Updated' WHERE id=$1")
        .bind(doc)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    assert!(activate("default").await.is_err());
    run_until(
        env,
        workers(),
        "SELECT count(*) FROM context.document_embeddings",
        2,
    )
    .await?;
    assert_eq!(take_inputs(inputs).await, ["Updated", "green Updated"]);
    activate("default").await?;
    assert_eq!(search().await?["documents"][0]["match_type"], "semantic");
    assert_eq!(take_inputs(inputs).await, ["expenses"]);
    retire().await?;
    purge().await?;
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT (SELECT count(*) FROM context.document_embeddings)
        + (SELECT count(*) FROM context.target_embeddings)"
        )
        .fetch_one(db)
        .await?,
        6
    );
    // Simulate publication after a delayed HTTP response to a retired worker.
    let result = sqlx::query("INSERT INTO context.document_embeddings
        SELECT $1,model,0,0,0,ARRAY[1,0,0,0,0]::real[] FROM context.embedding_models WHERE name='green'")
        .bind(doc).execute(db).await?;
    assert_eq!(result.rows_affected(), 0);
    Ok(())
}

async fn take_inputs(inputs: &Mutex<Vec<String>>) -> Vec<String> {
    let mut parts: Vec<_> = inputs
        .lock()
        .await
        .drain(..)
        .map(|s| s.trim().to_owned())
        .collect();
    parts.sort_unstable();
    parts
}

async fn run_until(
    env: &TestServer,
    worker: impl Future<Output = ()>,
    count_sql: &'static str,
    expected: i64,
) -> Result<()> {
    let ready = async {
        loop {
            let count: i64 = sqlx::query_scalar(count_sql)
                .fetch_one(&env.ephemeral_admin_pool)
                .await?;
            if count >= expected {
                assert_eq!(count, expected);
                return Ok::<_, sqlx::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::select! {
        () = worker => bail!("worker stopped before {count_sql} reached {expected}"),
        result = tokio::time::timeout(Duration::from_secs(20), ready) => {
            result.with_context(||format!("waiting for {count_sql} to reach {expected}"))??;
        }
    }
    Ok(())
}

/// Body matches beyond the relevance window must still participate when
/// another sort or a more selective filter determines the winners.
pub async fn filtered_search(env: &TestServer) -> Result<()> {
    let mut tx = env.begin_vault_tx(env.alice_id).await?;
    tx.execute(
        "INSERT INTO context.documents(space,title,body)
        SELECT context.acting_user(),'Memo '||n,repeat('repo review ',4)
        FROM generate_series(1,160) n",
    )
    .await?;
    tx.commit().await?;

    // All hits have version 1. Give the newest hit the lowest ID so version
    // sorting must use updated_at before cutting the candidate window.
    let mut tx = env.begin_vault_tx(env.alice_id).await?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO context.documents(id,space,title,body,external_key,ends_on)
        VALUES($1,context.acting_user(),'Archive','repo review '||repeat('garden ',300),
            'email:abcdef12:1',now()+interval '1 day') RETURNING id",
    )
    .bind(Uuid::from_u128(1))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    let web = env.alice_web().await?;
    for filter in [
        "origin=email",
        "source_prefix=abcdef12",
        "expiring_days=3",
        "sort=title",
        "sort=version",
    ] {
        let page = web
            .get_json(&format!(
                "/api/content/documents?q=repo%20review&limit=1&{filter}"
            ))
            .await?;
        assert_eq!(page["documents"][0]["id"], id.to_string(), "{filter}");
    }
    let args = json!({"query":"repo review","limit":1,"expiring_within_days":3});
    let found = env
        .tool_ok(&env.alice_jwt()?, "search_documents", args.clone())
        .await?;
    assert_eq!(found["documents"][0]["id"], id.to_string());
    assert_eq!(found["has_more"], false);
    let hidden = env
        .tool_ok(&env.bob_jwt()?, "search_documents", args)
        .await?;
    assert_eq!(hidden["documents"], json!([]));
    sorted_pages(env).await
}

// Equal scores, case-folded titles, timestamps, versions and expiry dates
// straddle page boundaries. Creation order differs from last edit order.
async fn sorted_pages(env: &TestServer) -> Result<()> {
    let mut tx = env.begin_vault_tx(env.alice_id).await?;
    sqlx::query(
        "INSERT INTO context.documents(id,space,title,body,ends_on) VALUES
         ($1,context.acting_user(),'Draft','quartz',NULL),
         ($2,context.acting_user(),'Twin','quartz',now()+interval '1 day'),
         ($3,context.acting_user(),'twin','quartz',now()+interval '1 day')",
    )
    .bind(Uuid::from_u128(11))
    .bind(Uuid::from_u128(12))
    .bind(Uuid::from_u128(13))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut tx = env.begin_vault_tx(env.alice_id).await?;
    sqlx::query("UPDATE context.documents SET title='Zulu' WHERE id=$1")
        .bind(Uuid::from_u128(11))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    let mut tx = env.begin_vault_tx(env.alice_id).await?;
    sqlx::query(
        "INSERT INTO context.documents(id,space,title,body,ends_on)
         VALUES($1,context.acting_user(),'Beta','quartz',now()+interval '2 days')",
    )
    .bind(Uuid::from_u128(10))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let web = env.alice_web().await?;
    for (sort, order) in [
        ("relevance", [10, 11, 12, 13]),
        ("created", [10, 13, 12, 11]),
        ("updated", [10, 11, 13, 12]),
        ("version", [11, 10, 13, 12]),
        ("title", [10, 12, 13, 11]),
        ("expiring", [13, 12, 10, 11]),
    ] {
        for (offset, expected) in order.into_iter().enumerate() {
            let page = web
                .get_json(&format!(
                    "/api/content/documents?q=quartz&sort={sort}&limit=1&offset={offset}"
                ))
                .await?;
            let hits = page["documents"].as_array().context("page")?;
            assert_eq!(hits.len(), 1, "{sort} offset {offset}");
            assert_eq!(
                json_uuid(&hits[0], "id")?,
                Uuid::from_u128(expected),
                "{sort} offset {offset}"
            );
            let more = offset + 1 < order.len();
            assert_eq!(page["has_more"], more);
            assert_eq!(page["next_offset"], json!(more.then_some(offset + 1)));
        }
    }
    Ok(())
}

#[tokio::test]
async fn indexing_wakeups() -> Result<()> {
    with_server("indexing_wakeups", wakeups).await
}

#[tokio::test]
async fn title_search() -> Result<()> {
    with_server("title_search", titles).await
}

#[tokio::test]
async fn semantic_search() -> Result<()> {
    Box::pin(run(false)).await
}

#[tokio::test]
async fn hybrid_search() -> Result<()> {
    Box::pin(run(true)).await
}

#[tokio::test]
async fn search_with_filters() -> Result<()> {
    with_server("filtered_search", filtered_search).await
}
