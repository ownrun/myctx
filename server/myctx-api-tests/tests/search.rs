//! Run the real extraction, indexing and ranking paths. Only the encoder is
//! synthetic. Disjoint vocabulary makes a lexical fallback fail the test.
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::{Json, Router, routing::post};
use http::StatusCode;
use myctx::admin_cli::database::connect;
use myctx::admin_cli::embedding_models::{ModelAction, run_models};
use myctx_api_tests::{with_configured_server, with_server};
use myctx_blobs::{BlobStore, LocalPlaintextBlobStore};
use myctx_config::EmbeddingBackend;
use myctx_core::db::DbPools;
use myctx_database_tests::enroll_embeddings;
use myctx_files::text::{Extractor, UnreadableFiles};
use myctx_store::embeddings::{model_identity, run_indexer};
use myctx_test_support::fixtures::{TestServer, WebClient, json_str, json_uuid};
use myctx_types::{EmbeddingProfile, FILE_EXTRACTOR_VERSION, IMPORTED_OCR_VERSION};
use rstest::rstest;
use serde_json::{Value, json};
use sqlx::{Connection as _, Executor as _, PgConnection};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, watch};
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
    env.check_indexing_wakeups(false, false)?;

    let mut article = json!({"title":"Review", "external_key":"wakeups", "reason":"test indexing"});
    let created = env.tool_ok(&jwt, "save_document", article.clone()).await?;
    let id = json_str(&created, "id")?;
    env.check_indexing_wakeups(true, false)?;
    env.tool_ok(&jwt, "save_document", article.clone()).await?;
    env.check_indexing_wakeups(false, false)?;
    article["body"] = json!("New body");
    let updated = env.tool_ok(&jwt, "save_document", article).await?;
    env.check_indexing_wakeups(true, false)?;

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
        env.check_indexing_wakeups(embeddings, extraction)?;
    }

    alice.put_secret(id, json!({"code":"first"})).await?;
    env.check_indexing_wakeups(true, false)?;
    alice.put_secret(id, json!({"code":"second"})).await?;
    env.check_indexing_wakeups(false, false)?;
    alice.put_secret(id, json!({"door_code":"second"})).await?;
    env.check_indexing_wakeups(true, false)?;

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
    env.check_indexing_wakeups(true, true)?;
    env.check_indexing_wakeups(false, false)?;
    let mut replacement = upload("renamed.txt", "Z2hp");
    replacement["replace_file_id"] = first["id"].clone();
    let replaced = env
        .tool_ok(&jwt, "upload_file", replacement.clone())
        .await?;
    env.check_indexing_wakeups(true, true)?;
    // The file has already been replaced.
    env.tool_err(&jwt, "upload_file", replacement, "NOT_FOUND")
        .await?;
    env.check_indexing_wakeups(false, false)?;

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
    env.check_indexing_wakeups(false, false)?;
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

pub async fn run(hybrid: bool) -> Result<()> {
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
    let app = Router::new().route(
        "/embeddings",
        post(move |Json(body): Json<Value>| {
            let seen = seen.clone();
            async move {
                let texts: Vec<String> = serde_json::from_value(body["input"].clone())
                    .map_err(|_may_contain_content| StatusCode::BAD_REQUEST)?;
                if texts == ["repo changes"] {
                    return Err(StatusCode::SERVICE_UNAVAILABLE);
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
        if hybrid {
            "[embeddings]\nmode='hybrid'"
        } else {
            "[embeddings]\nmode='fallback'"
        },
        [("default".parse()?, backend), ("green".parse()?, candidate)].into(),
        async |env| {
            if hybrid {
                exercise_hybrid(env, &inputs).await
            } else {
                exercise(env, &inputs).await
            }
        },
    );
    tokio::select! {
        result = test => result,
        result = axum::serve(listener,app).into_future() => {
            result?;
            anyhow::bail!("fixture encoder stopped")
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

async fn exercise_hybrid(env: &TestServer, inputs: &Mutex<Vec<String>>) -> Result<()> {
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
        hits.iter().enumerate().try_for_each(|(pos, hit)| {
            assert_eq!(hit["id"], console["documents"][pos]["id"]);
            if hit["id"] == article.to_string() {
                assert_eq!(hit["match_type"], "semantic");
                assert!(json_str(hit, "snippet")?.starts_with("Useful steps."));
            } else {
                assert_eq!(hit["snippet"], "Please review repo **changes**");
            }
            anyhow::Ok(())
        })?;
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
    [mcp, web].into_iter().for_each(|results| {
        let first = &results["documents"][0];
        assert_eq!(first["id"], fresh["id"]);
        assert_eq!(first["match_type"], "title+fts");
    });
    Ok(())
}

// The extractor signalled only its own process. Abandon a committed claim
// on a second connection, then let a fresh indexer discover the work by polling.
#[expect(
    clippy::disallowed_methods,
    reason = "the embedding queue lives in mcp.*"
)]
async fn recover_indexing(env: &TestServer, doc: Uuid, backend: EmbeddingBackend) -> Result<()> {
    let mut worker = PgConnection::connect(&env.proxy_url).await?;
    let (model, _) = model_identity(&backend)?;
    let claim = || {
        sqlx::query_scalar::<_, Uuid>(
            "SELECT ticket FROM mcp.claim_embedding_work('default',$1,false,false,$2)",
        )
        .bind(model.as_str())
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
            [("default".parse()?, backend)].into(),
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
    sqlx::query("SELECT vault.save_field($1, 'door_code', 'v1:0000000000000000:value-sentinel')")
        .bind(doc)
        .execute(&mut *tx)
        .await?;
    let pass = myctx_database_tests::store_blob(&env.ephemeral_admin_pool, "boarding pass").await?;
    let receipt =
        myctx_database_tests::store_blob(&env.ephemeral_admin_pool, "purchase receipt").await?;
    let protected: Uuid =
        sqlx::query_scalar("SELECT vault.save_file($1, 'private.txt', 'text/plain', $2, true)")
            .bind(doc)
            .bind(pass)
            .fetch_one(&mut *tx)
            .await?;
    sqlx::query("SELECT vault.save_file($1, 'public.txt', 'text/plain', $2)")
        .bind(doc)
        .bind(receipt)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    // Raw SQL seeds bypass application signals. Only the extractor can
    // wake the embedding worker when its page inserts commit.
    let (_shutdown, stop) = watch::channel(false);
    let extractor = Extractor { embeddings: true };
    let blobs = Arc::new(LocalPlaintextBlobStore::open(env.blob_dir.clone())?);
    run_until(
        env,
        extractor.run(env.pools.clone(), blobs, stop.clone()),
        "SELECT count(*) FROM vault.file_pages",
        2,
    )
    .await?;

    env.check_indexing_wakeups(true, false)?;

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
    let profile: EmbeddingProfile = "default".parse()?;
    let index = |backend| {
        run_indexer(
            [(profile.clone(), backend)].into(),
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
    let review = WebClient::approval_id_from_url(json_str(&pending, "approval_url")?)?;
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
    let owner = connect(&env.context_url).await?;
    let manage = async |action: ModelAction| run_models(&owner, &action, profiles).await;
    let activate = async |name: &str| {
        manage(ModelAction::Activate {
            name: name.parse()?,
        })
        .await
    };
    let jwt = env.alice_jwt()?;
    let search = || env.tool_ok(&jwt, "search_documents", json!({"query":"expenses"}));
    let (_shutdown, stop) = watch::channel(false);
    let workers = || run_indexer(profiles.clone(), env.pools.clone(), stop.clone());
    let add = async |name: &str| {
        manage(ModelAction::Add {
            name: name.parse()?,
        })
        .await
    };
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
    // Nothing is close to this query. A wider cutoff applies to one model.
    let unrelated = || env.tool_ok(&jwt, "search_documents", json!({"query":"airfare"}));
    let cutoff = async |name: &str, distance: f64| {
        manage(ModelAction::Cutoff {
            name: name.parse()?,
            distance,
        })
        .await
    };
    assert_eq!(unrelated().await?["documents"], json!([]));
    assert!(cutoff("missing", 1.5).await.is_err());
    assert!(cutoff("green", 0.0).await.is_err());
    cutoff("green", 1.5).await?;
    assert_eq!(unrelated().await?["documents"][0]["id"], doc.to_string());
    take_inputs(inputs).await;
    let retire = async || {
        manage(ModelAction::Retire {
            name: "green".parse()?,
        })
        .await
    };
    let purge = async || {
        manage(ModelAction::Purge {
            name: "green".parse()?,
            yes: true,
        })
        .await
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
    assert_eq!(unrelated().await?["documents"], json!([]));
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
        () = worker => anyhow::bail!("worker stopped before {count_sql} reached {expected}"),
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
        "INSERT INTO context.documents(id,space,title,body,ends_on)
        VALUES($1,context.acting_user(),'Archive','repo review '||repeat('garden ',300),
            now()+interval '1 day') RETURNING id",
    )
    .bind(Uuid::from_u128(1))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    // The test has no such source, so set the key past the guard, without a new version.
    env.ephemeral_admin_pool
        .execute(
            "ALTER TABLE context.documents DISABLE TRIGGER USER;
             UPDATE context.documents SET external_key='email:'||repeat('abcdef12',4)||':1'
             WHERE title='Archive';
             ALTER TABLE context.documents ENABLE TRIGGER USER",
        )
        .await?;
    let web = env.alice_web().await?;
    for filter in [
        "origin=email",
        "source_prefix=abcdef12abcdef12abcdef12abcdef12",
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
    with_server(wakeups).await
}

async fn unreadable_files(env: &TestServer) -> Result<()> {
    enroll_embeddings(&env.ephemeral_admin_pool, env.alice_id.as_uuid()).await?;
    let mut tx = env.begin_vault_tx(env.alice_id).await?;
    let doc: Uuid = sqlx::query_scalar(
        "INSERT INTO context.documents(space,title) VALUES(context.acting_user(),'Records') RETURNING id",
    )
    .fetch_one(&mut *tx)
    .await?;
    let utf16 = myctx_database_tests::store_blob(&env.ephemeral_admin_pool, b"a\0b").await?;
    let latin1 = myctx_database_tests::store_blob(&env.ephemeral_admin_pool, b"caf\xe9").await?;
    sqlx::query(
        "SELECT vault.save_file($1, 'utf16.txt', 'text/plain', $2),
                vault.save_file($1, 'latin1.txt', 'text/plain', $3)",
    )
    .bind(doc)
    .bind(utf16)
    .bind(latin1)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let extractor = Extractor { embeddings: true };
    let blobs: Arc<dyn BlobStore> = Arc::new(LocalPlaintextBlobStore::open(env.blob_dir.clone())?);
    let (mut cursor, mut unreadable) = (None, UnreadableFiles::new());
    let mut processed = 0;
    while extractor
        .index_one(
            &env.pools,
            &blobs,
            env.alice_id,
            &mut cursor,
            &mut unreadable,
        )
        .await?
    {
        processed += 1;
    }
    assert_eq!((processed, unreadable.len()), (2, 1));
    let pages: Vec<String> = sqlx::query_scalar("SELECT body FROM vault.file_pages")
        .fetch_all(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(pages, ["caf\u{fffd}"]);
    // The next pass starts from the beginning and must not read the same file again.
    assert!(
        !extractor
            .index_one(
                &env.pools,
                &blobs,
                env.alice_id,
                &mut cursor,
                &mut unreadable,
            )
            .await?
    );
    Ok(())
}

async fn readable_text_files(env: &TestServer) -> Result<()> {
    let admin = &env.ephemeral_admin_pool;
    let blobs: Arc<dyn BlobStore> = Arc::new(LocalPlaintextBlobStore::open(env.blob_dir.clone())?);
    let database = myctx_database_tests::store_blob(admin, "in the database").await?;
    let folder = blobs
        .put(Box::pin("in the folder".as_bytes()), 1024)
        .await?;
    sqlx::query(
        "WITH document AS (
           INSERT INTO context.documents(space,title) VALUES ($4,'Records') RETURNING id
         ), stored AS (
           INSERT INTO vault.blobs(sha256,size_bytes,uri) VALUES
             ($2,13,$3), (repeat('e',64),9,'store:main/v1/'||gen_random_uuid())
         ), file AS MATERIALIZED (
           SELECT uuidv7() AS entry, * FROM (VALUES
             ('database.txt',$1,false), ('folder.txt',$2,false),
             ('secret.txt',$1,true), ('encrypted.txt',repeat('e',64),false)
           ) file(name,sha256,secret)
         ), entry AS (
           INSERT INTO vault.entries(id,document_id,kind,is_secret)
           SELECT entry, id, 'file', secret FROM document, file
         )
         INSERT INTO vault.file_versions(entry_id,revision,filename,mime_type,checksum)
         SELECT entry, 1, name, 'text/plain', sha256 FROM file",
    )
    .bind(database)
    .bind(folder.sha256_hex.as_str())
    .bind(folder.blob_ref.to_uri())
    .bind(&env.alice_space)
    .execute(admin)
    .await?;
    let read_all = async |embeddings: bool| -> Result<(Vec<String>, usize)> {
        let extractor = Extractor { embeddings };
        let (mut cursor, mut unreadable, mut failed) = (None, UnreadableFiles::new(), 0);
        loop {
            match extractor
                .index_one(
                    &env.pools,
                    &blobs,
                    env.alice_id,
                    &mut cursor,
                    &mut unreadable,
                )
                .await
            {
                Ok(true) => {}
                Ok(false) => break,
                Err(_) => failed += 1,
            }
        }
        let read = sqlx::query_scalar(
            "SELECT f.filename FROM vault.file_pages p JOIN vault.file_versions f ON f.id = p.file_id
             ORDER BY f.filename",
        )
        .fetch_all(admin)
        .await?;
        Ok((read, failed))
    };

    let names = |names: &[&str]| names.iter().map(ToString::to_string).collect::<Vec<_>>();
    let unencrypted = names(&["database.txt", "folder.txt"]);
    assert_eq!(read_all(false).await?, (unencrypted.clone(), 0));
    // Semantic search is off on the server, so being enrolled changes nothing.
    enroll_embeddings(admin, env.alice_id.as_uuid()).await?;
    assert_eq!(read_all(false).await?, (unencrypted, 0));
    // The worker also tries the encrypted file. Its store does not exist here, so that fails.
    let all_but_encrypted = names(&["database.txt", "folder.txt", "secret.txt"]);
    assert_eq!(read_all(true).await?, (all_but_encrypted, 1));
    Ok(())
}

#[tokio::test]
async fn only_unencrypted_text_is_read_without_other_services() -> Result<()> {
    with_server(readable_text_files).await
}

#[tokio::test]
async fn unreadable_files_are_tried_once() -> Result<()> {
    with_server(unreadable_files).await
}

#[tokio::test]
async fn title_search() -> Result<()> {
    with_server(titles).await
}

#[rstest]
#[case::semantic(false)]
#[case::hybrid(true)]
#[tokio::test]
async fn vector_search(#[case] hybrid: bool) -> Result<()> {
    Box::pin(run(hybrid)).await
}

#[tokio::test]
async fn search_with_filters() -> Result<()> {
    with_server(filtered_search).await
}
