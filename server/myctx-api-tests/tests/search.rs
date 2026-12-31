//! Run the real extraction, indexing and ranking paths. Only the encoder is
//! synthetic. Disjoint vocabulary makes a lexical fallback fail the test.
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::{Json, Router, routing::post};
use http::StatusCode;
use myctx_admin::database::connect;
use myctx_admin::embedding_models::{ModelAction, run_models};
use myctx_api_tests::{with_configured_server, with_server};
use myctx_config::EmbeddingDimensions;
use myctx_config::search::search_options;
use myctx_records::signals::Signals;
use myctx_schema_tests::enroll_embeddings;
use myctx_search::embeddings::{model_identity, run_indexer};
use myctx_search::options::{EmbeddingBackend, EncoderPlace, SearchOptions};
use myctx_search::text::{Extractor, UnreadableFiles, next_candidate};
use myctx_server::options::pool_options;
use myctx_test_server::fixtures::{NewFile, TestServer, json_arr, json_str, json_uuid};
use myctx_transactions::db::DbPools;
use myctx_types::{ApprovalTime, EmbeddingProfile, FILE_EXTRACTOR_VERSION, IMPORTED_OCR_VERSION};
use rstest::rstest;
use serde_json::{Value, json};
use sqlx::{Connection as _, Executor as _, PgConnection};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, watch};
use uuid::Uuid;

pub async fn wakeups(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let alice = env.alice_web().await?;
    let mut article = json!({"title":"Review", "external_key":"wakeups", "reason":"test indexing"});
    let created = env.tool_ok(&jwt, "save_record", article.clone()).await?;
    let id = json_str(&created, "id")?;
    env.check_indexing_wakeups(true, false)?;
    env.tool_ok(&jwt, "save_record", article.clone()).await?;
    env.check_indexing_wakeups(false, false)?;
    article["text"] = json!("New body");
    let updated = env.tool_ok(&jwt, "save_record", article).await?;
    env.check_indexing_wakeups(true, false)?;

    // The key fails after the new text is saved, so both are undone.
    let other = json!({ "title": "Other", "text": "Other body", "reason": "test" });
    let other = env.tool_ok(&jwt, "save_record", other).await?;
    env.check_indexing_wakeups(true, false)?;
    let both = json!({
        "id": other["id"], "expected_revision": 1, "text": "Rolled back", "external_key": "wakeups",
        "reason": "test"
    });
    env.tool_err(&jwt, "save_record", both, "EXTERNAL_KEY_CONFLICT")
        .await?;
    env.check_indexing_wakeups(false, false)?;
    let open = json!({ "id": other["id"] });
    let kept = env.tool_ok(&jwt, "get_record", open).await?;
    assert_eq!(kept["text"], "Other body", "{kept}");

    let mut revision = updated["revision"].clone();
    for (patch, embeddings, extraction) in [
        (json!({"tags":["notes"]}), false, false),
        (json!({"title":"Review repo"}), true, false),
        (json!({"tags":["no-embed"]}), false, false),
        (json!({"text":"Updated while excluded"}), false, false),
        (json!({"tags":[]}), true, true),
    ] {
        let mut args = patch;
        args["id"] = json!(id);
        args["expected_revision"] = revision;
        args["reason"] = json!("test indexing");
        revision = env.tool_ok(&jwt, "save_record", args).await?["revision"].clone();
        env.check_indexing_wakeups(embeddings, extraction)?;
    }

    // A sensitive text never goes to an outside model. An ordinary one is indexed again.
    alice.set_sensitive(id, true).await?;
    env.check_indexing_wakeups(false, false)?;
    alice.set_sensitive(id, false).await?;
    env.check_indexing_wakeups(true, true)?;

    for (action, extraction) in [("archive", false), ("restore", true)] {
        let change = json!({"action":action, "ids":[id], "reason":"test indexing"});
        env.tool_ok(&jwt, "manage_record", change).await?;
        env.check_indexing_wakeups(true, extraction)?;
    }

    let upload = |filename: &str, bytes: &str| {
        json!({
            "document_id":id, "filename":filename, "mime_type":"text/plain",
            "content_base64":bytes, "reason":"test indexing"
        })
    };
    let file = env
        .tool_ok(&jwt, "upload_file", upload("one.txt", "YWJj"))
        .await?;
    env.tool_ok(&jwt, "upload_file", upload("two.txt", "ZGVm"))
        .await?;
    env.check_indexing_wakeups(true, true)?;
    env.check_indexing_wakeups(false, false)?;
    let replacement = json!({
        "replace_file_id":file["id"], "expected_revision":file["revision"], "filename":"renamed.txt",
        "mime_type":"text/plain", "content_base64":"Z2hp", "reason":"test indexing"
    });
    env.tool_ok(&jwt, "upload_file", replacement.clone())
        .await?;
    env.check_indexing_wakeups(true, true)?;
    // The file has already been replaced.
    env.tool_err(&jwt, "upload_file", replacement, "VERSION_CONFLICT")
        .await?;
    env.check_indexing_wakeups(false, false)?;

    // A name is searchable before extraction. A replaced file keeps its name.
    for (query, expected) in [("one", vec![&file["id"]]), ("renamed", vec![])] {
        let hits = env
            .tool_ok(&jwt, "search_records", json!({"query":query}))
            .await?;
        let found: Vec<_> = json_arr(&hits, "records")?
            .iter()
            .map(|hit| &hit["id"])
            .collect();
        assert_eq!(found, expected, "{query}");
    }
    env.check_indexing_wakeups(false, false)?;
    Ok(())
}

// Exercise title ranking without pgvector or an encoder.
pub async fn titles(env: &TestServer) -> Result<()> {
    let mut tx = env.begin_user_tx(env.alice_id).await?;
    sqlx::query(
        "SELECT context.add_record('document',context.acting_user(),title,body) FROM (VALUES
         ('Message','Review repo'),
         ('Review a repository',''),
         ('How to review repo changes',''),
         ('Review repo','')) d(title,body)",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let args = json!({"query":"REVIEW repo"});
    let result = env
        .tool_ok(&env.alice_jwt()?, "search_records", args.clone())
        .await?;
    let titles = result["records"]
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
    let bob = env.tool_ok(&env.bob_jwt()?, "search_records", args).await?;
    assert_eq!(bob["records"], json!([]));

    let alice = env.alice_web().await?;
    let path = "/api/content/records?kind=document&query=review%20repo";
    let page = alice.get_json(&format!("{path}&limit=3")).await?;
    assert_eq!(page["records"][2]["title"], "Review a repository");
    let cursor = json_str(&page, "next_cursor")?;
    let later = alice
        .get_json(&format!("{path}&limit=1&cursor={cursor}"))
        .await?;
    assert_eq!(later["records"][0]["snippet"], "Review repo");
    assert_eq!(later["records"][0]["id"], result["records"][3]["id"]);
    assert_eq!(result["records"][3]["snippet"], "**Review** **repo**");
    assert!(later.get("next_cursor").is_none(), "{later}");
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
    let backend = myctx_config::EmbeddingBackend::OpenAiCompatible {
        endpoint: format!("http://{}/embeddings", listener.local_addr()?).parse()?,
        trusted_local: true,
        model: "fixture".into(),
        dimensions: EmbeddingDimensions::try_new(4)?,
        token_file: None,
    };
    let mut candidate = backend.clone();
    if let myctx_config::EmbeddingBackend::OpenAiCompatible {
        trusted_local,
        model,
        dimensions,
        ..
    } = &mut candidate
    {
        *trusted_local = false;
        *model = "green".into();
        *dimensions = EmbeddingDimensions::try_new(5)?;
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
        "LOCK TABLE context.search_settings, context.record_chunks IN ACCESS EXCLUSIVE MODE",
    )
    .await?;
    let wait_for_both = async {
        loop {
            let both: bool = sqlx::query_scalar(
                "SELECT count(DISTINCT pid) = 2 AND count(DISTINCT relation) = 2
                 FROM pg_locks WHERE NOT granted AND database = (SELECT oid FROM pg_database
                    WHERE datname = current_database()) AND relation IN
                    ('context.search_settings'::regclass,'context.record_chunks'::regclass)",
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
        "search_records",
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
    assert_eq!(result["records"][0]["title"], "How to review a repository");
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
                "save_record",
                json!({
                    "title":"How to review a repository", "text":"Useful steps. ".repeat(80),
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
            search_options(&env.config),
            env.pools.clone(),
            env.signals.clone(),
            stop,
        ),
        "SELECT count(*) FROM context.record_chunks",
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
    let mut tx = env.begin_user_tx(env.alice_id).await?;
    sqlx::query(
        "SELECT context.add_record('document',context.acting_user(),'Message '||n,'Please review repo changes')
         FROM generate_series(1,40) n",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    sqlx::query(
        "INSERT INTO context.record_chunks
           (version_id,record_id,model,extractor,page_no,chunk_no,start_char,end_char,embedding)
         SELECT v.id,v.record_id,c.model,0,0,0,0,10,ARRAY[0,0,1,2]::real[]
         FROM context.records r JOIN context.record_versions v ON v.record_id=r.id
         CROSS JOIN context.record_chunks c
         WHERE r.title='Message 40' AND c.record_id=$1",
    )
    .bind(article)
    .execute(&env.ephemeral_admin_pool)
    .await?;

    check_parallel_search(env, &jwt).await?;
    for limit in [1, 10, 30] {
        let result = env
            .tool_ok(
                &jwt,
                "search_records",
                json!({"query":"review repo","limit":limit}),
            )
            .await?;
        let first = &result["records"][0];
        assert_eq!(first["id"], article.to_string());
        assert_eq!(first["match_type"], "title+fts");
        assert!(first["score"].as_f64().is_some_and(|s| s > 0.18));
        assert!(result["next_cursor"].is_string());
    }
    let alice = env.alice_web().await?;
    let console = alice
        .get_json("/api/content/records?kind=document&query=review%20repo")
        .await?;
    assert_eq!(console["records"][0]["id"], article.to_string());
    assert_eq!(take_inputs(inputs).await, ["review repo"; 5]);

    // The last keyword hit is outside every MCP page. Both clients must
    // still combine it with its semantic match before trimming the results.
    let console = alice
        .get_json("/api/content/records?kind=document&query=changes")
        .await?;
    assert_eq!(console["records"][0]["title"], "Message 40");
    for limit in [1, 10, 30] {
        let result = env
            .tool_ok(
                &jwt,
                "search_records",
                json!({"query":"changes","limit":limit}),
            )
            .await?;
        let hits = result["records"].as_array().context("MCP hits")?;
        assert_eq!(hits.len(), limit);
        hits.iter().enumerate().try_for_each(|(pos, hit)| {
            assert_eq!(hit["id"], console["records"][pos]["id"]);
            if hit["id"] == article.to_string() {
                assert_eq!(hit["match_type"], "semantic");
                assert!(json_str(hit, "snippet")?.starts_with("Useful steps."));
            } else {
                assert_eq!(hit["snippet"], "Please review repo **changes**");
            }
            anyhow::Ok(())
        })?;
        assert!(result["next_cursor"].is_string());
    }
    assert_eq!(take_inputs(inputs).await, ["changes"; 4]);
    let unavailable = env
        .tool_ok(
            &jwt,
            "search_records",
            json!({"query":"repo changes","limit":1}),
        )
        .await?;
    assert_eq!(unavailable["records"].as_array().context("hits")?.len(), 1);
    assert_eq!(unavailable["records"][0]["match_type"], "fts");
    assert!(unavailable["next_cursor"].is_string());

    // A prefix expansion must never override search operators or filters.
    for args in [
        json!({"query":"review repo -repository"}),
        json!({"query":"\"review repo\""}),
        json!({"query":"review repo","tags":["absent"]}),
    ] {
        let result = env.tool_ok(&jwt, "search_records", args).await?;
        assert!(
            result["records"]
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
            "save_record",
            json!({
                "title":"Review repo", "reason":"check visibility before indexing"
            }),
        )
        .await?;
    let mcp = env
        .tool_ok(
            &jwt,
            "search_records",
            json!({"query":"REVIEW repo","limit":1}),
        )
        .await?;
    let web = alice
        .get_json("/api/content/records?kind=document&query=REVIEW%20repo&limit=1")
        .await?;
    [&mcp["records"][0], &web["records"][0]]
        .into_iter()
        .for_each(|first| {
            assert_eq!(first["id"], fresh["id"]);
            assert_eq!(first["match_type"], "title+fts");
        });
    Ok(())
}

// The extractor signalled only its own process. Abandon committed claims
// on a second connection, then let a fresh indexer discover the work by polling.
async fn recover_indexing(env: &TestServer, backend: EmbeddingBackend) -> Result<()> {
    let mut worker = PgConnection::connect(&env.proxy_url).await?;
    let (model, _) = model_identity(&backend)?;
    let claim = || {
        sqlx::query_scalar::<_, Uuid>(
            "SELECT ticket FROM mcp.claim_embedding_work('default',$1,false,false,$2)",
        )
        .bind(model.as_str())
        .bind([FILE_EXTRACTOR_VERSION, IMPORTED_OCR_VERSION])
    };
    let mut tickets = Vec::new();
    while let Some(ticket) = claim().fetch_optional(&mut worker).await? {
        tickets.push(ticket);
    }
    assert_eq!(tickets.len(), 2, "one for each ordinary record");
    worker.close().await?;

    let replacement = DbPools::connect(&pool_options(&env.config)?).await?;
    assert!(
        claim()
            .fetch_optional(replacement.system())
            .await?
            .is_none()
    );
    // Expire the claims without waiting for the production timeout.
    let expired =
        sqlx::query("UPDATE context.embedding_work SET ready_at='-infinity' WHERE lease=ANY($1)")
            .bind(tickets)
            .execute(&env.ephemeral_admin_pool)
            .await?;
    assert_eq!(expired.rows_affected(), 2);

    let (_shutdown, stop) = watch::channel(false);
    run_until(
        env,
        run_indexer(
            SearchOptions {
                profiles: [("default".parse()?, backend)].into(),
                ..Default::default()
            },
            replacement.clone(),
            Signals::default(),
            stop,
        ),
        "SELECT count(*) FROM context.record_chunks
         WHERE NOT EXISTS (SELECT FROM context.embedding_work)",
        3,
    )
    .await?;
    replacement.close().await;
    Ok(())
}

async fn exercise(env: &TestServer, inputs: &Mutex<Vec<String>>) -> Result<()> {
    enroll_embeddings(&env.ephemeral_admin_pool, env.alice_id.as_uuid()).await?;
    let mut tx = env.begin_user_tx(env.alice_id).await?;
    let doc: Uuid =
        sqlx::query_scalar("SELECT context.add_record('document',context.acting_user(),'Records')")
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    let code = env
        .add_document(env.alice_id, &env.alice_space, "door_code", true)
        .await?;
    let add = async |filename, sensitive, text: &str| {
        let file = NewFile {
            space: &env.alice_space,
            filename,
            mime_type: "text/plain",
            sensitive,
            attach_to: Some(doc),
        };
        env.add_file(env.alice_id, file, text.as_bytes()).await
    };
    let protected = add("private.txt", true, "boarding pass").await?;
    let public = add("public.txt", false, "purchase receipt").await?;

    // Raw SQL seeds bypass application signals. Only the extractor can
    // wake the embedding worker when its page inserts commit.
    let (_shutdown, stop) = watch::channel(false);
    let extractor = Extractor { embeddings: true };
    let store = env.files.transfers.store().clone();
    run_until(
        env,
        extractor.run(env.pools.clone(), env.signals.clone(), store, stop.clone()),
        "SELECT count(*) FROM context.record_pages",
        1,
    )
    .await?;

    env.check_indexing_wakeups(true, false)?;

    // No service gets sensitive inputs, trusted or not.
    let trusted = search_options(&env.config)
        .profiles
        .remove("default")
        .context("encoder")?;
    let mut ordinary = trusted.clone();
    if let EmbeddingBackend::OpenAiCompatible { place, .. } = &mut ordinary {
        *place = EncoderPlace::Local;
    }
    let profile: EmbeddingProfile = "default".parse()?;
    let index = |backend| {
        run_indexer(
            SearchOptions {
                profiles: [(profile.clone(), backend)].into(),
                ..Default::default()
            },
            env.pools.clone(),
            env.signals.clone(),
            stop.clone(),
        )
    };
    recover_indexing(env, ordinary).await?;
    assert_eq!(
        take_inputs(inputs).await,
        ["Records", "public.txt", "purchase receipt"]
    );

    // Simulate the old deployment going idle before switching the same
    // profile to a different input policy. Do not sleep for the handover.
    env.ephemeral_admin_pool
        .execute("UPDATE context.embedding_queue_state SET last_seen='-infinity'")
        .await?;
    run_until(
        env,
        index(trusted),
        "SELECT count(*) FROM context.embedding_queue_state WHERE protected",
        1,
    )
    .await?;
    assert!(take_inputs(inputs).await.is_empty());

    let alice = env.alice_web().await?;
    let jwt = env.alice_jwt()?;
    let limited = env.mint_jwt_with_scopes("rauthy-sub-alice", "context:read")?;
    let search = |query: &str| env.tool_ok(&jwt, "search_records", json!({"query":query}));
    let literal = search("receipt").await?;
    assert_eq!(literal["records"][0]["id"], json!(public));
    assert!(
        inputs.lock().await.is_empty(),
        "fallback mode encoded a keyword hit"
    );
    // No exact word matches "reco". A plain title prefix is still local.
    let prefix = search("reco").await?;
    assert_eq!(prefix["records"][0]["id"], doc.to_string());
    assert!(inputs.lock().await.is_empty());
    let filtered = env
        .tool_ok(
            &jwt,
            "search_records",
            json!({"query":"expenses","tags":["unrelated"]}),
        )
        .await?;
    assert_eq!(filtered["records"], json!([]));
    assert!(inputs.lock().await.is_empty(), "nothing in scope to rank");
    let ordinary = search("expenses").await?;
    assert_eq!(ordinary["records"][0]["match_type"], "semantic");
    assert_eq!(ordinary["records"][0]["id"], json!(public));
    // The person finds the file in the console by its meaning too, but not in a list of documents.
    let console = async |path: &str| -> Result<Value> {
        let found = alice
            .get_json(&format!("/api/content/records?{path}query=expenses"))
            .await?;
        Ok(found["records"].clone())
    };
    let found = console("").await?;
    assert_eq!(found[0]["match_type"], "semantic");
    assert_eq!(
        (&found[0]["id"], &found[0]["kind"]),
        (&json!(public), &json!("file"))
    );
    assert_eq!(console("kind=file&").await?, found);
    assert_eq!(console("kind=document&").await?, json!([]));
    let limited_result = env
        .tool_ok(&limited, "search_records", json!({"query":"expenses"}))
        .await?;
    assert_eq!(limited_result["records"], json!([]));

    // Nobody finds sensitive records by their meaning. An approval opens the record and changes no search.
    let ask = json!({"read_ids":[code, protected],"reason":"test search"});
    let asked = env.tool_ok(&jwt, "create_approval_link", ask).await?;
    alice.answer(&asked, Some(ApprovalTime::UntilEnded)).await?;
    let console = alice
        .get_json("/api/content/records?kind=document&query=combination")
        .await?;
    assert_eq!(console["records"], json!([]));
    for query in ["combination", "airfare"] {
        assert_eq!(search(query).await?["records"], json!([]));
    }
    take_inputs(inputs).await;
    lifecycle(env, inputs, doc).await
}

async fn lifecycle(env: &TestServer, inputs: &Mutex<Vec<String>>, doc: Uuid) -> Result<()> {
    let db = &env.ephemeral_admin_pool;
    let profiles = &search_options(&env.config).profiles;
    let owner = connect(&env.context_url).await?;
    let manage = async |action: ModelAction| run_models(&owner, &action, profiles).await;
    let activate = async |name: &str| {
        manage(ModelAction::Activate {
            name: name.parse()?,
        })
        .await
    };
    let jwt = env.alice_jwt()?;
    let search = || env.tool_ok(&jwt, "search_records", json!({"query":"expenses"}));
    let (_shutdown, stop) = watch::channel(false);
    let workers = || {
        run_indexer(
            SearchOptions {
                profiles: profiles.clone(),
                ..Default::default()
            },
            env.pools.clone(),
            env.signals.clone(),
            stop.clone(),
        )
    };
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
    assert_eq!(search().await?["records"][0]["match_type"], "semantic");
    assert_eq!(take_inputs(inputs).await, ["expenses"]);

    // Green gets the document, public name and public page only. No
    // re-encoding the active model or sending it anything sensitive.
    run_until(
        env,
        workers(),
        "SELECT count(*) FROM context.record_chunks",
        6,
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
        assert_eq!(search().await?["records"][0]["match_type"], "semantic");
    }
    assert_eq!(
        take_inputs(inputs).await,
        ["green expenses", "green expenses"]
    );
    // Nothing is close to this query. A wider cutoff applies to one model.
    let unrelated = || env.tool_ok(&jwt, "search_records", json!({"query":"airfare"}));
    let cutoff = async |name: &str, distance: f64| {
        manage(ModelAction::Cutoff {
            name: name.parse()?,
            distance,
        })
        .await
    };
    assert_eq!(unrelated().await?["records"], json!([]));
    assert!(cutoff("missing", 1.5).await.is_err());
    assert!(cutoff("green", 0.0).await.is_err());
    cutoff("green", 1.5).await?;
    let wide = unrelated().await?;
    assert!(
        json_arr(&wide, "records")?
            .iter()
            .any(|hit| hit["id"] == doc.to_string())
    );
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

    let mut tx = env.begin_user_tx(env.alice_id).await?;
    sqlx::query("SELECT context.save_record($1,1,NULL,NULL,p_title=>'Updated')")
        .bind(doc)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    assert!(activate("default").await.is_err());
    run_until(
        env,
        workers(),
        "SELECT count(*) FROM context.record_chunks",
        6,
    )
    .await?;
    assert_eq!(take_inputs(inputs).await, ["Updated", "green Updated"]);
    activate("default").await?;
    assert_eq!(search().await?["records"][0]["match_type"], "semantic");
    assert_eq!(take_inputs(inputs).await, ["expenses"]);
    assert_eq!(unrelated().await?["records"], json!([]));
    retire().await?;
    purge().await?;
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM context.record_chunks")
            .fetch_one(db)
            .await?,
        3
    );
    // Simulate publication after a delayed HTTP response to a retired worker.
    let result = sqlx::query("INSERT INTO context.record_chunks
        SELECT v.id,v.record_id,m.model,0,0,0,0,0,ARRAY[1,0,0,0,0]::real[]
        FROM context.record_versions v, context.embedding_models m WHERE v.record_id=$1 AND m.name='green'")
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
    let mut tx = env.begin_user_tx(env.alice_id).await?;
    let id: Uuid = sqlx::query_scalar(
        "SELECT context.add_record('document',context.acting_user(),'Archive',
            'repo review '||repeat('garden ',300),p_ends=>now()+interval '1 day')",
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.execute(
        "SELECT context.add_record('document',context.acting_user(),'Memo '||n,repeat('repo review ',4))
        FROM generate_series(1,160) n",
    )
    .await?;
    tx.commit().await?;

    // All hits have revision 1. The newest one has the lowest ID, so sorting by revision
    // must use updated_at before cutting the candidate window. The test has no such connected account,
    // so set the key past the guard too.
    env.ephemeral_admin_pool
        .execute(
            "ALTER TABLE context.records DISABLE TRIGGER USER;
             UPDATE context.records SET external_key='email:'||repeat('abcdef12',4)||':1',
                updated_at=updated_at+interval '1 second' WHERE title='Archive';
             ALTER TABLE context.records ENABLE TRIGGER USER",
        )
        .await?;
    let web = env.alice_web().await?;
    for filter in [
        "origin=email",
        "connected_account_prefix=abcdef12abcdef12abcdef12abcdef12",
        "expiring_within_days=3",
        "sort=title",
        "sort=version",
    ] {
        let page = web
            .get_json(&format!(
                "/api/content/records?kind=document&query=repo%20review&limit=1&{filter}"
            ))
            .await?;
        assert_eq!(page["records"][0]["id"], id.to_string(), "{filter}");
    }
    let args = json!({"query":"repo review","limit":1,"expiring_within_days":3});
    let found = env
        .tool_ok(&env.alice_jwt()?, "search_records", args.clone())
        .await?;
    assert_eq!(found["records"][0]["id"], id.to_string());
    assert!(found.get("next_cursor").is_none(), "{found}");
    let hidden = env.tool_ok(&env.bob_jwt()?, "search_records", args).await?;
    assert_eq!(hidden["records"], json!([]));
    sorted_pages(env).await
}

// Equal scores, case-folded titles, timestamps, revisions and expiry dates
// straddle page boundaries. Creation order differs from last edit order.
async fn sorted_pages(env: &TestServer) -> Result<()> {
    let mut tx = env.begin_user_tx(env.alice_id).await?;
    // The IDs rise in this order.
    tx.execute(
        "SELECT context.add_record('document',context.acting_user(),title,'quartz',
                                   p_ends=>now()+make_interval(days=>days))
         FROM (VALUES ('Beta',2),('Draft',NULL),('Twin',1),('twin',1)) d(title,days)",
    )
    .await?;
    tx.commit().await?;

    let mut tx = env.begin_user_tx(env.alice_id).await?;
    tx.execute(
        "SELECT context.save_record(id,revision,starts_on,ends_on,p_title=>'Zulu')
         FROM context.records WHERE title='Draft'",
    )
    .await?;
    tx.commit().await?;
    // Beta is the newest one, with the lowest ID.
    env.ephemeral_admin_pool
        .execute(
            "ALTER TABLE context.records DISABLE TRIGGER USER;
             UPDATE context.records SET created_at=now()+interval '1 second',
                updated_at=now()+interval '1 second' WHERE title='Beta';
             ALTER TABLE context.records ENABLE TRIGGER USER",
        )
        .await?;

    let web = env.alice_web().await?;
    for (sort, order) in [
        ("relevance", ["Beta", "Zulu", "Twin", "twin"]),
        ("created", ["Beta", "twin", "Twin", "Zulu"]),
        ("updated", ["Beta", "Zulu", "twin", "Twin"]),
        ("version", ["Zulu", "Beta", "twin", "Twin"]),
        ("title", ["Beta", "Twin", "twin", "Zulu"]),
        ("expiring", ["twin", "Twin", "Beta", "Zulu"]),
    ] {
        let mut cursor = String::new();
        for (offset, expected) in order.into_iter().enumerate() {
            let page = web
                .get_json(&format!(
                    "/api/content/records?query=quartz&sort={sort}&limit=1&cursor={cursor}"
                ))
                .await?;
            let hits = page["records"].as_array().context("page")?;
            assert_eq!(hits.len(), 1, "{sort} offset {offset}");
            assert_eq!(hits[0]["title"], expected, "{sort} offset {offset}");
            let more = offset + 1 < order.len();
            cursor = page["next_cursor"].as_str().unwrap_or_default().to_owned();
            assert_eq!(!cursor.is_empty(), more);
        }
    }
    Ok(())
}

#[tokio::test]
async fn indexing_wakeups() -> Result<()> {
    with_server(wakeups).await
}

/// The extractor waits 30 seconds once it has read all files. A new file must not wait for that.
async fn idle_extractor(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let upload = async |filename: &str| {
        let file = json!({"filename":filename, "content_text":filename, "reason":"test indexing"});
        env.tool_ok(&jwt, "upload_file", file).await
    };
    let (_shutdown, stop) = watch::channel(false);
    let extractor = Extractor { embeddings: false }.run(
        env.pools.clone(),
        env.signals.clone(),
        env.files.transfers.store().clone(),
        stop,
    );
    let read = async |expected: i64| -> Result<()> {
        while sqlx::query_scalar::<_, i64>("SELECT count(*) FROM context.record_pages")
            .fetch_one(&env.ephemeral_admin_pool)
            .await?
            < expected
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok(())
    };
    let check = async {
        upload("first.txt").await?;
        read(1).await?;
        // After a file it looks again in a second, finds nothing and goes idle.
        tokio::time::sleep(Duration::from_secs(4)).await;
        upload("second.txt").await?;
        tokio::time::timeout(Duration::from_secs(10), read(2))
            .await
            .context("the signal did not wake the extractor")?
    };
    tokio::select! {
        () = extractor => anyhow::bail!("the extractor stopped"),
        result = check => result,
    }
}

#[tokio::test]
async fn a_new_file_wakes_an_idle_extractor() -> Result<()> {
    with_server(idle_extractor).await
}

async fn unreadable_files(env: &TestServer) -> Result<()> {
    enroll_embeddings(&env.ephemeral_admin_pool, env.alice_id.as_uuid()).await?;
    let mut tx = env.begin_user_tx(env.alice_id).await?;
    let utf16 = myctx_schema_tests::store_blob(&env.ephemeral_admin_pool, b"a\0b").await?;
    let latin1 = myctx_schema_tests::store_blob(&env.ephemeral_admin_pool, b"caf\xe9").await?;
    sqlx::query(
        "SELECT context.add_record('file',context.acting_user(),name,p_mime=>'text/plain',p_checksum=>sha256)
         FROM (VALUES ('utf16.txt',$1), ('latin1.txt',$2)) f(name,sha256)",
    )
    .bind(utf16)
    .bind(latin1)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let extractor = Extractor { embeddings: true };
    let store = env.files.transfers.store();
    let (mut cursor, mut unreadable) = (None, UnreadableFiles::new());
    let mut processed = 0;
    while extractor
        .index_one(
            &env.pools,
            &env.signals,
            store,
            env.alice_id,
            &mut cursor,
            &mut unreadable,
        )
        .await?
    {
        processed += 1;
    }
    assert_eq!((processed, unreadable.len()), (2, 1));
    let pages: Vec<String> = sqlx::query_scalar("SELECT body FROM context.record_pages")
        .fetch_all(&env.ephemeral_admin_pool)
        .await?;
    assert_eq!(pages, ["caf\u{fffd}"]);
    // The next pass starts from the beginning and must not read the same file again.
    assert!(
        !extractor
            .index_one(
                &env.pools,
                &env.signals,
                store,
                env.alice_id,
                &mut cursor,
                &mut unreadable,
            )
            .await?
    );
    Ok(())
}

/// The worker looks for new files all the time. It checks the access to all of them once.
async fn text_worker_checks_once(env: &TestServer) -> Result<()> {
    let contents = myctx_schema_tests::store_blob(&env.ephemeral_admin_pool, "words").await?;
    let mut tx = env.begin_user_tx(env.alice_id).await?;
    sqlx::query(
        "SELECT context.add_record('file',context.acting_user(),'Note '||n,p_mime=>'text/plain',p_checksum=>$1)
         FROM generate_series(1,300) n",
    )
    .bind(contents)
    .execute(&mut *tx)
    .await?;
    tx.execute(
        "INSERT INTO context.record_pages(version_id,record_id,extractor,page_no,body)
         SELECT id,record_id,1,1,'words' FROM context.record_versions;
         RESET ROLE; SET LOCAL track_functions='all'; SET LOCAL ROLE myctx_user",
    )
    .await?;
    let calls = "SELECT coalesce(sum(calls),0)::bigint FROM pg_stat_xact_user_functions
                 WHERE funcname IN ('my_record_access','my_records','may_read')";
    let before: i64 = sqlx::query_scalar(calls).fetch_one(&mut *tx).await?;
    let next = next_candidate(&mut tx, false, None, &UnreadableFiles::new()).await?;
    assert!(next.is_none());
    let after: i64 = sqlx::query_scalar(calls).fetch_one(&mut *tx).await?;
    assert!(
        (1..10).contains(&(after - before)),
        "{} calls",
        after - before
    );
    Ok(())
}

async fn readable_text_files(env: &TestServer) -> Result<()> {
    let admin = &env.ephemeral_admin_pool;
    let store = env.files.transfers.store();
    let database = myctx_schema_tests::store_blob(admin, "in the database").await?;
    let folder = env
        .blobs
        .put(Box::pin("in the folder".as_bytes()), 1024)
        .await?;
    sqlx::query(
        "INSERT INTO context.blobs(sha256,size_bytes,uri) VALUES
           ($1,13,$2), (repeat('e',64),9,'store:main/v1/'||gen_random_uuid())",
    )
    .bind(folder.sha256_hex.as_str())
    .bind(folder.blob_ref.to_uri())
    .execute(admin)
    .await?;
    let mut tx = env.begin_user_tx(env.alice_id).await?;
    sqlx::query(
        "SELECT context.add_record('file',context.acting_user(),name,p_mime=>'text/plain',p_checksum=>sha256,
                                   p_sensitive=>sensitive,p_sealed=>CASE WHEN sensitive THEN $3 END)
         FROM (VALUES
           ('database.txt',$1,false), ('folder.txt',$2,false),
           ('sensitive.txt',$1,true), ('encrypted.txt',repeat('e',64),false)
         ) file(name,sha256,sensitive)",
    )
    .bind(database)
    .bind(folder.sha256_hex.as_str())
    // Nobody opens it here.
    .bind([&[2_u8][..], &[0; 48]].concat())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let read_all = async |embeddings: bool| -> Result<(Vec<String>, usize)> {
        let extractor = Extractor { embeddings };
        let (mut cursor, mut unreadable, mut failed) = (None, UnreadableFiles::new(), 0);
        loop {
            match extractor
                .index_one(
                    &env.pools,
                    &env.signals,
                    store,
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
            "SELECT r.title FROM context.record_pages p JOIN context.records r ON r.id = p.record_id ORDER BY r.title",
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
    assert_eq!(read_all(false).await?, (unencrypted.clone(), 0));
    // The worker also tries the file in an encrypted store, which does not exist here, so that fails. It never reads
    // the sensitive one.
    assert_eq!(read_all(true).await?, (unencrypted, 1));
    Ok(())
}

#[tokio::test]
async fn only_unencrypted_text_is_read_without_other_services() -> Result<()> {
    with_server(readable_text_files).await
}

#[tokio::test]
async fn text_worker_checks_access_once() -> Result<()> {
    with_server(text_worker_checks_once).await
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
