//! Exercise the publication race without sleeping for a production lease.
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use axum::{Json, Router, http::StatusCode, routing::post};
use myctx_database::db::DbPools;
use myctx_embeddings::{EmbeddingDimensions, EmbeddingProvider, Endpoint, ModelName};
use myctx_search::embeddings::run_indexer;
use myctx_search::options::SearchOptions;
use myctx_test_database::{begin_role_tx, enroll_embeddings};
use myctx_types::{FILE_EXTRACTOR_VERSION, IMPORTED_OCR_VERSION, RecordKind, UserId};
use serde_json::{Value, json};
use sqlx::{Connection as _, Executor as _, PgConnection, PgPool};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify, watch};
use uuid::Uuid;

use crate::{StoreFixture, protect};

pub async fn publication(env: &StoreFixture) -> Result<()> {
    enroll_embeddings(&env.ephemeral_admin_pool, env.alice_id.as_uuid()).await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let provider = EmbeddingProvider::OpenAiCompatible {
        endpoint: Endpoint::trusted_local(
            format!("http://{}/embeddings", listener.local_addr()?).parse()?,
        )?,
        model: ModelName::try_new("fixture")?,
        dimensions: EmbeddingDimensions::try_new(3)?,
        token: None,
    };
    let model = provider.model_key()?;
    let started = Arc::new(Notify::new());
    let resume = Arc::new(Notify::new());
    let app = Router::new().route(
        "/embeddings",
        post({
            let started = started.clone();
            let resume = resume.clone();
            move |Json(body): Json<Value>| {
                let started = started.clone();
                let resume = resume.clone();
                async move {
                    if body["input"][0] == "Original\n" {
                        started.notify_one();
                        resume.notified().await;
                    }
                    Json(json!({"data":[{"index":0,"embedding":[1,0,0]}]}))
                }
            }
        }),
    );

    let original = env.add_document("Original", "").await?;
    let (_shutdown, stop) = watch::channel(false);
    let worker = run_indexer(
        SearchOptions {
            profiles: [("default".parse()?, provider)].into(),
            ..Default::default()
        },
        env.pools.clone(),
        Duration::from_secs(2),
        stop,
    );
    let race = async {
        started.notified().await;
        // The old worker has already read the source. Leave the document
        // unchanged so only the lease distinguishes these two attempts.
        let db = &env.ephemeral_admin_pool;
        let old: Uuid = sqlx::query_scalar(
            "UPDATE context.embedding_work SET ready_at='-infinity' WHERE record_id=$1 RETURNING lease",
        )
        .bind(original)
        .fetch_one(db)
        .await?;
        let next: Uuid = sqlx::query_scalar(
            "SELECT ticket FROM mcp.claim_embedding_work('default',$1,true,true,$2)",
        )
        .bind(model.as_str())
        .bind([FILE_EXTRACTOR_VERSION, IMPORTED_OCR_VERSION])
        .fetch_one(&mut PgConnection::connect(&env.proxy_url).await?)
        .await?;
        assert_ne!(old, next);

        let mut link_tx =
            begin_role_tx(&env.ephemeral_admin_pool, "myctx_request", env.alice_id).await?;
        // The same worker must finish its first pass before it can publish
        // a second document. This prevents a premature negative assertion.
        let marker = env.add_document("Marker", "").await?;
        // A link to another system has no contents, only a name.
        let link: Uuid = sqlx::query_scalar(
            "SELECT context.add_record('file',context.acting_user(),'lease.pdf',p_mime=>'application/pdf',p_uri=>'paperless:doc/1')",
        )
        .fetch_one(&mut *link_tx)
        .await?;
        link_tx.commit().await?;
        resume.notify_one();
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM context.record_chunks WHERE record_id=$1)
                AND EXISTS (SELECT FROM context.record_chunks WHERE record_id=$2)",
        )
        .bind(marker)
        .bind(link)
        .fetch_one(db)
        .await?
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let (lease, published): (Uuid, bool) = sqlx::query_as(
            "SELECT lease, EXISTS (SELECT FROM context.record_chunks WHERE record_id=$1)
             FROM context.embedding_work WHERE record_id=$1",
        )
        .bind(original)
        .fetch_one(db)
        .await?;
        assert_eq!(lease, next);
        assert!(!published, "superseded worker published document vectors");
        check_publication_lock(env, original, next, &model).await
    };
    tokio::select! {
        result = tokio::time::timeout(Duration::from_secs(15), race) => {
            result.context("indexer did not finish the publication race")?
        }
        () = worker => anyhow::bail!("indexer stopped early"),
        result = axum::serve(listener,app).into_future() => {
            result?;
            anyhow::bail!("fixture encoder stopped")
        }
    }
}

/// Not even a model on the same server gets a sensitive text, also if a record becomes sensitive while it works.
pub async fn sensitive_records(env: &StoreFixture, local: bool) -> Result<()> {
    let db = &env.ephemeral_admin_pool;
    enroll_embeddings(db, env.alice_id.as_uuid()).await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/embeddings", listener.local_addr()?).parse()?;
    let provider = EmbeddingProvider::OpenAiCompatible {
        endpoint: if local {
            Endpoint::trusted_local(url)?
        } else {
            Endpoint::new(url)?
        },
        model: ModelName::try_new("fixture")?,
        dimensions: EmbeddingDimensions::try_new(3)?,
        token: None,
    };
    env.add_document("Diary", "hidden").await?;
    env.add_file("diary.pdf", &["hidden page"]).await?;
    set_sensitive(db, &env.pools, env.alice_id, "Diary").await?;
    set_sensitive(db, &env.pools, env.alice_id, "diary.pdf").await?;
    // Ten chunks need two requests. The text becomes sensitive during the first one.
    env.add_document("Late", &format!("{:14000} the end", "text"))
        .await?;
    env.add_file("Late.pdf", &["late page"]).await?;
    let plain = env.add_document("Plain", "text").await?;
    let plain_file = env.add_file("plain.pdf", &["plain page"]).await?;

    let sent = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new().route(
        "/embeddings",
        post({
            let (sent, db, pools) = (sent.clone(), db.clone(), env.pools.clone());
            let alice = env.alice_id;
            move |Json(body): Json<Value>| async move {
                let texts: Vec<String> = serde_json::from_value(body["input"].clone())
                    .map_err(|error| error.to_string())?;
                let text = texts.join("\n");
                if let Some(title) = text.lines().next().filter(|t| t.starts_with("Late")) {
                    set_sensitive(&db, &pools, alice, title)
                        .await
                        .map_err(|error| error.to_string())?;
                }
                sent.lock().await.push(text);
                let data: Vec<_> = (0..texts.len())
                    .map(|index| json!({"index": index, "embedding": [1, 0, 0]}))
                    .collect();
                Ok::<_, String>(Json(json!({ "data": data })))
            }
        }),
    );
    let (_shutdown, stop) = watch::channel(false);
    let worker = run_indexer(
        SearchOptions {
            profiles: [("default".parse()?, provider)].into(),
            ..Default::default()
        },
        env.pools.clone(),
        Duration::from_secs(2),
        stop,
    );
    let finished = async {
        // The queue is empty before the worker starts too, but then nothing is indexed yet.
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM context.record_chunks) AND NOT EXISTS (SELECT FROM context.embedding_work)",
        )
        .fetch_one(db)
        .await?
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        anyhow::Ok(())
    };
    tokio::select! {
        result = tokio::time::timeout(Duration::from_secs(60), finished) => {
            result.context("the queue did not become empty")??;
        }
        () = worker => anyhow::bail!("indexer stopped early"),
        result = axum::serve(listener, app).into_future() => {
            result?;
            anyhow::bail!("fixture encoder stopped")
        }
    }

    let indexed: Vec<(Uuid, i32)> = sqlx::query_as(
        "SELECT DISTINCT record_id, page_no FROM context.record_chunks ORDER BY record_id, page_no",
    )
    .fetch_all(db)
    .await?;
    let expected = [(plain, 0), (plain_file, 0), (plain_file, 1)];
    assert_eq!(indexed, expected);
    let sent = sent.lock().await;
    assert!(
        !sent
            .iter()
            .any(|text| ["hidden", "iary", "late page", "the end"]
                .iter()
                .any(|secret| text.contains(secret))),
        "{sent:?}"
    );
    Ok(())
}

/// A long text would outlast the claim of the worker. So each step is saved, and the next one goes on from there.
pub async fn long_text(env: &StoreFixture) -> Result<()> {
    const CHUNKS: usize = 130;
    let db = &env.ephemeral_admin_pool;
    enroll_embeddings(db, env.alice_id.as_uuid()).await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let provider = EmbeddingProvider::OpenAiCompatible {
        endpoint: Endpoint::trusted_local(
            format!("http://{}/embeddings", listener.local_addr()?).parse()?,
        )?,
        model: ModelName::try_new("fixture")?,
        dimensions: EmbeddingDimensions::try_new(3)?,
        token: None,
    };
    // Every chunk is different, and the last one has 1,600 characters too.
    let body: String = (0..(CHUNKS * 1440 + 160) / 10)
        .map(|n| format!("{n:09} "))
        .collect();
    let doc = env.add_document("Diary", &body).await?;

    // For each request, its texts and how many chunks were saved before.
    let requests = Arc::new(Mutex::new(Vec::new()));
    // The encoder never answers the second request of the second step, until the worker is stopped.
    let (stuck, stopped) = (Arc::new(Notify::new()), Arc::new(AtomicBool::new(false)));
    let app = Router::new().route(
        "/embeddings",
        post({
            let (requests, db) = (requests.clone(), db.clone());
            let (stuck, stopped) = (stuck.clone(), stopped.clone());
            move |Json(body): Json<Value>| async move {
                let texts: Vec<String> =
                    serde_json::from_value(body["input"].clone()).map_err(|e| e.to_string())?;
                let saved: i64 = sqlx::query_scalar("SELECT count(*) FROM context.record_chunks")
                    .fetch_one(&db)
                    .await
                    .map_err(|e| e.to_string())?;
                let data: Vec<_> = (0..texts.len())
                    .map(|index| json!({"index": index, "embedding": [1, 0, 0]}))
                    .collect();
                if stopped.load(Ordering::SeqCst) || requests.lock().await.len() < 9 {
                    requests.lock().await.push((saved, texts));
                } else {
                    stuck.notify_one();
                    std::future::pending::<()>().await;
                }
                Ok::<_, String>(Json(json!({ "data": data })))
            }
        }),
    );
    let (_shutdown, stop) = watch::channel(false);
    let run = || {
        anyhow::Ok(run_indexer(
            SearchOptions {
                profiles: [("default".parse()?, provider.clone())].into(),
                ..Default::default()
            },
            env.pools.clone(),
            Duration::from_secs(2),
            stop.clone(),
        ))
    };
    let done = async || {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM context.record_chunks) AND NOT EXISTS (SELECT FROM context.embedding_work)",
        )
        .fetch_one(db)
        .await?
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        anyhow::Ok(())
    };
    let finished = async {
        tokio::select! {
            () = stuck.notified() => {}
            () = run()? => anyhow::bail!("indexer stopped early"),
        }
        // That worker is gone. Another one takes over when its claim ends.
        stopped.store(true, Ordering::SeqCst);
        db.execute("UPDATE context.embedding_work SET ready_at='-infinity'")
            .await?;
        tokio::select! {
            result = done() => result,
            () = run()? => anyhow::bail!("indexer stopped early"),
        }
    };
    tokio::select! {
        result = tokio::time::timeout(Duration::from_secs(60), finished) => {
            result.context("the text was not finished")??;
        }
        result = axum::serve(listener, app).into_future() => {
            result?;
            anyhow::bail!("fixture encoder stopped")
        }
    }

    let requests = requests.lock().await;
    let saved: Vec<i64> = requests.iter().map(|(saved, _)| *saved).collect();
    // The saved step is not sent again, the interrupted one is.
    assert_eq!(saved, [[0; 8].as_slice(), &[64; 9], &[128]].concat());
    let sent: HashSet<&String> = requests.iter().flat_map(|(_, texts)| texts).collect();
    assert_eq!(sent.len(), CHUNKS, "a chunk was not sent");
    let chunks: Vec<(i32, i32, i32)> = sqlx::query_as(
        "SELECT chunk_no, start_char, end_char FROM context.record_chunks WHERE record_id = $1 ORDER BY chunk_no",
    )
    .bind(doc)
    .fetch_all(db)
    .await?;
    let expected: Vec<_> = (0..i32::try_from(CHUNKS)?)
        .map(|n| (n, n * 1440, n * 1440 + 1600))
        .collect();
    assert_eq!(chunks, expected);
    assert_eq!(body.len(), CHUNKS * 1440 + 160);
    Ok(())
}

async fn local_model() -> Result<(TcpListener, EmbeddingProvider)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let provider = EmbeddingProvider::OpenAiCompatible {
        endpoint: Endpoint::trusted_local(
            format!("http://{}/embeddings", listener.local_addr()?).parse()?,
        )?,
        model: ModelName::try_new("fixture")?,
        dimensions: EmbeddingDimensions::try_new(3)?,
        token: None,
    };
    Ok((listener, provider))
}

/// Run the worker with the model of `app`, until the query `done` says true.
async fn index_until(
    env: &StoreFixture,
    (listener, provider): (TcpListener, EmbeddingProvider),
    app: Router,
    done: &'static str,
) -> Result<()> {
    let (_shutdown, stop) = watch::channel(false);
    let worker = run_indexer(
        SearchOptions {
            profiles: [("default".parse()?, provider)].into(),
            ..Default::default()
        },
        env.pools.clone(),
        Duration::from_secs(2),
        stop,
    );
    let finished = async {
        while !sqlx::query_scalar::<_, bool>(done)
            .fetch_one(&env.ephemeral_admin_pool)
            .await?
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        anyhow::Ok(())
    };
    tokio::select! {
        result = tokio::time::timeout(Duration::from_secs(30), finished) => {
            result.context("the worker did not get that far")?
        }
        () = worker => anyhow::bail!("indexer stopped early"),
        result = axum::serve(listener, app).into_future() => {
            result?;
            anyhow::bail!("fixture encoder stopped")
        }
    }
}

/// Somebody saves another text while the model works on the old one.
pub async fn edited_text(env: &StoreFixture) -> Result<()> {
    let db = &env.ephemeral_admin_pool;
    enroll_embeddings(db, env.alice_id.as_uuid()).await?;
    // Two chunks. The new text has one.
    let doc = env.add_document("Draft", &"old ".repeat(600)).await?;
    let sent = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new().route(
        "/embeddings",
        post({
            let (sent, db, alice) = (sent.clone(), db.clone(), env.alice_id);
            move |Json(body): Json<Value>| async move {
                let texts: Vec<String> =
                    serde_json::from_value(body["input"].clone()).map_err(|e| e.to_string())?;
                let data: Vec<_> = (0..texts.len())
                    .map(|index| json!({"index": index, "embedding": [1, 0, 0]}))
                    .collect();
                if sent.lock().await.is_empty() {
                    edit(&db, alice, doc).await.map_err(|e| e.to_string())?;
                }
                sent.lock().await.push(texts);
                Ok::<_, String>(Json(json!({ "data": data })))
            }
        }),
    );
    let done = "SELECT EXISTS (SELECT FROM context.record_chunks) AND NOT EXISTS (SELECT FROM context.embedding_work)";
    index_until(env, local_model().await?, app, done).await?;

    let sent: Vec<usize> = sent.lock().await.iter().map(Vec::len).collect();
    assert_eq!(sent, [2, 1], "the old text, then the new one");
    let chunks: Vec<(i32, i32, i32)> = sqlx::query_as(
        "SELECT chunk_no, start_char, end_char FROM context.record_chunks WHERE record_id = $1",
    )
    .bind(doc)
    .fetch_all(db)
    .await?;
    assert_eq!(chunks, [(0, 0, 3)]);
    Ok(())
}

/// Nobody may have the text in `space` indexed any more after `change`, which happens during its first request of two.
pub async fn no_longer_allowed(
    env: &StoreFixture,
    kind: RecordKind,
    space: &str,
    change: &'static str,
) -> Result<()> {
    let db = &env.ephemeral_admin_pool;
    enroll_embeddings(db, env.alice_id.as_uuid()).await?;
    sqlx::raw_sql(
        "INSERT INTO context.circles (name) VALUES ('family'), ('club');
         INSERT INTO context.circle_members (circle, user_id, role)
           SELECT c.name, u.id, 'write' FROM context.circles c, context.users u;
         INSERT INTO context.embedding_circles (circle, include_files) VALUES ('family', true)",
    )
    .execute(db)
    .await?;
    let model = registered_model(env).await?;
    // Ten parts.
    let text = "x".repeat(14_000);
    let allowed: &[usize] = match kind {
        RecordKind::Document => {
            let mut tx = begin_role_tx(db, "myctx_request", env.alice_id).await?;
            sqlx::query("SELECT context.add_record('document', $1, 'Long', $2)")
                .bind(space)
                .bind(&text)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            &[8]
        }
        RecordKind::File => {
            let file = env.add_file("long.pdf", &[&text]).await?;
            sqlx::query("UPDATE context.records SET space = $2 WHERE id = $1")
                .bind(file)
                .bind(space)
                .execute(db)
                .await?;
            // First its name.
            &[1, 8]
        }
    };
    let sent = Arc::new(Mutex::new(Vec::new()));
    let requests = sent.clone();
    let app = Router::new().route(
        "/embeddings",
        post({
            let db = db.clone();
            move |Json(body): Json<Value>| async move {
                let texts = body["input"].as_array().map_or(0, Vec::len);
                requests.lock().await.push(texts);
                if texts == 8 {
                    sqlx::raw_sql(change)
                        .execute(&db)
                        .await
                        .map_err(|e| e.to_string())?;
                }
                let data: Vec<_> = (0..texts)
                    .map(|index| json!({"index": index, "embedding": [1, 0, 0]}))
                    .collect();
                Ok::<_, String>(Json(json!({ "data": data })))
            }
        }),
    );
    let done = "SELECT NOT EXISTS (SELECT FROM context.embedding_work)";
    index_until(env, model, app, done).await?;

    assert_eq!(*sent.lock().await, allowed, "the rest was sent");
    let (failed, saved): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT failed_passes FROM context.embedding_models),
                (SELECT count(*) FROM context.record_chunks WHERE end_char > 100)",
    )
    .fetch_one(db)
    .await?;
    assert_eq!((failed, saved), (0, 0));
    Ok(())
}

async fn edit(db: &PgPool, user: UserId, doc: Uuid) -> Result<()> {
    let mut tx = begin_role_tx(db, "myctx_request", user).await?;
    sqlx::query("SELECT context.save_record($1, 1, NULL, NULL, p_body => 'new')")
        .bind(doc)
        .execute(&mut *tx)
        .await?;
    Ok(tx.commit().await?)
}

/// A local model that the owner has registered.
async fn registered_model(env: &StoreFixture) -> Result<(TcpListener, EmbeddingProvider)> {
    let (listener, provider) = local_model().await?;
    sqlx::query(
        "INSERT INTO context.embedding_models (name, model, dimensions, trusted_local, state)
         VALUES ('default', $1, 3, true, 'active')",
    )
    .bind(provider.model_key()?.as_str())
    .execute(&env.ephemeral_admin_pool)
    .await?;
    Ok((listener, provider))
}

/// The record waits a minute without a claim, and the owner can see the failure.
pub async fn failing_model(env: &StoreFixture, status: StatusCode) -> Result<()> {
    let db = &env.ephemeral_admin_pool;
    enroll_embeddings(db, env.alice_id.as_uuid()).await?;
    let model = registered_model(env).await?;
    env.add_document("Notes", "text").await?;
    let app = Router::new().route("/embeddings", post(move || async move { status }));
    let done = "SELECT failed_passes > 0 FROM context.embedding_models";
    index_until(env, model, app, done).await?;

    let (failed, unclaimed, soon, saved): (i64, bool, bool, bool) = sqlx::query_as(
        "SELECT m.failed_passes, w.lease IS NULL,
                w.ready_at BETWEEN now() + interval '30 seconds' AND now() + interval '1 minute',
                EXISTS (SELECT FROM context.record_chunks)
         FROM context.embedding_models m, context.embedding_work w",
    )
    .fetch_one(db)
    .await?;
    assert_eq!((failed, unclaimed, soon, saved), (1, true, true, false));
    Ok(())
}

/// The model refuses the text that is first in the queue. It waits a day, and the worker goes on with the next one.
pub async fn refused_text(env: &StoreFixture) -> Result<()> {
    let db = &env.ephemeral_admin_pool;
    enroll_embeddings(db, env.alice_id.as_uuid()).await?;
    let model = registered_model(env).await?;
    let refused = env.add_document("Too long", "text").await?;
    let next = env.add_document("Short", "text").await?;
    let app = Router::new().route(
        "/embeddings",
        post(|Json(body): Json<Value>| async move {
            if body["input"][0] == "Too long\ntext" {
                return Err(StatusCode::BAD_REQUEST);
            }
            Ok(Json(
                json!({"data": [{"index": 0, "embedding": [1, 0, 0]}]}),
            ))
        }),
    );
    let done = "SELECT EXISTS (SELECT FROM context.record_chunks)";
    index_until(env, model, app, done).await?;

    let indexed: Vec<Uuid> = sqlx::query_scalar("SELECT record_id FROM context.record_chunks")
        .fetch_all(db)
        .await?;
    assert_eq!(indexed, [next]);
    let (failed, unclaimed, in_a_day): (i64, bool, bool) = sqlx::query_as(
        "SELECT m.failed_passes, w.lease IS NULL,
                w.ready_at BETWEEN now() + interval '23 hours' AND now() + interval '1 day'
         FROM context.embedding_models m, context.embedding_work w WHERE w.record_id = $1",
    )
    .bind(refused)
    .fetch_one(db)
    .await?;
    assert_eq!((failed, unclaimed, in_a_day), (1, true, true));
    Ok(())
}

/// The model refuses a part in the second request of a step.
pub async fn refused_part(env: &StoreFixture) -> Result<()> {
    let db = &env.ephemeral_admin_pool;
    enroll_embeddings(db, env.alice_id.as_uuid()).await?;
    let model = registered_model(env).await?;
    // Ten parts. Only the ninth has the "#".
    let body = format!("{}#{}", "x".repeat(12_000), "x".repeat(1_999));
    let doc = env.add_document("Long", &body).await?;
    let sent = Arc::new(Mutex::new(Vec::new()));
    let requests = sent.clone();
    let app = Router::new().route(
        "/embeddings",
        post(move |Json(body): Json<Value>| async move {
            let texts = body["input"].as_array().cloned().unwrap_or_default();
            requests.lock().await.push(texts.len());
            if body["input"].to_string().contains('#') {
                return Err(StatusCode::BAD_REQUEST);
            }
            let data: Vec<_> = (0..texts.len())
                .map(|index| json!({"index": index, "embedding": [1, 0, 0]}))
                .collect();
            Ok(Json(json!({ "data": data })))
        }),
    );
    let done = "SELECT failed_passes > 0 FROM context.embedding_models";
    index_until(env, model, app, done).await?;

    assert_eq!(
        *sent.lock().await,
        [8, 2, 2, 1],
        "the first eight are not sent again, and the last request is the short test text"
    );
    let (saved, in_a_day): (i64, bool) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM context.record_chunks WHERE record_id = $1),
                ready_at BETWEEN now() + interval '23 hours' AND now() + interval '1 day'
         FROM context.embedding_work WHERE record_id = $1",
    )
    .bind(doc)
    .fetch_one(db)
    .await?;
    assert_eq!((saved, in_a_day), (8, true));
    Ok(())
}

async fn set_sensitive(db: &PgPool, pools: &DbPools, user: UserId, title: &str) -> Result<()> {
    let found: Option<(Uuid, i32)> = sqlx::query_as(
        "SELECT id, revision FROM context.records WHERE title = $1 AND NOT sensitive",
    )
    .bind(title)
    .fetch_optional(db)
    .await?;
    if let Some((id, revision)) = found {
        protect(pools, user, id, revision).await?;
    }
    Ok(())
}

// Hold the replacement's publication transaction open. A competing poll
// must skip its job until commit. Omit the deadline filter to test the lock alone.
async fn check_publication_lock(
    env: &StoreFixture,
    doc: Uuid,
    ticket: Uuid,
    model: &str,
) -> Result<()> {
    let mut tx = begin_role_tx(&env.ephemeral_admin_pool, "myctx_request", env.alice_id).await?;
    tx.execute(
        "SET LOCAL ROLE myctx_request; SET LOCAL myctx.actor='embedding-worker';
                SET LOCAL myctx.scopes='context:read,context:write'",
    )
    .await?;
    let locked: bool = sqlx::query_scalar("SELECT context.lock_embedding_claim($1,$2,$3)")
        .bind(ticket)
        .bind(doc)
        .bind(model)
        .fetch_one(&mut *tx)
        .await?;
    assert!(locked);
    let poll = || {
        sqlx::query_scalar::<_, Uuid>(
            "SELECT lease FROM context.embedding_work WHERE record_id=$1 FOR UPDATE SKIP LOCKED",
        )
        .bind(doc)
    };
    let db = &env.ephemeral_admin_pool;
    assert_eq!(poll().fetch_optional(db).await?, None);
    tx.commit().await?;
    assert_eq!(poll().fetch_one(db).await?, ticket);
    Ok(())
}
