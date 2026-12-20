//! Run the real extraction, indexing and ranking paths. Only the encoder is
//! synthetic. Disjoint vocabulary makes a lexical fallback fail the test.
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use axum::{Json, Router, routing::post};
use http::StatusCode;
use myctx::config::EmbeddingBackend;
use myctx::pdf::Extractor;
use myctx::store::embeddings::run_indexer;
use myctx_blobs::LocalFsBlobStore;
use serde_json::{Value, json};
use sqlx::Executor as _;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, watch};
use uuid::Uuid;

use super::harness::{E2eEnv, json_str, run_configured_test};

fn vector(text: &str) -> [i32; 4] {
    match text.trim() {
        "boarding pass" | "airfare" => [1, 0, 0, 0],
        "purchase receipt" | "expenses" => [0, 1, 0, 0],
        "door_code" | "combination" => [0, 0, 1, 0],
        _ => [0, 0, 0, 1],
    }
}

pub async fn run() -> Result<()> {
    if std::env::var("MYCTX_TEST_PGVECTOR").as_deref() != Ok("1") {
        eprintln!(
            "SKIPPED e2e_semantic_search: set MYCTX_TEST_PGVECTOR=1 with pgvector installed."
        );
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
    let inputs = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = inputs.clone();
    let app = Router::new().route(
        "/embeddings",
        post(move |Json(body): Json<Value>| {
            let seen = seen.clone();
            async move {
                let texts: Vec<String> = serde_json::from_value(body["input"].clone())
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                let data: Vec<_> = texts
                    .iter()
                    .enumerate()
                    .map(|(index, text)| json!({"index":index,"embedding":vector(text)}))
                    .collect();
                seen.lock().await.extend(texts);
                Ok::<_, StatusCode>(Json(json!({"data":data})))
            }
        }),
    );
    let test = run_configured_test(
        "e2e_semantic_search",
        "[embeddings]\nmode='fallback'",
        Some(backend),
        async |env| exercise(env, &inputs).await,
    );
    tokio::select! {
        result = test => result,
        result = axum::serve(listener,app).into_future() => {
            result?;
            bail!("fixture encoder stopped")
        }
    }
}

async fn exercise(env: &E2eEnv, inputs: &Mutex<Vec<String>>) -> Result<()> {
    env.ephemeral_admin_pool
        .execute("CREATE EXTENSION vector")
        .await?;
    sqlx::query("INSERT INTO context.embedding_users(user_id,include_files) VALUES ($1,true)")
        .bind(env.alice_id.as_uuid())
        .execute(&env.ephemeral_admin_pool)
        .await?;
    let mut tx = env.begin_vault_tx(env.alice_id).await?;
    let doc: Uuid = sqlx::query_scalar(
        "INSERT INTO context.items(space,title) VALUES(context.acting_user(),'Records') RETURNING id")
        .fetch_one(&mut *tx).await?;
    sqlx::query(
        "INSERT INTO vault.secrets(item_id,data) VALUES ($1,'{\"door_code\":\"value-sentinel\"}')",
    )
    .bind(doc)
    .execute(&mut *tx)
    .await?;
    let protected: Uuid = sqlx::query_scalar(
        "INSERT INTO vault.files(item_id,filename,mime_type,data,is_secret)
         VALUES($1,'private.txt','text/plain','boarding pass',true) RETURNING id",
    )
    .bind(doc)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO vault.files(item_id,filename,mime_type,data)
                 VALUES($1,'public.txt','text/plain','purchase receipt')",
    )
    .bind(doc)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    // Let extraction finish first. Otherwise a fast indexer can idle for
    // a full polling interval between the filename and its extracted text.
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

    // Both configurations use the same endpoint. Loopback alone must not
    // opt the service into encoding protected inputs.
    let trusted = env
        .config
        .secrets
        .embedding_backend
        .clone()
        .context("encoder")?;
    let mut ordinary = trusted.clone();
    if let EmbeddingBackend::OpenAiCompatible { trusted_local, .. } = &mut ordinary {
        *trusted_local = false;
    }
    let index = |backend| run_indexer(Some(backend), true, env.pools.clone(), stop.clone());
    let targets = "SELECT count(*) FROM context.target_embeddings";
    run_until(env, index(ordinary), targets, 2).await?;
    assert_eq!(
        take_inputs(inputs).await,
        ["Records", "public.txt", "purchase receipt"]
    );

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
    let search = |query: &str| env.tool_ok(&jwt, "search_items", json!({"query":query}));
    let literal = search("receipt").await?;
    assert_eq!(literal["items"][0]["matches"][0]["filename"], "public.txt");
    assert!(
        inputs.lock().await.is_empty(),
        "fallback mode encoded a keyword hit"
    );
    let filtered = env
        .tool_ok(
            &jwt,
            "search_items",
            json!({"query":"expenses","tags":["unrelated"]}),
        )
        .await?;
    assert_eq!(filtered["items"], json!([]));
    assert!(inputs.lock().await.is_empty(), "nothing in scope to rank");
    let ordinary = search("expenses").await?;
    assert_eq!(ordinary["items"][0]["match_type"], "semantic");
    assert_eq!(ordinary["items"][0]["matches"][0]["filename"], "public.txt");
    let limited_result = env
        .tool_ok(&limited, "search_items", json!({"query":"expenses"}))
        .await?;
    assert_eq!(limited_result["items"], json!([]));
    let field = search("combination").await?;
    assert_eq!(field["items"][0]["matches"][0]["key"], "door_code");
    assert!(!field.to_string().contains("value-sentinel"));

    let console = alice.get_json("/api/content/items?q=airfare").await?;
    let hit = &console["items"][0]["matches"][0];
    assert_eq!(hit["file_id"], protected.to_string());
    assert_eq!(hit["kind"], "secret_file");
    assert!(hit.get("excerpt").is_none());
    assert_eq!(search("airfare").await?["items"], json!([]));
    let pending = env
        .tool_ok(&jwt, "get_secret", json!({"id":doc,"file_id":protected}))
        .await?;
    alice.decide_secret(&pending, "always").await?;
    let approved = search("airfare").await?;
    assert_eq!(&approved["items"][0]["matches"][0], hit);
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
    assert_eq!(search("airfare").await?["items"], json!([]));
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
    env: &E2eEnv,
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
