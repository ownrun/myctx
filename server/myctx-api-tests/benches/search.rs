//! Authenticated search over loopback HTTP. The coordinator builds this same
//! benchmark and synthetic dataset against each revision's application.
use std::collections::HashSet;
use std::io::{self, BufRead, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use axum::{Json, Router, routing::post};
use http::StatusCode;
use myctx::config::{EmbeddingBackend, EmbeddingMode};
use myctx::store::embeddings::model_identity;
use myctx::types::FILE_EXTRACTOR_VERSION;
use myctx::validated::UserId;
use myctx_api_tests::with_configured_server;
use myctx_postgres_tests::{begin_role_tx, enroll_embeddings};
use myctx_test_support::fixtures::{TestServer, WebClient, json_str};
use serde_json::{Value, json};
use sqlx::{Executor as _, PgPool};
use tokio::net::TcpListener;
use uuid::Uuid;

const SELECTED: i32 = 16;
const READ_SCOPES: &str = "context:read vault:read";

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    // Cargo also invokes harness-free binaries under test --all-targets.
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.first().is_none_or(|arg| arg != "--worker") {
        if args.iter().any(|arg| arg == "--bench") {
            eprintln!("Run python3 .github/ci/search_benchmarks.py from the repository root.");
        }
        return Ok(());
    }
    let mode = args.get(1).context("missing search mode")?;
    ensure!(
        matches!(mode.as_str(), "off" | "fallback" | "hybrid"),
        "invalid mode"
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let backend = encoder(calls.clone()).await?;
    let (model, _) = model_identity(&backend);
    with_configured_server(
        &format!("[embeddings]\nmode='{mode}'"),
        [("default".into(), backend)].into(),
        async |env| worker(env, &model, &calls).await,
    )
    .await
}

async fn worker(env: &TestServer, model: &str, calls: &AtomicUsize) -> Result<()> {
    let pool = &env.ephemeral_admin_pool;
    let mode = env.config.embeddings.mode;
    let query = if mode == EmbeddingMode::Fallback {
        "nebula"
    } else {
        "repo review"
    };
    let console_path = format!(
        "/api/content/documents?q={}&offset=0",
        query.replace(' ', "+")
    );
    enroll_embeddings(pool, env.alice_id.as_uuid()).await?;
    pool.execute("CREATE EXTENSION pg_stat_statements").await?;
    // Create the selected documents before restricting the second MCP client.
    extend_fixture(pool, env.alice_id, model, 0, SELECTED).await?;
    let alice = env.alice_web().await?;
    let full = env.mint_jwt_with_scopes("rauthy-sub-alice", READ_SCOPES)?;
    let restricted = restricted_client(env, &alice).await?;
    let mut size = SELECTED;
    for line in io::stdin().lock().lines() {
        let line = line?;
        if let Some(arg) = line.strip_prefix("seed ") {
            let next = arg.parse()?;
            ensure!(next > size, "invalid fixture size");
            extend_fixture(pool, env.alice_id, model, size, next).await?;
            size = next;
            println!("{}", json!({"size": size}));
        } else {
            let before = counters(pool).await?;
            calls.store(0, Ordering::Relaxed);
            let start = Instant::now();
            let result = match line.as_str() {
                "console" => alice.get_json(&console_path).await?,
                "mcp" | "mcp-restricted" => {
                    let token = if line == "mcp" { &full } else { &restricted };
                    env.tool_ok(token, "search_documents", json!({"query": query}))
                        .await?
                }
                _ => bail!("unknown search case"),
            };
            let ms = start.elapsed().as_secs_f64() * 1000.0;
            let after = counters(pool).await?;
            ensure!(after.0 > before.0, "missing statement statistics");
            ensure!(
                calls.load(Ordering::Relaxed) == usize::from(mode != EmbeddingMode::Off),
                "unexpected query encoder call count"
            );
            let visible = if line == "mcp-restricted" {
                SELECTED
            } else {
                size
            };
            check_page(&result, line == "console", mode, visible)?;
            println!(
                "{}",
                json!({"ms":ms,"hits":after.0-before.0,"reads":after.1-before.1,"temp":after.2-before.2})
            );
        }
        io::stdout().flush()?;
    }
    Ok(())
}

// Let the real MCP auth path register the client, then restrict it via the Console.
async fn restricted_client(env: &TestServer, alice: &WebClient<'_>) -> Result<String> {
    let jwt = env.rauthy.sign_client_token(
        &env.url("/mcp"),
        "rauthy-sub-alice",
        READ_SCOPES,
        "bench-selected",
    )?;
    env.tool_ok(&jwt, "search_documents", json!({"query":"repo review"}))
        .await?;
    let agents = alice.get_json("/api/agents").await?;
    let agent = agents
        .as_array()
        .context("agent directory")?
        .iter()
        .find(|item| item["client"] == "bench-selected")
        .context("missing MCP client")?;
    let path = format!("/api/agents/{}", json_str(agent, "id")?);
    let documents: Vec<_> = (1..=SELECTED).map(|n| Uuid::from_u128(n as u128)).collect();
    alice
        .put_status(
            &path,
            json!({
                "revision": agent["revision"], "selected": true, "files": true,
                "documents": documents, "circles": [],
            }),
            StatusCode::OK,
        )
        .await?;
    Ok(jwt)
}

fn check_page(result: &Value, console: bool, mode: EmbeddingMode, visible: i32) -> Result<()> {
    let documents = result["documents"]
        .as_array()
        .context("missing documents")?;
    let limit = if console { 30 } else { 10 };
    // Only every fourth document among the first 64 contains the literal query.
    let hits = if mode == EmbeddingMode::Off {
        visible.min(64) / 4
    } else {
        visible
    };
    ensure!(
        documents.len() == hits.min(limit) as usize && result["has_more"] == (hits > limit),
        "unexpected page"
    );
    let mut seen = HashSet::new();
    for (index, document) in documents.iter().enumerate() {
        let id = Uuid::parse_str(json_str(document, "id")?)?.as_u128();
        ensure!((1..=visible as u128).contains(&id), "inaccessible document");
        ensure!(seen.insert(id), "duplicate document");
        if console {
            ensure!(document["file_count"] == 1, "missing Console file count");
        }
        if mode == EmbeddingMode::Off || (mode == EmbeddingMode::Hybrid && index == 0) {
            ensure!(
                id <= 64 && id % 4 == 0 && document["match_type"] == "fts",
                "missing keyword evidence"
            );
        }
        if mode == EmbeddingMode::Fallback {
            ensure!(
                document["match_type"] == "semantic",
                "expected semantic fallback"
            );
        }
        if mode != EmbeddingMode::Off {
            ensure!(
                document["matches"][0]["filename"] == "notes.pdf",
                "missing semantic file"
            );
        }
    }
    Ok(())
}

async fn encoder(calls: Arc<AtomicUsize>) -> Result<EmbeddingBackend> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let backend = EmbeddingBackend::OpenAiCompatible {
        endpoint: format!("http://{}/embeddings", listener.local_addr()?).parse()?,
        trusted_local: true,
        model: "fixture".into(),
        dimensions: 768,
        token_file: None,
    };
    let vector: Vec<f64> = (1..=768).map(|n| f64::from(n).sin()).collect();
    let reply = json!({"data":[{"index":0,"embedding":vector}]});
    let app = Router::new().route(
        "/embeddings",
        post(move || async move {
            calls.fetch_add(1, Ordering::Relaxed);
            Json(reply)
        }),
    );
    tokio::spawn(axum::serve(listener, app).into_future());
    Ok(backend)
}

async fn extend_fixture(
    pool: &PgPool,
    owner: UserId,
    model: &str,
    size: i32,
    next: i32,
) -> Result<()> {
    let mut tx = begin_role_tx(pool, "myctx_vault", owner.as_uuid()).await?;
    sqlx::query(
        "SELECT set_config('bench.first',$1,true),set_config('bench.last',$2,true),
                set_config('bench.model',$3,true),set_config('bench.extractor',$4,true)",
    )
    .bind((size + 1).to_string())
    .bind(next.to_string())
    .bind(model)
    .bind(FILE_EXTRACTOR_VERSION.to_string())
    .execute(&mut *tx)
    .await?;
    tx.execute(include_str!("search_fixture.sql")).await?;
    tx.commit().await?;
    Ok(())
}

// Top-level statements include function work. Exclude the admin connection
// used for fixture setup and collecting statistics.
async fn counters(pool: &PgPool) -> Result<(i64, i64, i64)> {
    Ok(sqlx::query_as(
        "SELECT coalesce(sum(shared_blks_hit),0)::bigint,
        coalesce(sum(shared_blks_read),0)::bigint,coalesce(sum(temp_blks_written),0)::bigint
        FROM pg_stat_statements WHERE toplevel AND dbid=(SELECT oid FROM pg_database
        WHERE datname=current_database()) AND userid<>current_user::regrole::oid",
    )
    .fetch_one(pool)
    .await?)
}
