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
use myctx_api_tests::with_configured_server;
use myctx_postgres_tests::{begin_role_tx, enroll_embeddings};
use myctx_test_support::fixtures::{TestServer, WebClient, json_str};
use serde_json::{Value, json};
use sqlx::{Executor as _, PgPool};
use tokio::net::TcpListener;
use uuid::Uuid;

#[path = "corpus.rs"]
pub mod corpus;
use corpus::{BLOCK, SELECTED, STRIDE};

const DIMENSIONS: usize = 1024;
const READ_SCOPES: &str = "context:read vault:read";

#[tokio::main(flavor = "current_thread")]
pub async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let mode = args.get(1).context("missing search mode")?;
    ensure!(
        matches!(mode.as_str(), "off" | "fallback" | "hybrid"),
        "invalid mode"
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let mut profiles = std::collections::BTreeMap::new();
    let mut model = None;
    if mode != "off" {
        let backend = encoder(calls.clone()).await?;
        model = Some(model_identity(&backend).0);
        profiles.insert("default".into(), backend);
    }
    with_configured_server(
        &format!("[embeddings]\nmode='{mode}'"),
        profiles,
        async |env| worker(env, model.as_deref(), &calls).await,
    )
    .await
}

async fn worker(env: &TestServer, model: Option<&str>, calls: &AtomicUsize) -> Result<()> {
    let pool = &env.ephemeral_admin_pool;
    let mode = env.config.embeddings.mode;
    if model.is_some() {
        enroll_embeddings(pool, env.alice_id.as_uuid()).await?;
        sqlx::query(
            "INSERT INTO context.embedding_users(user_id,include_files) VALUES ($1,true),($2,true)",
        )
        .bind(env.bob_id.as_uuid())
        .bind(env.kid_id.as_uuid())
        .execute(pool)
        .await?;
    }
    pool.execute("CREATE EXTENSION pg_stat_statements").await?;
    let mut input = io::stdin().lock().lines();
    let seed = input.next().context("missing seed command")??;
    let size: i32 = seed
        .strip_prefix("seed ")
        .context("expected seed")?
        .parse()?;
    ensure!(size > 0 && size % BLOCK == 0, "invalid fixture size");
    for block in 0..size / BLOCK {
        load_block(env, model, block).await?;
    }
    if model.is_some() {
        pool.execute("INSERT INTO context.embedding_circles(circle,include_files) VALUES ('expedition',true)").await?;
    }
    pool.execute("SELECT gin_clean_pending_list('context.idx_documents_search_tsv');
        ANALYZE context.documents,context.document_members,context.document_circles,context.title_terms,
        context.document_embeddings,context.target_embeddings,vault.files,vault.file_pages,vault.file_terms").await?;
    let alice = env.alice_web().await?;
    let full = env.mint_jwt_with_scopes("rauthy-sub-alice", READ_SCOPES)?;
    let shared = env.mint_jwt_with_scopes("rauthy-sub-bob", READ_SCOPES)?;
    let text = env.mint_jwt_with_scopes("rauthy-sub-kid", READ_SCOPES)?;
    let restricted = restricted_client(env, &alice).await?;
    let stats: Value = sqlx::query_scalar(include_str!("stats.sql"))
        .fetch_one(pool)
        .await?;
    let expected = corpus::expected_counts(size / BLOCK, model.is_some());
    ensure!(
        stats == expected,
        "unexpected fixture counts: {stats}, expected {expected}"
    );
    println!("{stats}");
    io::stdout().flush()?;
    for line in input {
        let line = line?;
        let (client, query) = line.split_once(' ').context("missing query")?;
        let token = match client {
            "console" => None,
            "mcp" => Some(&full),
            "selected" => Some(&restricted),
            "shared" => Some(&shared),
            "text" => Some(&text),
            _ => bail!("unknown search client"),
        };
        let before = counters(pool).await?;
        calls.store(0, Ordering::Relaxed);
        let start = Instant::now();
        let result = if let Some(jwt) = token {
            env.tool_ok(jwt, "search_documents", json!({"query":query}))
                .await?
        } else {
            alice
                .get_json(&format!(
                    "/api/content/documents?q={}&offset=0",
                    query.replace(' ', "+")
                ))
                .await?
        };
        let ms = start.elapsed().as_secs_f64() * 1000.0;
        let after = counters(pool).await?;
        ensure!(after.0 > before.0, "missing statement statistics");
        let semantic = mode == EmbeddingMode::Hybrid
            || (mode == EmbeddingMode::Fallback && query != "repo review");
        ensure!(
            calls.load(Ordering::Relaxed) == usize::from(semantic),
            "unexpected query encoder call count"
        );
        check_page(&result, client, query, semantic, size)
            .with_context(|| format!("checking {line} after {ms:.1} ms"))?;
        println!(
            "{}",
            json!({"ms":ms,"hits":after.0-before.0,"reads":after.1-before.1,"temp":after.2-before.2})
        );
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

fn check_page(result: &Value, client: &str, query: &str, semantic: bool, size: i32) -> Result<()> {
    let docs = result["documents"]
        .as_array()
        .context("missing documents")?;
    let limit = if client == "console" { 30 } else { 10 };
    let exact = match query {
        "lunarledger" => Some(corpus::DIRECT_FILE),
        "moonquartz" | "quasar" => Some(corpus::CIRCLE_PAGE),
        "cobaltfinch" => Some(corpus::PRIVATE_NOTE),
        _ => None,
    };
    let hits = if query == "xylophonicvoid"
        || (query == "cobaltfinch" && matches!(client, "selected" | "shared"))
    {
        0
    } else if exact.is_some() {
        1
    } else {
        limit + 1
    };
    ensure!(
        docs.len() == hits.min(limit) && result["has_more"] == (hits > limit),
        "unexpected page: {} results, more={}",
        docs.len(),
        result["has_more"]
    );
    let mut seen = HashSet::new();
    for doc in docs {
        let n = i32::try_from(Uuid::parse_str(json_str(doc, "id")?)?.as_u128())?;
        let slot = n % STRIDE;
        ensure!(
            n > 0
                && n / STRIDE < size / BLOCK
                && match client {
                    "text" => corpus::TEXT_OWNER.contains(&slot),
                    "selected" => (1..=SELECTED).contains(&n),
                    "shared" => corpus::CIRCLE.contains(&slot) || corpus::DIRECT.contains(&slot),
                    _ => corpus::OWNER.contains(&slot),
                },
            "inaccessible or archived document {n}"
        );
        ensure!(seen.insert(n), "duplicate document");
        ensure!(
            exact.is_none_or(|id| id == n),
            "wrong document for selective query"
        );
        if client == "console" {
            ensure!(
                doc["file_count"] == corpus::attachments(slot).0,
                "wrong file count for {n}"
            );
        }
        let evidence = &doc["matches"][0];
        match query {
            "lunarledger" => ensure!(evidence["filename"] == "lunarledger.pdf", "wrong filename"),
            "moonquartz" | "quasar" => ensure!(
                evidence["page"] == 1 && evidence["filename"].is_string(),
                "missing extracted page"
            ),
            _ => {}
        }
        if matches!(query, "nebula" | "quasar") || client == "text" {
            ensure!(doc["match_type"] == "semantic", "missing semantic match");
        }
    }
    // The fixture keeps both query terms out of filenames and extracted
    // pages. File evidence for this query must come from vector ranking.
    if query == "repo review" || semantic {
        let has_file = docs.iter().any(|d| d["matches"][0]["filename"].is_string());
        ensure!(
            has_file == (semantic && client != "text"),
            "unexpected file evidence for {client} {query}: {has_file}"
        );
    }
    if query == "repo review" && client != "text" {
        ensure!(
            docs.iter().any(|d| d["match_type"] == "fts"),
            "missing keyword evidence"
        );
    }
    Ok(())
}

async fn encoder(calls: Arc<AtomicUsize>) -> Result<EmbeddingBackend> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let backend = EmbeddingBackend::OpenAiCompatible {
        endpoint: format!("http://{}/embeddings", listener.local_addr()?).parse()?,
        trusted_local: true,
        model: "fixture".into(),
        dimensions: DIMENSIONS as _,
        token_file: None,
    };
    let app = Router::new().route(
        "/embeddings",
        post(move |Json(request): Json<Value>| async move {
            calls.fetch_add(1, Ordering::Relaxed);
            let mut vector = vec![0.0_f32; DIMENSIONS];
            let input = &request["input"];
            vector[usize::from(input == "quasar" || input[0] == "quasar")] = 1.0;
            Json(json!({"data":[{"index":0,"embedding":vector}]}))
        }),
    );
    tokio::spawn(axum::serve(listener, app).into_future());
    Ok(backend)
}

async fn load_block(env: &TestServer, model: Option<&str>, block: i32) -> Result<()> {
    let mut tx = begin_role_tx(
        &env.ephemeral_admin_pool,
        "myctx_vault",
        env.alice_id.as_uuid(),
    )
    .await?;
    sqlx::query(
        "SELECT set_config('bench.layout',$1,true),set_config('bench.reader',$2,true),
                set_config('bench.model',$3,true),set_config('bench.extractor',$4,true),
                set_config('bench.other',$5,true),set_config('bench.width',$6,true)",
    )
    .bind(corpus::layout(block).to_string())
    .bind(env.bob_id.as_uuid().to_string())
    .bind(model)
    .bind(FILE_EXTRACTOR_VERSION.to_string())
    .bind(env.kid_id.as_uuid().to_string())
    .bind(DIMENSIONS.to_string())
    .execute(&mut *tx)
    .await?;
    tx.execute(include_str!("fixture.sql")).await?;
    if model.is_some() {
        tx.execute(include_str!("vectors.sql")).await?;
    }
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
