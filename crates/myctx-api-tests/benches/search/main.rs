//! Time authenticated searches, lists and a save over loopback HTTP. fixture.sql owns the data.
//! This file only lists requests and the hits that prove each took its path.
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Context, Result};
use axum::{Json, Router, routing::post};
use clap::Parser;
use http::StatusCode;
use myctx_api_tests::with_configured_server;
use myctx_embeddings::{EmbeddingDimensions, EmbeddingProvider, Endpoint, ModelName};
use myctx_test_database::{begin_role_tx, enroll_embeddings};
use myctx_test_server::fixtures::{TestServer, WebClient, json_str};
use myctx_types::{FILE_EXTRACTOR_VERSION, RecordUuid};
use serde_json::{Value, json};
use sqlx::{Executor as _, PgPool};
use tokio::net::TcpListener;
use uuid::Uuid;

use self::Client::*;

const SCOPES: &str = "context:read vault:read";

#[derive(Clone, Copy, Debug)]
enum Client {
    /// A Console page. The query is the end of its URL, where FIRST is the ID of the first document.
    Console,
    Mcp,
    /// The owner's MCP client, limited to 16 documents and their files.
    Selected,
    /// Another user with circle and direct grants.
    Shared,
    /// Save a long note, which also updates the search indexes.
    Save,
}

/// Client, query, hits on the first page and the best hit's match type.
type Case = (Client, &'static str, usize, &'static str);

const MODES: &[(&str, &[Case])] = &[
    (
        "off",
        &[
            (
                Console,
                "records?kind=document&query=repo+review",
                30,
                "fts",
            ),
            (Mcp, "repo review", 10, "fts"),
            (Selected, "repo review", 6, "fts"),
            (Console, "records?kind=file&query=log", 15, "page"),
            (Console, "records?kind=file&query=safe", 30, "title+fts"),
            (Console, "records?kind=document", 30, ""),
            (Console, "records", 30, ""),
            (Console, "records/FIRST/relations", 12, ""),
            (Console, "records?kind=file&query=moonquartz", 1, "page"),
            (Console, "overview", 7, ""),
            (Shared, "moonquartz", 1, "page"),
            (Mcp, "xylophonicvoid", 0, ""),
            (Save, "Long note", 0, ""),
        ],
    ),
    (
        "fallback",
        &[
            (Mcp, "nebula", 10, "semantic"),
            (Mcp, "quasar", 3, "semantic"),
        ],
    ),
    (
        "hybrid",
        &[
            (
                Console,
                "records?kind=document&query=repo+review",
                30,
                "fts",
            ),
            (Mcp, "repo review", 10, "fts"),
        ],
    ),
];

#[derive(Parser)]
struct Args {
    /// Number of synthetic documents. The first 400 hold the fixed targets.
    #[arg(long, default_value_t = 2000, value_parser = clap::value_parser!(i32).range(400..))]
    docs: i32,
    /// Measured requests per case.
    #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..))]
    samples: u32,
    /// Write the results as JSON.
    #[arg(long)]
    save: Option<PathBuf>,
    /// Compare with results saved by another run.
    #[arg(long)]
    baseline: Option<PathBuf>,
    #[arg(long, hide = true)]
    bench: bool,
}

/// Median milliseconds, shared blocks and temporary blocks per request.
type Results = BTreeMap<String, [f64; 3]>;

// Time varies by up to 28% between runs of the same code on CI, so it only warns.
const fn slower(old: [f64; 3], new: [f64; 3]) -> bool {
    new[0] - old[0] > 5.0 && new[0] > old[0] * 1.25
}
// Blocks of the same code have differed by up to 8%. Without an index they went up by 11% to 34%.
const fn reads_more(old: [f64; 3], new: [f64; 3]) -> bool {
    new[1] > old[1] * 1.1
}
const _: () = assert!(
    slower([100.0, 100.0, 0.0], [126.0, 100.0, 0.0])
        && !slower([100.0, 100.0, 0.0], [124.0, 100.0, 0.0])
        && !slower([10.0, 100.0, 0.0], [15.0, 100.0, 0.0])
        && reads_more([100.0, 100.0, 0.0], [100.0, 111.0, 0.0])
        && !reads_more([100.0, 100.0, 0.0], [200.0, 109.0, 0.0])
);

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    // Cargo also runs this binary under test --all-targets.
    if !std::env::args().any(|arg| arg == "--bench") {
        return Ok(());
    }
    let args = Args::parse();
    // Plain lines let GitHub read ::warning:: commands. Stdout is only for the
    // report, and server logs stay off so they cannot affect the timings.
    tracing_subscriber::fmt()
        .with_env_filter("off,search=info")
        .with_writer(std::io::stderr)
        .without_time()
        .with_level(false)
        .with_target(false)
        .with_ansi(false)
        .init();
    let baseline: Results = match &args.baseline {
        Some(path) => serde_json::from_slice(&fs::read(path)?)?,
        None => Results::new(),
    };
    let provider = encoder().await?;
    let model = provider.model_key()?;
    let mut results = Results::new();
    for &(mode, cases) in MODES {
        with_configured_server(
            &format!("[embeddings]\nmode='{mode}'"),
            [("default".parse()?, provider.clone())].into(),
            async |env| {
                load(env, &model, args.docs).await?;
                for case in cases {
                    let name = format!("{mode} / {:?} / {}", case.0, case.1);
                    tracing::info!("Measuring {name}");
                    let row = measure(env, mode, case, args.samples)
                        .await
                        .with_context(|| name.clone())?;
                    results.insert(name, row);
                }
                Ok(())
            },
        )
        .await?;
    }
    if let Some(path) = &args.save {
        fs::write(path, serde_json::to_vec(&results)?)?;
    }
    report(&baseline, &results, &args);
    let worse: Vec<_> = results
        .iter()
        .filter(|(name, new)| {
            baseline
                .get(*name)
                .is_some_and(|old| reads_more(*old, **new))
        })
        .map(|(name, _)| name.as_str())
        .collect();
    anyhow::ensure!(
        worse.is_empty(),
        "these requests read over 10% more blocks than before: {}",
        worse.join(", ")
    );
    Ok(())
}

fn report(baseline: &Results, results: &Results, args: &Args) {
    println!(
        "## Search performance\n\n{} documents, {} requests per case. Paired values are baseline / current.\n",
        args.docs, args.samples
    );
    println!("| Case | Median ms | Blocks | Temp blocks |\n|---|---:|---:|---:|");
    results.iter().for_each(|(name, new)| {
        let Some(old) = baseline.get(name) else {
            println!("| {name} | {:.1} | {:.0} | {:.0} |", new[0], new[1], new[2]);
            return;
        };
        println!(
            "| {name} | {:.1} / {:.1} ({:+.1}%) | {:.0} / {:.0} | {:.0} / {:.0} |",
            old[0],
            new[0],
            100.0 * (new[0] / old[0] - 1.0),
            old[1],
            new[1],
            old[2],
            new[2]
        );
        if slower(*old, *new) {
            tracing::warn!(
                "::warning::Search {name} went from {:.1} to {:.1} ms",
                old[0],
                new[0]
            );
        }
    });
}

async fn load(env: &TestServer, model: &str, docs: i32) -> Result<()> {
    let pool = &env.ephemeral_admin_pool;
    enroll_embeddings(pool, env.alice_id.as_uuid()).await?;
    let mut tx = begin_role_tx(pool, "myctx_request", env.alice_id.as_uuid()).await?;
    sqlx::query(
        "SELECT set_config('bench.docs',$1,true),set_config('bench.reader',$2,true),
                set_config('bench.other',$3,true),set_config('bench.model',$4,true),
                set_config('bench.extractor',$5,true),set_config('bench.sealed',encode($6,'hex'),true)",
    )
    .bind(docs.to_string())
    .bind(env.bob_id.as_uuid().to_string())
    .bind(env.kid_id.as_uuid().to_string())
    .bind(model)
    .bind(FILE_EXTRACTOR_VERSION.to_string())
    .bind(env.keys.seal_text(RecordUuid::now_v7(), &"Survey".parse()?)?.into_inner())
    .execute(&mut *tx)
    .await?;
    tx.execute("RESET ROLE").await?;
    tx.execute(include_str!("fixture.sql")).await?;
    tx.commit().await?;
    pool.execute("CREATE EXTENSION pg_stat_statements").await?;
    pool.execute("VACUUM (ANALYZE)").await?;
    Ok(())
}

async fn measure(env: &TestServer, mode: &str, case: &Case, samples: u32) -> Result<[f64; 3]> {
    let &(client, query, hits, kind) = case;
    let web = env.alice_web().await?;
    let first: Uuid =
        sqlx::query_scalar("SELECT id FROM context.records WHERE title='Field journal 1'")
            .fetch_one(&env.ephemeral_admin_pool)
            .await?;
    let path = format!(
        "/api/content/{}",
        query.replace("FIRST", &first.to_string())
    );
    let token = match client {
        Console => None,
        Mcp => Some(env.mint_jwt_with_scopes("rauthy-sub-alice", SCOPES)?),
        Selected => Some(selected_client(env, &web).await?),
        Shared => Some(env.mint_jwt_with_scopes("rauthy-sub-bob", SCOPES)?),
        Save => Some(env.mint_jwt_with_scopes("rauthy-sub-alice", "context:read context:write")?),
    };
    // Every save needs a new body, or there is nothing to index.
    let mut edition = 0;
    let mut request = async || match &token {
        Some(jwt) if matches!(client, Save) => {
            edition += 1;
            let body = format!(
                "Edition {edition}. {}",
                "The team tested a change. ".repeat(700)
            );
            env.tool_ok(
                jwt,
                "save_record",
                json!({"title":query,"external_key":"bench","text":body,"reason":"benchmark"}),
            )
            .await
        }
        Some(jwt) => env.search_records(jwt, json!({"query":query})).await,
        None => web.get_json(&path).await,
    };
    for _ in 0..3 {
        let page = request().await?;
        let docs = ["records", "related", "tags"]
            .iter()
            .find_map(|list| page[list].as_array())
            .map_or(&[][..], Vec::as_slice);
        let best = docs
            .first()
            .map_or("", |d| d["match_type"].as_str().unwrap_or_default());
        anyhow::ensure!(
            docs.len() == hits && best == kind,
            "expected {hits} hits led by {kind:?}, got {} led by {best:?}",
            docs.len()
        );
        // Files never contain the hybrid query's terms. Without this, a failed
        // semantic branch would fall back to keywords and look like a speedup.
        anyhow::ensure!(
            mode != "hybrid" || docs.iter().any(|d| d["match_type"] == "semantic"),
            "no semantic match"
        );
    }
    let mut before = blocks(&env.ephemeral_admin_pool).await?;
    let mut costs = [Vec::new(), Vec::new(), Vec::new()];
    for _ in 0..samples {
        let start = Instant::now();
        request().await?;
        costs[0].push(start.elapsed().as_secs_f64() * 1000.0);
        let after = blocks(&env.ephemeral_admin_pool).await?;
        costs[1].push(after.0 - before.0);
        costs[2].push(after.1 - before.1);
        before = after;
    }
    Ok(costs.map(|mut cost| {
        cost.sort_by(f64::total_cmp);
        cost[cost.len() / 2]
    }))
}

// Top-level statements include function work. Skip this administrator's own.
async fn blocks(pool: &PgPool) -> Result<(f64, f64)> {
    Ok(sqlx::query_as(
        "SELECT coalesce(sum(shared_blks_hit+shared_blks_read),0)::float8,
                coalesce(sum(temp_blks_written),0)::float8
         FROM pg_stat_statements WHERE toplevel AND userid<>current_user::regrole::oid
         AND dbid=(SELECT oid FROM pg_database WHERE datname=current_database())",
    )
    .fetch_one(pool)
    .await?)
}

// The first request registers the client. The Console then restricts it.
async fn selected_client(env: &TestServer, web: &WebClient<'_>) -> Result<String> {
    let jwt = env.rauthy.sign_client_token(
        &env.url("/mcp"),
        "rauthy-sub-alice",
        SCOPES,
        "bench-selected",
    )?;
    env.search_records(&jwt, json!({"query":"survey"})).await?;
    let agents = web.get_json("/api/agents").await?;
    let agent = agents
        .as_array()
        .and_then(|rows| rows.iter().find(|a| a["client"] == "bench-selected"))
        .context("missing MCP client")?;
    let records: Vec<Uuid> = sqlx::query_scalar(
        "WITH documents AS (SELECT id FROM context.records WHERE title LIKE 'Field%' ORDER BY id LIMIT 16)
         SELECT id FROM documents
         UNION ALL SELECT to_id FROM context.record_links JOIN documents ON from_id = id",
    )
    .fetch_all(&env.ephemeral_admin_pool)
    .await?;
    web.put_status(
        &format!("/api/agents/{}", json_str(agent, "id")?),
        json!({"revision":agent["revision"],"selected":true,"level":"read",
               "records":records,"circles":[]}),
        StatusCode::OK,
    )
    .await?;
    Ok(jwt)
}

async fn encoder() -> Result<EmbeddingProvider> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let provider = EmbeddingProvider::OpenAiCompatible {
        endpoint: Endpoint::trusted_local(
            format!("http://{}/embeddings", listener.local_addr()?).parse()?,
        )?,
        model: ModelName::try_new("fixture")?,
        dimensions: EmbeddingDimensions::try_new(1024)?,
        token: None,
    };
    let app = Router::new().route(
        "/embeddings",
        post(async |Json(body): Json<Value>| {
            let mut vector = vec![0.0_f32; 1024];
            vector[usize::from(body["input"][0] == "quasar")] = 1.0;
            Json(json!({"data":[{"index":0,"embedding":vector}]}))
        }),
    );
    tokio::spawn(axum::serve(listener, app).into_future());
    Ok(provider)
}
