//! Common driver and synthetic workload for the store and API benchmark targets.
use std::io::{self, BufRead, Write};
use std::process::Command;

use anyhow::{Context, Result, ensure};
use axum::{Json, Router, routing::post};
use myctx_postgres_tests::{begin_role_tx, enroll_embeddings};
use serde_json::json;
use sqlx::{Executor as _, PgPool};
use tokio::net::TcpListener;

use super::{EmbeddingBackend, FILE_EXTRACTOR_VERSION, UserId};

pub const SELECTED: i32 = 16;

// Cargo also executes harness-free binaries under test --all-targets.
// Only start the coordinator for an explicit benchmark invocation.
pub fn is_worker() -> Result<bool> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--worker"] {
        return Ok(true);
    } else if args.iter().any(|arg| arg == "--bench") {
        let status = Command::new("python3")
            .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
            .arg("postgres/benchmarks/search.py")
            .arg(env!("CARGO_PKG_NAME"))
            .arg(std::env::current_exe()?)
            .arg(if cfg!(debug_assertions) {
                "dev"
            } else {
                "bench"
            })
            .args(args.iter().filter(|arg| *arg != "--bench"))
            .status()?;
        ensure!(status.success(), "search benchmark failed");
    }
    Ok(false)
}

pub async fn encoder() -> Result<EmbeddingBackend> {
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
    let app = Router::new().route("/embeddings", post(move || async move { Json(reply) }));
    tokio::spawn(axum::serve(listener, app).into_future());
    Ok(backend)
}

// Create the documents needed for the agent selection before installing its grants.
pub async fn prepare(pool: &PgPool, owner: UserId, model: &str) -> Result<()> {
    enroll_embeddings(pool, owner.as_uuid()).await?;
    pool.execute("CREATE EXTENSION pg_stat_statements").await?;
    extend_fixture(pool, owner, model, 0, SELECTED).await
}

pub async fn drive(
    pool: &PgPool,
    owner: UserId,
    model: &str,
    mut measure: impl AsyncFnMut(&str, &str, i32) -> Result<f64>,
) -> Result<()> {
    let mut size = SELECTED;
    for line in io::stdin().lock().lines() {
        let line = line?;
        let (action, arg) = line
            .split_once(' ')
            .context("expected command and argument")?;
        if action == "seed" {
            let next = arg.parse()?;
            ensure!(next > size, "invalid fixture size");
            extend_fixture(pool, owner, model, size, next).await?;
            size = next;
            println!("{}", json!({"size":size}));
        } else {
            let before = counters(pool).await?;
            let ms = measure(action, arg, size).await?;
            let after = counters(pool).await?;
            ensure!(after.0 > before.0, "missing statement statistics");
            println!(
                "{}",
                json!({"ms":ms,"hits":after.0-before.0,"reads":after.1-before.1,"temp":after.2-before.2})
            );
        }
        io::stdout().flush()?;
    }
    Ok(())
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
