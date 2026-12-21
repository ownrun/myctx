//! The coordinator alternates two long-lived processes. Each uses its own
//! revision's migrations, connection pools, permissions and search code.
use std::io::{self, BufRead, Write};
use std::process::Command;
use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use axum::{Json, Router, routing::post};
use myctx_core::config::{Config, EmbeddingBackend, EmbeddingMode, RuntimeSecrets};
use myctx_core::db::{DbPools, TxContext};
use myctx_core::types::FILE_EXTRACTOR_VERSION;
use myctx_core::validated::{EffectiveScopes, UserId};
use myctx_postgres_tests::{TestDatabase, begin_role_tx, enroll_embeddings, exclusive};
use myctx_store::documents::{
    DocumentListRow, DocumentSortOrder, SearchDocumentsQuery, query_search_documents,
};
use myctx_store::embeddings::model_identity;
use serde_json::json;
use sqlx::{Executor as _, PgPool};
use tokio::net::TcpListener;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--worker"] {
        exclusive(worker).await?;
    } else if args.iter().any(|arg| arg == "--bench") {
        let status = Command::new("python3")
            .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
            .arg("postgres/benchmarks/search.py")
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
    Ok(())
}

async fn worker(db: &TestDatabase) -> Result<()> {
    let proxy = db.prepare().await?;
    let id = db.create_user("bench_owner").await?;
    let owner = UserId::from_non_nil(id)?;
    enroll_embeddings(&db.admin, id).await?;
    db.admin
        .execute("CREATE EXTENSION pg_stat_statements")
        .await?;
    let pool = PgPool::connect(&proxy).await?;
    let (mut config, model) = encoder(proxy).await?;
    let pools = DbPools::from_pools(pool.clone(), pool.clone(), 30_000, 30_000);
    let mut size = 0;
    let mut selected = None;
    for line in io::stdin().lock().lines() {
        let line = line?;
        let (action, arg) = line
            .split_once(' ')
            .context("expected command and argument")?;
        if action == "seed" {
            let next: i32 = arg.parse()?;
            ensure!(next > size && next >= 16, "invalid fixture size");
            extend_fixture(db, owner, &model, size, next).await?;
            if size == 0 {
                selected = Some(restricted_agent(db, owner).await?);
            }
            size = next;
            println!("{}", json!({"size":size}));
        } else {
            let agent = match arg {
                "full" => None,
                "restricted" => Some(selected.clone().context("missing selection")?),
                _ => bail!("unknown caller"),
            };
            let scopes = EffectiveScopes::from_external_scope_str("context:read vault:read")?
                .with_agent(agent);
            let ctx = TxContext::read_only(owner, scopes, "benchmark".into(), 30_000);
            config.embeddings.mode = match action {
                "keyword" => EmbeddingMode::Off,
                "semantic" => EmbeddingMode::Fallback,
                "hybrid" => EmbeddingMode::Hybrid,
                _ => bail!("unknown mode"),
            };
            let text = if action == "semantic" {
                "nebula"
            } else {
                "repo review"
            };
            let query = SearchDocumentsQuery {
                query: Some(text.into()),
                space: None,
                tags: None,
                include_archived: false,
                sql_limit: 50,
                expiring: None,
                origin: None,
                source_prefix: None,
                sort: DocumentSortOrder::Relevance,
            };
            let before = counters(&db.admin).await?;
            let start = Instant::now();
            let hits = query_search_documents(&pools, &ctx, &config, query, 0..10).await?;
            let ms = start.elapsed().as_secs_f64() * 1000.0;
            let after = counters(&db.admin).await?;
            check_results(&hits, action, if arg == "full" { size } else { 16 })?;
            ensure!(after.0 > before.0, "missing statement statistics");
            println!(
                "{}",
                json!({"ms":ms,"hits":after.0-before.0,"reads":after.1-before.1,"temp":after.2-before.2})
            );
        }
        io::stdout().flush()?;
    }
    pool.close().await;
    Ok(())
}

async fn encoder(proxy: String) -> Result<(Config, String)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let backend = EmbeddingBackend::OpenAiCompatible {
        endpoint: format!("http://{}/embeddings", listener.local_addr()?).parse()?,
        trusted_local: true,
        model: "fixture".into(),
        dimensions: 768,
        token_file: None,
    };
    let (model, _) = model_identity(&backend);
    let mut secrets = RuntimeSecrets::empty_for_db_url(proxy);
    secrets.embedding_profiles.insert("default".into(), backend);
    let config = Config::from_toml_and_secrets(
        r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
display_name = "Fixture"
issuer = "https://id.example.com"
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
    let vector: Vec<f64> = (1..=768).map(|n| f64::from(n).sin()).collect();
    let reply = json!({"data":[{"index":0,"embedding":vector}]});
    let app = Router::new().route("/embeddings", post(move || async move { Json(reply) }));
    tokio::spawn(axum::serve(listener, app).into_future());
    Ok((config, model))
}

async fn extend_fixture(
    db: &TestDatabase,
    owner: UserId,
    model: &str,
    size: i32,
    next: i32,
) -> Result<()> {
    let mut tx = begin_role_tx(&db.admin, "myctx_vault", owner.as_uuid()).await?;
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
    tx.execute(include_str!(
        "../../../postgres/benchmarks/search_fixture.sql"
    ))
    .await?;
    tx.commit().await?;
    Ok(())
}

fn check_results(hits: &[DocumentListRow], action: &str, visible: i32) -> Result<()> {
    let expected = if action == "keyword" {
        visible.min(64) / 4
    } else {
        visible
    };
    ensure!(
        hits.len() == expected.min(50) as usize,
        "unexpected {action} hit count {}",
        hits.len()
    );
    for (i, hit) in hits.iter().enumerate() {
        let n: i32 = hit
            .title
            .strip_prefix("Project ")
            .context("title")?
            .parse()?;
        ensure!((1..=visible).contains(&n), "inaccessible document");
        if action == "keyword" || (action == "hybrid" && i == 0) {
            ensure!(n <= 64 && n % 4 == 0, "missing keyword match");
        }
        if action != "keyword" && i < 10 {
            ensure!(
                hit.matches
                    .as_ref()
                    .is_some_and(|m| m[0]["filename"] == "notes.pdf"),
                "missing semantic file"
            );
        }
    }
    Ok(())
}

async fn restricted_agent(db: &TestDatabase, owner: UserId) -> Result<String> {
    let mut tx = begin_role_tx(&db.admin, "myctx_vault", owner.as_uuid()).await?;
    tx.execute("SET LOCAL myctx.scopes='context:read'").await?;
    let agent: String = sqlx::query_scalar(
        r#"SELECT id FROM context.observe_agent(
        '{"client_id":"bench","issuer":"https://example.test","subject":"reader"}',
        extract(epoch FROM now())::bigint+3600)"#,
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.execute("SET LOCAL myctx.scopes='console:full'").await?;
    let ok: bool = sqlx::query_scalar(
        "SELECT vault.set_agent_access($1,0,true,true,
        ARRAY(SELECT lpad(to_hex(n),32,'0')::uuid FROM generate_series(1,16) n),'{}')",
    )
    .bind(&agent)
    .fetch_one(&mut *tx)
    .await?;
    ensure!(ok, "agent selection failed");
    tx.commit().await?;
    Ok(agent)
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
