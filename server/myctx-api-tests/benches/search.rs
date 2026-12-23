//! Measure authenticated, default-page hybrid searches over loopback HTTP.
#[path = "../../../postgres/benchmarks/search_support.rs"]
mod support;

use std::collections::HashSet;
use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use http::StatusCode;
use myctx::config::EmbeddingBackend;
use myctx::store::embeddings::model_identity;
use myctx::types::FILE_EXTRACTOR_VERSION;
use myctx::validated::UserId;
use myctx_api_tests::with_configured_server;
use myctx_test_support::fixtures::{TestServer, WebClient, json_str};
use serde_json::{Value, json};
use uuid::Uuid;

const READ_SCOPES: &str = "context:read vault:read";

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    if support::is_worker()? {
        let backend = support::encoder().await?;
        let (model, _) = model_identity(&backend);
        with_configured_server(
            "[embeddings]\nmode='hybrid'",
            [("default".into(), backend)].into(),
            async |env| worker(env, &model).await,
        )
        .await?;
    }
    Ok(())
}

async fn worker(env: &TestServer, model: &str) -> Result<()> {
    let pool = &env.ephemeral_admin_pool;
    support::prepare(pool, env.alice_id, model).await?;
    let alice = env.alice_web().await?;
    let full = env.mint_jwt_with_scopes("rauthy-sub-alice", READ_SCOPES)?;
    let restricted = restricted_client(env, &alice).await?;
    support::drive(pool, env.alice_id, model, async |surface, caller, size| {
        let start = Instant::now();
        let result = match (surface, caller) {
            ("console", "full") => {
                alice
                    .get_json("/api/content/documents?q=repo+review&offset=0")
                    .await?
            }
            ("mcp", "full" | "restricted") => {
                let token = if caller == "full" { &full } else { &restricted };
                env.tool_ok(token, "search_documents", json!({"query":"repo review"}))
                    .await?
            }
            _ => bail!("unknown API search case"),
        };
        let ms = start.elapsed().as_secs_f64() * 1000.0;
        let visible = if caller == "full" {
            size
        } else {
            support::SELECTED
        };
        check_page(&result, surface, visible)?;
        Ok(ms)
    })
    .await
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
    let documents: Vec<_> = (1..=support::SELECTED)
        .map(|n| Uuid::from_u128(n as u128))
        .collect();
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

fn check_page(result: &Value, surface: &str, visible: i32) -> Result<()> {
    let documents = result["documents"]
        .as_array()
        .context("missing documents")?;
    let limit = if surface == "console" { 30 } else { 10 };
    ensure!(
        documents.len() == limit && result["has_more"] == true,
        "unexpected {surface} page"
    );
    let mut seen = HashSet::new();
    for (index, document) in documents.iter().enumerate() {
        let id = Uuid::parse_str(json_str(document, "id")?)?.as_u128();
        ensure!((1..=visible as u128).contains(&id), "inaccessible document");
        ensure!(seen.insert(id), "duplicate document");
        if surface == "console" {
            ensure!(document["file_count"] == 1, "missing Console file count");
        }
        if index == 0 {
            ensure!(document["match_type"] == "fts", "missing keyword evidence");
        }
        ensure!(
            document["matches"][0]["filename"] == "notes.pdf",
            "missing semantic file"
        );
    }
    Ok(())
}
