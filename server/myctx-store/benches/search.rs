//! Direct store measurements without the HTTP or MCP layers.
#[path = "../../../postgres/benchmarks/search_support.rs"]
mod support;

use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use myctx_core::config::{Config, EmbeddingBackend, EmbeddingMode, RuntimeSecrets};
use myctx_core::db::{DbPools, TxContext};
use myctx_core::types::FILE_EXTRACTOR_VERSION;
use myctx_core::validated::{EffectiveScopes, UserId};
use myctx_postgres_tests::{TestDatabase, begin_role_tx, exclusive};
use myctx_store::documents::{
    DocumentListRow, DocumentSortOrder, SearchDocumentsQuery, query_search_documents,
};
use myctx_store::embeddings::model_identity;
use sqlx::{Executor as _, PgPool};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    if support::is_worker()? {
        exclusive(worker).await?;
    }
    Ok(())
}

async fn worker(db: &TestDatabase) -> Result<()> {
    let proxy = db.prepare().await?;
    let owner = UserId::from_non_nil(db.create_user("bench_owner").await?)?;
    let pool = PgPool::connect(&proxy).await?;
    let pools = DbPools::from_pools(pool.clone(), pool.clone(), 30_000, 30_000);
    let backend = support::encoder().await?;
    let (model, _) = model_identity(&backend);
    let mut secrets = RuntimeSecrets::empty_for_db_url(proxy);
    secrets.embedding_profiles.insert("default".into(), backend);
    let mut config = Config::from_toml_and_secrets(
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
    support::prepare(&db.admin, owner, &model).await?;
    let selected = restricted_agent(db, owner).await?;
    support::drive(&db.admin, owner, &model, async |action, arg, size| {
        let agent = match arg {
            "full" => None,
            "restricted" => Some(selected.clone()),
            _ => bail!("unknown caller"),
        };
        let scopes =
            EffectiveScopes::from_external_scope_str("context:read vault:read")?.with_agent(agent);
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
        let start = Instant::now();
        let hits = query_search_documents(&pools, &ctx, &config, query, 0..10).await?;
        let ms = start.elapsed().as_secs_f64() * 1000.0;
        check_results(
            &hits,
            action,
            if arg == "full" {
                size
            } else {
                support::SELECTED
            },
        )?;
        Ok(ms)
    })
    .await?;
    pool.close().await;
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
        ARRAY(SELECT lpad(to_hex(n),32,'0')::uuid FROM generate_series(1,$2) n),'{}')",
    )
    .bind(&agent)
    .bind(support::SELECTED)
    .fetch_one(&mut *tx)
    .await?;
    ensure!(ok, "agent selection failed");
    tx.commit().await?;
    Ok(agent)
}
