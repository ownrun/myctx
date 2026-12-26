//! Exercise the publication race without sleeping for a production lease.
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::{Json, Router, routing::post};
use myctx_config::EmbeddingBackend;
use myctx_database_tests::enroll_embeddings;
use myctx_store::embeddings::{model_identity, run_indexer};
use myctx_types::{FILE_EXTRACTOR_VERSION, IMPORTED_OCR_VERSION};
use serde_json::{Value, json};
use sqlx::Executor as _;
use tokio::net::TcpListener;
use tokio::sync::{Notify, watch};
use uuid::Uuid;

use super::StoreFixture;

#[expect(
    clippy::disallowed_methods,
    reason = "the embedding queue lives in mcp.*"
)]
pub async fn publication(env: &StoreFixture) -> Result<()> {
    enroll_embeddings(&env.ephemeral_admin_pool, env.alice_id.as_uuid()).await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let backend = EmbeddingBackend::OpenAiCompatible {
        endpoint: format!("http://{}/embeddings", listener.local_addr()?).parse()?,
        trusted_local: true,
        model: "fixture".into(),
        dimensions: 3,
        token_file: None,
    };
    let (model, _) = model_identity(&backend)?;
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

    let original = insert_document(env, "Original").await?;
    let (_shutdown, stop) = watch::channel(false);
    let worker = run_indexer(
        [("default".parse()?, backend)].into(),
        env.pools.clone(),
        stop,
    );
    let race = async {
        started.notified().await;
        // The old worker has already read the source. Leave the document
        // unchanged so only the lease distinguishes these two attempts.
        let db = &env.ephemeral_admin_pool;
        let old: Uuid = sqlx::query_scalar(
            "UPDATE context.embedding_work SET ready_at='-infinity' WHERE document_id=$1 RETURNING lease",
        )
        .bind(original)
        .fetch_one(db)
        .await?;
        let next: Uuid = sqlx::query_scalar(
            "SELECT ticket FROM mcp.claim_embedding_work('default',$1,true,true,$2)",
        )
        .bind(model.as_str())
        .bind([FILE_EXTRACTOR_VERSION, IMPORTED_OCR_VERSION])
        .fetch_one(env.pools.main_pool())
        .await?;
        assert_ne!(old, next);

        let mut link_tx = env.begin_vault_tx().await?;
        // The same worker must finish its first pass before it can publish
        // a second document. This prevents a premature negative assertion.
        let marker = insert_document(env, "Marker").await?;
        // A link to another system has no contents, only a name.
        let link: Uuid = sqlx::query_scalar(
            "SELECT vault.save_file($1,'lease.pdf','application/pdf',NULL,p_external_uri=>'paperless:doc/1')",
        )
        .bind(marker)
        .fetch_one(&mut *link_tx)
        .await?;
        link_tx.commit().await?;
        resume.notify_one();
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT FROM context.document_embeddings WHERE document_id=$1)
                AND EXISTS (SELECT FROM context.target_embeddings WHERE file_id=$2)",
        )
        .bind(marker)
        .bind(link)
        .fetch_one(db)
        .await?
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let (lease, published): (Uuid, bool) = sqlx::query_as(
            "SELECT lease, EXISTS (SELECT FROM context.document_embeddings WHERE document_id=$1)
             FROM context.embedding_work WHERE document_id=$1",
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

pub async fn insert_document(env: &StoreFixture, title: &str) -> Result<Uuid> {
    let mut tx = env.begin_vault_tx().await?;
    let doc = sqlx::query_scalar(
        "INSERT INTO context.documents(space,title) VALUES (context.acting_user(),$1) RETURNING id",
    )
    .bind(title)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(doc)
}

// Hold the replacement's publication transaction open. A competing poll
// must skip its job until commit. Omit the deadline filter to test the lock alone.
async fn check_publication_lock(
    env: &StoreFixture,
    doc: Uuid,
    ticket: Uuid,
    model: &str,
) -> Result<()> {
    let mut tx = env.begin_vault_tx().await?;
    tx.execute(
        "SET LOCAL ROLE myctx_user; SET LOCAL myctx.actor='embedding-worker';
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
            "SELECT lease FROM context.embedding_work WHERE document_id=$1 FOR UPDATE SKIP LOCKED",
        )
        .bind(doc)
    };
    let db = &env.ephemeral_admin_pool;
    assert_eq!(poll().fetch_optional(db).await?, None);
    tx.commit().await?;
    assert_eq!(poll().fetch_one(db).await?, ticket);
    Ok(())
}
