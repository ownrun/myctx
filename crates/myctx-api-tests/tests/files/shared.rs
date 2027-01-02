use std::time::Duration;

use anyhow::Result;
use http::StatusCode;
use myctx_admin::blobs::{GcBlobsOptions, run_gc_blobs_with_options};
use myctx_test_server::fixtures::{TestServer, count_disk_blobs, json_uuid, sha256_hex};
use serde_json::json;
use uuid::Uuid;

const TICKET: &str = "Two seats to the coast";

async fn attach(env: &TestServer, jwt: &str, document: Uuid, name: &str) -> Result<Uuid> {
    let file = env
        .tool_ok(
            jwt,
            "upload_file",
            json!({"document_id": document, "filename": name, "content_text": TICKET, "reason": "test"}),
        )
        .await?;
    json_uuid(&file, "id")
}

async fn check_opens(env: &TestServer, jwt: &str, file: Uuid) -> Result<()> {
    let response = env.download_raw(jwt, file).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await?, TICKET);
    Ok(())
}

/// The daily clean-up, for contents of any age.
pub async fn remove_unused_contents(env: &TestServer) -> Result<()> {
    run_gc_blobs_with_options(
        &env.config,
        &myctx_database::options::DatabaseUrl::try_new(env.proxy_url.as_str().into())?,
        GcBlobsOptions {
            all_stores: true,
            store: None,
            grace_period: Some(Duration::ZERO),
            allow_short_grace: true,
            dry_run: false,
        },
    )
    .await?;
    Ok(())
}

/// Two people have the same contents. What one of them does never closes the file of the other.
pub async fn one_copy_serves_everyone(env: &TestServer) -> Result<()> {
    let (alice, bob) = (env.alice_jwt()?, env.bob_jwt()?);
    let new_document = async |jwt: &str| {
        let saved = env
            .tool_ok(
                jwt,
                "save_record",
                json!({"title": "Trip", "reason": "test"}),
            )
            .await?;
        json_uuid(&saved, "id")
    };
    let (alice_doc, bob_doc) = (new_document(&alice).await?, new_document(&bob).await?);
    let before = count_disk_blobs(&env.blob_dir);
    let first = attach(env, &alice, alice_doc, "ticket.txt").await?;
    let second = attach(env, &alice, alice_doc, "ticket copy.txt").await?;
    let bobs = attach(env, &bob, bob_doc, "ticket.txt").await?;
    assert_eq!(count_disk_blobs(&env.blob_dir), before + 1);
    check_opens(env, &alice, first).await?;
    check_opens(env, &alice, second).await?;
    check_opens(env, &bob, bobs).await?;
    env.tool_err(&bob, "get_record", json!({"id": first}), "NOT_FOUND")
        .await?;

    // The copy is lost. Bob's next upload brings it back for Alice too.
    let hex = sha256_hex(TICKET.as_bytes());
    let path = env
        .blob_dir
        .join("sha256")
        .join(&hex[..2])
        .join(&hex[2..4])
        .join(&hex);
    std::fs::remove_file(&path)?;
    assert_ne!(
        env.download_raw(&alice, first).await?.status(),
        StatusCode::OK
    );
    attach(env, &bob, bob_doc, "ticket again.txt").await?;
    check_opens(env, &alice, first).await?;

    // Alice archives a file. The contents stay for the others and for a later restore.
    let archive = |action: &str| json!({"action": action, "ids": [first], "reason": "test"});
    env.tool_ok(&alice, "manage_record", archive("archive"))
        .await?;
    remove_unused_contents(env).await?;
    check_opens(env, &alice, second).await?;
    check_opens(env, &bob, bobs).await?;
    env.tool_ok(&alice, "manage_record", archive("restore"))
        .await?;
    check_opens(env, &alice, first).await
}
