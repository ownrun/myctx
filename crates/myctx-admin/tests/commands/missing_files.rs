use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use myctx_admin::blobs::{VerifyBlobsOptions, run_verify_blobs_encrypted};
use myctx_blobs::options::RecipientPolicy;
use myctx_blobs::{BlobStore as _, EncryptedStore};
use myctx_test_server::fixtures::{StoredBlob, TestServer, attach_stored_file, json_str};
use myctx_test_stores::TestLocalEncFixture;
use myctx_types::{BlobPutResult, BlobRef};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

/// Only contents that the store does not have are logged, for each file that uses them, and not damaged ones.
pub async fn missing_contents(env: &TestServer) -> Result<()> {
    let files =
        TestLocalEncFixture::open_new("verify-missing", "photos", RecipientPolicy::PqRequired)
            .await?;
    let path = |stored: &BlobPutResult| -> Result<PathBuf> {
        let BlobRef::StoreV1 { blob_id, .. } = &stored.blob_ref else {
            anyhow::bail!("not an encrypted file: {:?}", stored.blob_ref);
        };
        let (outer, inner) = blob_id.shard_components();
        let folder = files.root.join("blobs").join(outer).join(inner);
        Ok(folder.join(blob_id.to_string()))
    };
    let jwt = env.alice_jwt()?;
    let scans = json!({"title": "Scans", "reason": "test missing contents"});
    let saved = env.tool_ok(&jwt, "save_record", scans).await?;
    let document = Uuid::parse_str(json_str(&saved, "id")?)?;
    let owner = PgPool::connect(env.context_url.as_ref().expose()).await?;

    let [lost, damaged, whole] = [&b"lost"[..], b"damaged", b"whole"];
    let lost = files.store.put(Box::pin(lost), 1024).await?;
    let damaged = files.store.put(Box::pin(damaged), 1024).await?;
    let whole = files.store.put(Box::pin(whole), 1024).await?;
    let mut users_of_lost = [Uuid::now_v7(), Uuid::now_v7()];
    for (version, stored, archived) in [
        (users_of_lost[0], &lost, false),
        (users_of_lost[1], &lost, true),
        (Uuid::now_v7(), &damaged, false),
        (Uuid::now_v7(), &whole, false),
    ] {
        let name = format!("{version}.txt");
        let blob = StoredBlob::from(stored);
        attach_stored_file(
            &owner,
            version,
            document,
            &name,
            "text/plain",
            blob,
            archived,
        )
        .await?;
    }
    users_of_lost.sort_unstable();

    let store = EncryptedStore::Local(Arc::new(files.store.clone()));
    let logged = async || {
        sqlx::query_as::<_, (Uuid, String, Option<Uuid>)>(
            "SELECT version_id, actor_app, changed_by FROM context.audit_log WHERE action = 'MISSING'
             ORDER BY version_id",
        )
        .fetch_all(&owner)
        .await
    };
    let options = VerifyBlobsOptions::default();
    let report = run_verify_blobs_encrypted(&store, &owner, options.clone()).await?;
    assert_eq!((report.verified, report.failed), (3, 0));
    assert!(logged().await?.is_empty());

    fs::remove_file(path(&lost)?)?;
    let damaged = path(&damaged)?;
    let mut bytes = fs::read(&damaged)?;
    *bytes.last_mut().context("empty file")? ^= 1;
    fs::write(&damaged, bytes)?;
    let report = run_verify_blobs_encrypted(&store, &owner, options.clone()).await?;
    assert_eq!((report.verified, report.failed), (1, 2));
    let expected = users_of_lost.map(|version| (version, "myctx-cli".to_string(), None));
    assert_eq!(logged().await?, expected);

    // The report stays, also if the log takes no entry.
    sqlx::query(
        "ALTER TABLE context.audit_log ADD CONSTRAINT refuse CHECK (action <> 'MISSING') NOT VALID",
    )
    .execute(&owner)
    .await?;
    let report = run_verify_blobs_encrypted(&store, &owner, options).await?;
    assert_eq!((report.verified, report.failed), (1, 2));
    assert_eq!(logged().await?, expected);
    Ok(())
}
