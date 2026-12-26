use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use myctx::files::{
    GcBlobsOptions, MigrateBlobsOptions, run_gc_blobs, run_gc_blobs_with_options, run_migrate_blobs,
};
use myctx_blobs::{BlobStore as _, StoreRegistry};
use myctx_database_tests::store_blob;
use myctx_test_support::fixtures::{
    TestServer, VaultBlob, insert_vault_file_owner, json_arr, json_str, json_uuid,
};
use myctx_types::StoreName;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

pub async fn local_gc(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let saved = env
        .tool_ok(
            &jwt,
            "save_document",
            json!({"title":"Scans","reason":"test local collection"}),
        )
        .await?;
    let id = json_str(&saved, "id")?;
    for name in ["active.txt", "archived.txt"] {
        env.tool_ok(&jwt, "upload_file", json!({
            "document_id":id, "filename":name, "content_text":name, "reason":"seed referenced file"
        })).await?;
    }
    let doc = env.tool_ok(&jwt, "get_document", json!({"id":id})).await?;
    let files = json_arr(&doc, "files")?;
    let find = |name: &str| {
        files
            .iter()
            .find(|f| f["filename"] == name)
            .context("missing file")
    };
    let active = find("active.txt")?;
    let archived = find("archived.txt")?;
    let active_blob_hex = json_str(active, "checksum")?;
    let archived_blob_hex = json_str(archived, "checksum")?;
    let result = env
        .tool_ok(
            &jwt,
            "manage_document",
            json!({"action":"archive","file_id":archived["id"],"reason":"retain archived file"}),
        )
        .await?;
    assert_eq!(result["id"], archived["id"]);
    assert_eq!(result["archived"], true);
    assert_eq!(result["changed"], true);

    // Plant an unreferenced orphan blob on disk with a backdated 48h-old mtime
    let orphan_hex = "deadbeef".repeat(8);
    let blob_path = |hex: &str| {
        env.blob_dir
            .join("sha256")
            .join(&hex[0..2])
            .join(&hex[2..4])
            .join(hex)
    };
    let orphan_path = blob_path(&orphan_hex);
    std::fs::create_dir_all(orphan_path.parent().context("orphan parent dir")?)?;
    std::fs::write(&orphan_path, b"orphan-garbage")?;
    let old_time = SystemTime::now() - Duration::from_secs(48 * 3600);
    std::fs::File::options()
        .write(true)
        .open(&orphan_path)?
        .set_modified(old_time)?;

    // A record of contents that no file uses goes too.
    let owner = PgPool::connect(&env.context_url).await?;
    sqlx::query("INSERT INTO vault.blobs(sha256,size_bytes,uri) VALUES ($1,14,'blob:sha256/'||$1)")
        .bind(&orphan_hex)
        .execute(&owner)
        .await?;
    let records = || {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM vault.blobs WHERE sha256 = $1")
            .bind(&orphan_hex)
            .fetch_one(&owner)
    };

    // gc-blobs MUST refuse to run as myctx_mcp!
    assert!(
        run_gc_blobs(&env.config, &env.proxy_url).await.is_err(),
        "gc-blobs must refuse myctx_mcp"
    );

    // Default 24h GC uses max(mtime, ctime) on Unix (RFC 0008), so a freshly created orphan
    // with backdated mtime is preserved while its ctime is still within the grace period.
    assert_eq!(records().await?, 1);
    let default_gc_stats = run_gc_blobs(&env.config, &env.context_url).await?;
    assert_eq!(records().await?, 0);
    assert_eq!(default_gc_stats.deleted, 0);
    assert_eq!(default_gc_stats.skipped_grace, 1);
    assert!(
        orphan_path.exists(),
        "freshly created orphan with backdated mtime must be preserved by default 24h grace"
    );

    // Wait briefly so ctime < cutoff_now even on coarse filesystem clocks, then reap with
    // explicit zero-grace override (`allow_short_grace: true`).
    tokio::time::sleep(Duration::from_millis(50)).await;
    let gc_report = run_gc_blobs_with_options(
        &env.config,
        &env.context_url,
        GcBlobsOptions {
            all_stores: true,
            store: None,
            grace_period: Some(Duration::ZERO),
            allow_short_grace: true,
            dry_run: false,
        },
    )
    .await?;
    assert_eq!(gc_report.totals.deleted, 1);
    assert!(!orphan_path.exists());
    assert!(
        blob_path(active_blob_hex).exists(),
        "active referenced blob must be preserved"
    );
    assert!(
        blob_path(archived_blob_hex).exists(),
        "soft-archived referenced blob must be preserved"
    );

    // A cleanup waits for an upload that reuses contents no file uses yet.
    let registry = Arc::new(StoreRegistry::open_from_config(&env.config).await?);
    let store = &env.config.files.default_store;
    let upload = || registry.put(Box::pin(&b"left behind"[..]), 1024);
    let reused = upload().await?;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let write_lock = registry.acquire_write_lock(store).await?;
    upload().await?;
    let (swept, saved_file) = tokio::join!(
        run_gc_blobs_with_options(
            &env.config,
            &env.context_url,
            GcBlobsOptions {
                all_stores: true,
                store: None,
                grace_period: Some(Duration::ZERO),
                allow_short_grace: true,
                dry_run: false,
            },
        ),
        async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            insert_vault_file_owner(
                &owner,
                Uuid::now_v7(),
                json_uuid(&saved, "id")?,
                "reused.txt",
                "text/plain",
                VaultBlob::from(&reused),
                false,
            )
            .await?;
            drop(write_lock);
            anyhow::Ok(())
        }
    );
    saved_file?;
    assert_eq!(swept?.totals.deleted, 0);
    assert!(blob_path(reused.sha256_hex.as_str()).exists());

    // Move contents that an older version kept in the database into the store. The size of the
    // file was not known.
    let old = store_blob(&env.ephemeral_admin_pool, "kept in the database").await?;
    sqlx::query("UPDATE vault.blobs SET size_bytes = NULL WHERE sha256 = $1")
        .bind(&old)
        .execute(&owner)
        .await?;
    sqlx::query(
        "INSERT INTO vault.files(document_id,filename,mime_type,checksum)
         VALUES ($1,'old.txt','text/plain',$2)",
    )
    .bind(json_uuid(&saved, "id")?)
    .bind(&old)
    .execute(&env.ephemeral_admin_pool)
    .await?;
    let options = MigrateBlobsOptions::new(
        StoreName::parse_strict("database")?,
        env.config.files.default_store.clone(),
    );
    let report = run_migrate_blobs(&registry, &env.config, &owner, options.clone()).await?;
    assert_eq!((report.migrated, report.failed), (1, 0));
    assert_eq!(std::fs::read(blob_path(&old))?, b"kept in the database");
    assert_eq!(file_size(&owner, &old).await?, Some(20));
    let again = run_migrate_blobs(&registry, &env.config, &owner, options).await?;
    assert_eq!(again.total_candidates, 0);

    Ok(())
}

/// The size recorded on the file with these contents.
pub async fn file_size(owner: &PgPool, sha256: &str) -> Result<Option<i64>> {
    Ok(
        sqlx::query_scalar("SELECT size_bytes FROM vault.files WHERE blob_sha256 = $1")
            .bind(sha256)
            .fetch_one(owner)
            .await?,
    )
}
