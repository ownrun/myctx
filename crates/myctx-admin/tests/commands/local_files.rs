use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use myctx_admin::blobs::{
    GcBlobsOptions, MigrateBlobsOptions, run_gc_blobs, run_gc_blobs_with_options, run_migrate_blobs,
};
use myctx_config::stores;
use myctx_test_database::store_blob;
use myctx_test_server::fixtures::{TestServer, json_arr, json_str};
use myctx_types::StoreName;
use serde_json::json;
use sqlx::PgPool;

pub async fn local_gc(env: &TestServer) -> Result<()> {
    let jwt = env.alice_jwt()?;
    let saved = env
        .tool_ok(
            &jwt,
            "save_record",
            json!({"title":"Scans","reason":"test local collection"}),
        )
        .await?;
    let id = json_str(&saved, "id")?;
    for name in ["active.txt", "archived.txt", "replaced.txt"] {
        env.tool_ok(&jwt, "upload_file", json!({
            "document_id":id, "filename":name, "content_text":name, "reason":"seed referenced file"
        })).await?;
    }
    let doc = env.tool_ok(&jwt, "get_record", json!({"id":id})).await?;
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
            "manage_record",
            json!({"action":"archive","ids": [archived["id"]],"reason":"retain archived file"}),
        )
        .await?;
    assert_eq!(result["records"][0]["id"], archived["id"]);
    assert_eq!(result["records"][0]["changed"], true);

    let replaced = find("replaced.txt")?;
    let replaced_blob_hex = json_str(replaced, "checksum")?;
    env.tool_ok(
        &jwt,
        "upload_file",
        json!({
            "filename":"new.txt", "content_text":"new",
            "replace_file_id":replaced["id"], "expected_revision":1, "reason":"replace a file"
        }),
    )
    .await?;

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
    let owner = PgPool::connect(env.context_url.as_ref().expose()).await?;
    sqlx::query(
        "INSERT INTO context.blobs(sha256,size_bytes,uri) VALUES ($1,14,'blob:sha256/'||$1)",
    )
    .bind(&orphan_hex)
    .execute(&owner)
    .await?;
    let records = || {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM context.blobs WHERE sha256 = $1")
            .bind(&orphan_hex)
            .fetch_one(&owner)
    };

    // gc-blobs MUST refuse to run as myctx_owner!
    assert!(
        run_gc_blobs(&env.config, &env.context_url).await.is_err(),
        "gc-blobs must refuse myctx_owner"
    );

    // Default 24h GC uses max(mtime, ctime) on Unix, so a freshly created orphan
    // with backdated mtime is preserved while its ctime is still within the grace period.
    assert_eq!(records().await?, 1);
    let default_gc_stats = run_gc_blobs(
        &env.config,
        &myctx_database::options::DatabaseUrl::try_new(env.proxy_url.as_str().into())?,
    )
    .await?;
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
    let no_grace = GcBlobsOptions {
        all_stores: true,
        store: None,
        grace_period: Some(Duration::ZERO),
        allow_short_grace: true,
        dry_run: false,
    };
    let gc_report = run_gc_blobs_with_options(
        &env.config,
        &myctx_database::options::DatabaseUrl::try_new(env.proxy_url.as_str().into())?,
        no_grace.clone(),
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
    assert!(
        blob_path(replaced_blob_hex).exists(),
        "the contents of an earlier version must be preserved"
    );

    // Move contents that an older version kept in the database into the store. The size of the
    // file was not known.
    let old = store_blob(&env.ephemeral_admin_pool, "kept in the database").await?;
    sqlx::query("UPDATE context.blobs SET size_bytes = NULL WHERE sha256 = $1")
        .bind(&old)
        .execute(&owner)
        .await?;
    let mut tx = env.begin_user_tx(env.alice_id).await?;
    sqlx::query(
        "SELECT context.add_record('file', context.acting_user(), 'old.txt', p_mime => 'text/plain', p_checksum => $1)",
    )
    .bind(&old)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    let registry = Arc::new(stores::open_registry(&env.config).await?);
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

    // Another version may keep elsewhere what is in use, so nothing is deleted from its database or the store.
    sqlx::query(
        "INSERT INTO context.blobs(sha256,size_bytes,uri) VALUES ($1,14,'blob:sha256/'||$1)",
    )
    .bind(&orphan_hex)
    .execute(&owner)
    .await?;
    sqlx::query("COMMENT ON SCHEMA context IS 'access rules of another version'")
        .execute(&env.ephemeral_admin_pool)
        .await?;
    std::fs::write(&orphan_path, b"orphan-garbage")?;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let refused = run_gc_blobs_with_options(
        &env.config,
        &myctx_database::options::DatabaseUrl::try_new(env.proxy_url.as_str().into())?,
        no_grace,
    )
    .await;
    assert!(
        refused.is_err_and(|err| format!("{err:#}").contains("of this myctx version")),
        "gc-blobs must refuse another version"
    );
    assert_eq!(records().await?, 1);
    assert!(orphan_path.exists());

    Ok(())
}

/// The size recorded on the file with these contents.
pub async fn file_size(owner: &PgPool, sha256: &str) -> Result<Option<i64>> {
    Ok(
        sqlx::query_scalar("SELECT size_bytes FROM context.record_versions WHERE checksum = $1")
            .bind(sha256)
            .fetch_one(owner)
            .await?,
    )
}
