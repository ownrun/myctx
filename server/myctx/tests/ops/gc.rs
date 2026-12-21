use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use myctx::files::{GcBlobsOptions, run_gc_blobs, run_gc_blobs_with_options};
use myctx::types::parse_blob_sha256_uri;
use myctx_test_support::fixtures::{TestServer, json_arr, json_str};
use serde_json::json;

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
    let active_blob_hex =
        parse_blob_sha256_uri(json_str(active, "external_uri")?).context("active blob")?;
    let archived_blob_hex =
        parse_blob_sha256_uri(json_str(archived, "external_uri")?).context("archived blob")?;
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

    // gc-blobs MUST refuse to run as myctx_mcp!
    assert!(
        run_gc_blobs(&env.config, &env.proxy_url).await.is_err(),
        "gc-blobs must refuse myctx_mcp"
    );

    // Default 24h GC uses max(mtime, ctime) on Unix (RFC 0008), so a freshly created orphan
    // with backdated mtime is preserved while its ctime is still within the grace period.
    let default_gc_stats = run_gc_blobs(&env.config, &env.context_url).await?;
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

    Ok(())
}
