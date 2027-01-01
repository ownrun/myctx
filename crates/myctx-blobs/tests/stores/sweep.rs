//! Only files that are old and that nothing uses are deleted, in all kinds of stores.

use std::collections::HashSet;
use std::io::Cursor;
use std::time::{Duration, SystemTime};

use anyhow::Result;
use myctx_blobs::options::RecipientPolicy;
use myctx_blobs::{
    BlobStore as _, BlobStoreGc, LocalEncryptedGcStore, LocalPlaintextBlobStore,
    S3EncryptedGcStore, SweepError, SweepStats, lcb2_ciphertext_len, sweep_unused,
};
use myctx_test_stores::{DEFAULT_MOCK_MIN_PART_BYTES, TestS3Fixture};
use myctx_types::BlobRef;

const DAY: Duration = Duration::from_secs(24 * 3600);

async fn sweep(
    store: &dyn BlobStoreGc,
    used: &HashSet<BlobRef>,
    now: SystemTime,
    dry_run: bool,
) -> Result<SweepStats, SweepError> {
    let mut stats = SweepStats::default();
    sweep_unused(store, used, DAY, now, dry_run, &mut stats).await?;
    Ok(stats)
}

#[tokio::test]
async fn sweep_respects_references_and_grace_period() -> anyhow::Result<()> {
    let root = myctx_test_basics::TestTempDir::uncreated("gc-test");
    let store = LocalPlaintextBlobStore::open(root.path().to_path_buf())?;

    let kept = store
        .put(Box::pin(Cursor::new(b"referenced blob".to_vec())), 1024)
        .await?;
    let orphan = store
        .put(Box::pin(Cursor::new(b"orphan blob data".to_vec())), 1024)
        .await?;

    let mut referenced = HashSet::new();
    referenced.insert(kept.blob_ref.clone());

    // Within 24h grace period -> orphan MUST NOT be deleted
    let stats_fresh = sweep(&store, &referenced, SystemTime::now(), false).await?;
    assert_eq!(stats_fresh.scanned, 2);
    assert_eq!(stats_fresh.referenced, 1);
    assert_eq!(stats_fresh.skipped_grace, 1);
    assert_eq!(stats_fresh.eligible, 0);
    assert_eq!(stats_fresh.deleted, 0);
    assert!(store.size(&orphan.blob_ref).await?.is_some());

    // Past 24h grace period -> orphan deleted, referenced kept
    let future_now = SystemTime::now() + DAY + Duration::from_secs(60);
    let stats_old = sweep(&store, &referenced, future_now, false).await?;
    assert_eq!(stats_old.scanned, 2);
    assert_eq!(stats_old.referenced, 1);
    assert_eq!(stats_old.skipped_grace, 0);
    assert_eq!(stats_old.eligible, 1);
    assert_eq!(stats_old.deleted, 1);
    assert_eq!(stats_old.freed_bytes, orphan.size_bytes);
    assert_eq!(stats_old.failed, 0);
    assert!(store.size(&kept.blob_ref).await?.is_some());
    assert!(store.size(&orphan.blob_ref).await?.is_none());

    Ok(())
}

#[tokio::test]
async fn sweep_s3_store_respects_references_grace_and_never_touches_keys() -> anyhow::Result<()> {
    let TestS3Fixture { mock, store, .. } = TestS3Fixture::open_new(
        "gc-s3-bucket",
        "myb2",
        "prod",
        1024 * 1024,
        5,
        DEFAULT_MOCK_MIN_PART_BYTES,
    )
    .await?;

    let kept = store
        .put(Box::pin(Cursor::new(b"keep-me".to_vec())), 1024)
        .await?;
    let orphan = store
        .put(Box::pin(Cursor::new(b"delete-me".to_vec())), 1024)
        .await?;

    let mut referenced = HashSet::new();
    referenced.insert(kept.blob_ref.clone());

    let future_now = SystemTime::now() + DAY + Duration::from_secs(60);
    let stats = sweep(&store.gc_store(), &referenced, future_now, false).await?;
    assert_eq!(stats.scanned, 2);
    assert_eq!(stats.referenced, 1);
    assert_eq!(stats.deleted, 1);
    assert!(store.size(&kept.blob_ref).await?.is_some());
    assert!(store.size(&orphan.blob_ref).await?.is_none());
    assert!(
        mock.get_raw_object("prod/keys/gen-1.age").is_some(),
        "S3 GC MUST NEVER delete prod/keys/gen-1.age"
    );
    Ok(())
}

#[tokio::test]
async fn s3_gc_store_sweeps_without_identities_supports_dry_run_and_preserves_keys()
-> anyhow::Result<()> {
    let TestS3Fixture {
        mock,
        store,
        store_name,
        options,
        credentials,
        ..
    } = TestS3Fixture::open_new(
        "gc-store-bucket",
        "myb2",
        "prod",
        1024 * 1024,
        5,
        DEFAULT_MOCK_MIN_PART_BYTES,
    )
    .await?;

    // Populate blobs using full S3EncryptedBlobStore, then drop it so GC uses S3EncryptedGcStore alone.
    let referenced_blob = store
        .put(Box::pin(Cursor::new(b"live-file".to_vec())), 1024)
        .await?;
    let fresh_orphan = store
        .put(Box::pin(Cursor::new(b"fresh-orphan".to_vec())), 1024)
        .await?;
    let old_orphan = store
        .put(
            Box::pin(Cursor::new(b"expired-orphan-bytes".to_vec())),
            1024,
        )
        .await?;
    let skew_orphan = store
        .put(Box::pin(Cursor::new(b"future-clock-skew".to_vec())), 1024)
        .await?;
    drop(store);

    let now = SystemTime::now();
    let BlobRef::StoreV1 {
        blob_id: old_id, ..
    } = old_orphan.blob_ref
    else {
        anyhow::bail!("expected StoreV1");
    };
    let BlobRef::StoreV1 {
        blob_id: fresh_id, ..
    } = fresh_orphan.blob_ref
    else {
        anyhow::bail!("expected StoreV1");
    };
    let BlobRef::StoreV1 {
        blob_id: skew_id, ..
    } = skew_orphan.blob_ref
    else {
        anyhow::bail!("expected StoreV1");
    };

    let location = options.location;
    let old_key = location.blob_object_key(old_id);
    let fresh_key = location.blob_object_key(fresh_id);
    let skew_key = location.blob_object_key(skew_id);

    assert!(mock.set_object_last_modified(&old_key, now - DAY - Duration::from_secs(300)));
    assert!(mock.set_object_last_modified(&fresh_key, now - Duration::from_secs(600)));
    // Clock skew: modified_at in the future must NOT be deleted!
    assert!(mock.set_object_last_modified(&skew_key, now + Duration::from_secs(3600)));

    // Open S3EncryptedGcStore with S3 credentials ONLY (no age private identities!).
    let gc_store = S3EncryptedGcStore::open(store_name, location, &credentials)?;
    let mut referenced = HashSet::new();
    referenced.insert(referenced_blob.blob_ref.clone());

    // 1. dry_run == true: reports eligible / would_delete / would_free_bytes, deletes NOTHING.
    let dry_stats = sweep(&gc_store, &referenced, now, true).await?;
    assert_eq!(dry_stats.scanned, 4);
    assert_eq!(dry_stats.referenced, 1);
    assert_eq!(dry_stats.skipped_grace, 2);
    assert_eq!(dry_stats.eligible, 1);
    assert_eq!(dry_stats.would_delete, 1);
    assert_eq!(
        dry_stats.would_free_bytes,
        lcb2_ciphertext_len(old_orphan.size_bytes).unwrap_or(0)
    );
    assert_eq!(dry_stats.deleted, 0);
    assert_eq!(dry_stats.freed_bytes, 0);
    assert_eq!(dry_stats.failed, 0);
    assert!(
        mock.get_raw_object(&old_key).is_some(),
        "dry_run must NEVER delete objects"
    );

    // 2. dry_run == false: deletes ONLY the expired orphan, preserves keys/ + fresh + skew + live.
    let live_stats = sweep(&gc_store, &referenced, now, false).await?;
    assert_eq!(live_stats.scanned, 4);
    assert_eq!(live_stats.referenced, 1);
    assert_eq!(live_stats.skipped_grace, 2);
    assert_eq!(live_stats.eligible, 1);
    assert_eq!(live_stats.would_delete, 0);
    assert_eq!(live_stats.would_free_bytes, 0);
    assert_eq!(live_stats.deleted, 1);
    assert_eq!(
        live_stats.freed_bytes,
        lcb2_ciphertext_len(old_orphan.size_bytes).unwrap_or(0)
    );
    assert_eq!(live_stats.failed, 0);

    assert!(mock.get_raw_object(&old_key).is_none());
    assert!(mock.get_raw_object(&fresh_key).is_some());
    assert!(mock.get_raw_object(&skew_key).is_some());
    assert!(
        mock.get_raw_object("prod/keys/gen-1.age").is_some(),
        "keys/gen-1.age MUST remain untouched"
    );
    Ok(())
}

#[tokio::test]
async fn sweep_s3_reports_partial_delete_errors_without_false_deleted_counts() -> anyhow::Result<()>
{
    let TestS3Fixture {
        mock,
        store,
        store_name,
        options,
        credentials,
        ..
    } = TestS3Fixture::open_new(
        "gc-partial-err",
        "myb2",
        "vault",
        1024 * 1024,
        5,
        DEFAULT_MOCK_MIN_PART_BYTES,
    )
    .await?;

    let ok_orphan = store
        .put(Box::pin(Cursor::new(b"delete-ok-payload".to_vec())), 1024)
        .await?;
    let err_orphan = store
        .put(Box::pin(Cursor::new(b"delete-err-payload".to_vec())), 1024)
        .await?;
    drop(store);

    let BlobRef::StoreV1 { blob_id: ok_id, .. } = ok_orphan.blob_ref else {
        anyhow::bail!("expected StoreV1");
    };
    let BlobRef::StoreV1 {
        blob_id: err_id, ..
    } = err_orphan.blob_ref
    else {
        anyhow::bail!("expected StoreV1");
    };
    let location = options.location;
    let ok_key = location.blob_object_key(ok_id);
    let err_key = location.blob_object_key(err_id);

    // Inject `<DeleteResult><Error>` for `err_key` only.
    mock.set_delete_error_keys([err_key.clone()]);

    let gc_store = S3EncryptedGcStore::open(store_name, location, &credentials)?;
    let future_now = SystemTime::now() + DAY + Duration::from_secs(60);
    let stats = sweep(&gc_store, &HashSet::new(), future_now, false).await?;

    assert_eq!(stats.scanned, 2);
    assert_eq!(stats.eligible, 2);
    assert_eq!(stats.deleted, 1);
    assert_eq!(stats.failed, 1);
    assert_eq!(
        stats.freed_bytes,
        lcb2_ciphertext_len(ok_orphan.size_bytes).unwrap_or(0)
    );
    assert!(mock.get_raw_object(&ok_key).is_none());
    assert!(
        mock.get_raw_object(&err_key).is_some(),
        "failed delete object must remain in bucket"
    );
    assert!(mock.get_raw_object("vault/keys/gen-1.age").is_some());
    Ok(())
}

#[tokio::test]
async fn local_encrypted_gc_sweep_keeps_new_contents() -> Result<()> {
    let fx = myctx_test_stores::TestLocalEncFixture::open_new(
        "gc-lenc",
        "local_enc",
        RecipientPolicy::PqRequired,
    )
    .await?;

    let kept = fx
        .store
        .put(Box::pin(Cursor::new(b"live-blob".to_vec())), 1024)
        .await?;
    let orphan = fx
        .store
        .put(Box::pin(Cursor::new(b"orphan-blob".to_vec())), 1024)
        .await?;

    // Identity-free GC handle opens with zero age identities
    let gc_store = LocalEncryptedGcStore::open(fx.store_name.clone(), &fx.root, fx.store_id)?;

    // An upload stores the contents first and saves the file later. Nothing refers to them yet.
    let during_upload = sweep(
        &gc_store,
        &HashSet::from([kept.blob_ref.clone()]),
        SystemTime::now(),
        false,
    )
    .await?;
    assert_eq!(during_upload.deleted, 0);
    assert!(fx.store.size(&orphan.blob_ref).await?.is_some());

    let mut referenced = HashSet::new();
    referenced.insert(kept.blob_ref.clone());

    let future_now = SystemTime::now() + DAY + Duration::from_secs(60);
    let stats = sweep(&gc_store, &referenced, future_now, false).await?;
    assert_eq!(stats.scanned, 2);
    assert_eq!(stats.referenced, 1);
    assert_eq!(stats.deleted, 1);
    assert!(fx.store.size(&kept.blob_ref).await?.is_some());
    assert!(fx.store.size(&orphan.blob_ref).await?.is_none());
    // keys/gen-1.age MUST remain completely untouched
    assert!(fx.root.join("keys/gen-1.age").exists());

    Ok(())
}
