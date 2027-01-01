use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context as _, Result};
use myctx_blobs::maintenance::{RecoverBlobFromFileOptions, recover_blob_from_file};
use myctx_blobs::options::{KeyLocation, LocalEncryptedOptions, RecipientPolicy};
use myctx_blobs::{
    BlobListEntry, BlobStore, BlobStoreGc, EncryptedStore, LocalEncryptedBlobStore,
    LocalEncryptedGcStore, LocalStoreError, OpenStoreError, StoreRegistry, TmpSweepStats,
};
use myctx_file_encryption::LCB2_CHUNK_BYTES;
use myctx_test_basics::TestTempDir;
use myctx_test_stores::{TestLocalEncFixture, init_test_keys};
use myctx_types::blob::{BlobError, BlobRef};
use myctx_types::{BlobId, StoreId, StoreName};

use crate::assert_refused;

#[tokio::test]
async fn the_file_and_its_key_file_are_enough_to_recover_it() -> Result<()> {
    let fx =
        TestLocalEncFixture::open_new("local-enc-crud", "local_enc", RecipientPolicy::PqRequired)
            .await?;
    let (root, store_id, store) = (&fx.root, fx.store_id, &fx.store);
    let recovered_dir = TestTempDir::new("local-enc-recovered")?;

    // Test 0-byte, small, and multi-chunk (> 2 MiB) blobs
    let chunk = LCB2_CHUNK_BYTES as usize;
    let payloads: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"%PDF-1.7 hello local encrypted store!".to_vec(),
        (0..(chunk * 2 + 321)).map(|i| (i % 251) as u8).collect(),
    ];

    for payload in payloads {
        let put = store
            .put(
                Box::pin(Cursor::new(payload.clone())),
                (payload.len() as u64).max(1024),
            )
            .await?;
        let BlobRef::StoreV1 { blob_id, .. } = &put.blob_ref else {
            anyhow::bail!("expected StoreV1 BlobRef");
        };
        let (hh, jj) = blob_id.shard_components();
        let blob_file = root
            .join("blobs")
            .join(hh)
            .join(jj)
            .join(blob_id.to_string());
        let output_path = recovered_dir.join(blob_id.to_string());
        let info = recover_blob_from_file(
            &RecoverBlobFromFileOptions {
                key_file: root.join("keys/gen-1.age"),
                store_id,
                commitment: None,
                blob_id: *blob_id,
                input_path: blob_file,
                output_path: output_path.clone(),
            },
            fx.identities.clone(),
        )?;
        assert_eq!(fs::read(output_path)?, payload);
        assert_eq!(info.gen_id.get(), 1);
        assert_eq!(info.plaintext_sha256_hex, put.sha256_hex);
    }

    // .tmp/ must have zero leaked .part files
    let leftovers: Vec<_> = fs::read_dir(root.join(".tmp"))?.collect();
    assert!(leftovers.is_empty());

    Ok(())
}

#[tokio::test]
async fn fail_closed_on_missing_marker_sha256_mismatched_store_id_and_gc_rename() -> Result<()> {
    let fx = TestLocalEncFixture::open_new(
        "local-enc-failclosed",
        "local_enc",
        RecipientPolicy::PqRequired,
    )
    .await?;

    // A folder that is a link, open to others, not initialized or of a plaintext store
    let base = TestTempDir::new("local-enc-wrong-folder")?;
    let folder = |name: &str| -> Result<PathBuf> {
        let path = base.join(name);
        fs::create_dir(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        Ok(path)
    };
    let link = base.join("link");
    symlink(&fx.options.blob_dir, &link)?;
    let open_to_others = folder("open")?;
    fs::set_permissions(&open_to_others, fs::Permissions::from_mode(0o755))?;
    let plaintext = folder("plaintext")?;
    symlink("/nonexistent/target", plaintext.join("sha256"))?;
    // The empty folder below a disk that is not mounted looks like a new store.
    for (blob_dir, reason, may_be_new) in [
        (link, "O_NOFOLLOW", false),
        (open_to_others, "expected 0700", false),
        (folder("empty")?, ".myctx-store", true),
        (base.join("missing"), "No such file", true),
        (plaintext, "sha256", false),
    ] {
        let options = LocalEncryptedOptions {
            blob_dir,
            ..fx.options.clone()
        };
        let error = LocalEncryptedBlobStore::open(fx.store_name.clone(), options, &fx.identities)
            .await
            .err()
            .with_context(|| format!("expected an error with {reason}"))?;
        let shown = format!("{:#}", anyhow::Error::from(error));
        assert!(shown.contains(reason), "{shown}");
        [
            "Check that its disk is mounted",
            "Only if this is a new store, run `myctx keys",
        ]
        .into_iter()
        .for_each(|hint| assert_eq!(shown.contains(hint), may_be_new, "{shown}"));
    }
    assert!(!base.join("missing").exists());

    // Mismatched store_id fails closed
    let mut bad_id_cfg = fx.options.clone();
    bad_id_cfg.encryption.store_id = StoreId::now_v7();
    let other_id =
        LocalEncryptedBlobStore::open(fx.store_name.clone(), bad_id_cfg, &fx.identities).await;
    assert!(matches!(
        other_id,
        Err(OpenStoreError::Local(LocalStoreError::OtherId { found, .. })) if found == fx.store_id
    ));

    // Renamed store_name: GcStore FAILS CLOSED, while runtime opener succeeds with warning
    let renamed = StoreName::try_new("renamed_store")?;
    assert!(matches!(
        LocalEncryptedGcStore::open(renamed.clone(), &fx.root, fx.store_id),
        Err(LocalStoreError::Renamed { name, .. }) if name == renamed
    ));
    let opened_renamed =
        LocalEncryptedBlobStore::open(renamed, fx.options.clone(), &fx.identities).await?;
    let warnings = EncryptedStore::Local(Arc::new(opened_renamed))
        .warnings()
        .await?;
    assert!(
        matches!(&warnings[..], [warning] if warning.contains("differs from configured store name")),
        "{warnings:?}"
    );

    // A backup does not contain `.tmp`, so only its error says how to add it after a restore
    let check_folder = |folder: &Path, has_hint| -> Result<()> {
        let error = LocalEncryptedGcStore::open(fx.store_name.clone(), &fx.root, fx.store_id)
            .err()
            .with_context(|| format!("opened a store with a wrong {}", folder.display()))?;
        assert!(matches!(&error, LocalStoreError::Folder { path, .. } if path == folder));
        assert_eq!(error.to_string().contains("After a restore"), has_hint);
        Ok(())
    };
    [("blobs", false), (".tmp", true)]
        .into_iter()
        .try_for_each(|(name, has_hint)| -> Result<()> {
            let folder = fx.root.join(name);
            fs::set_permissions(&folder, fs::Permissions::from_mode(0o755))?;
            check_folder(&folder, false)?;
            fs::set_permissions(&folder, fs::Permissions::from_mode(0o700))?;
            let moved = fx.root.join("moved");
            fs::rename(&folder, &moved)?;
            check_folder(&folder, has_hint)?;
            Ok(fs::rename(&moved, &folder)?)
        })?;

    // Presence of sha256 (even dangling symlink) fails closed before mutation
    let sha_root = TestTempDir::new("local-enc-has-sha256")?;
    fs::set_permissions(sha_root.path(), fs::Permissions::from_mode(0o700))?;
    symlink("/nonexistent/target", sha_root.join("sha256"))?;
    let location = KeyLocation::Local {
        blob_dir: sha_root.path().to_path_buf(),
    };
    let keys = init_test_keys(&fx.store_name, location, &fx.recipient).await;
    assert_refused(keys, "of an unencrypted store");
    assert!(!sha_root.join("keys").exists());
    assert!(!sha_root.join(".myctx-store").exists());

    Ok(())
}

#[tokio::test]
async fn cleanup_skips_links_and_sweeps_old_unfinished_files() -> Result<()> {
    let fx = TestLocalEncFixture::open_new(
        "local-enc-gc-page",
        "local_enc",
        RecipientPolicy::PqRequired,
    )
    .await?;

    // A link in the place of a file
    let fake_id = BlobId::now_v7();
    let (fhh, fjj) = fake_id.shard_components();
    let shard = fx.root.join("blobs").join(&fhh).join(&fjj);
    fs::create_dir_all(&shard)?;
    fs::set_permissions(&shard, fs::Permissions::from_mode(0o700))?;
    symlink(
        fx.root.join(".myctx-store"),
        shard.join(fake_id.to_string()),
    )?;

    let gc_store = LocalEncryptedGcStore::open(fx.store_name.clone(), &fx.root, fx.store_id)?;
    assert!(gc_store.list_page(None, 2).await?.entries.is_empty());

    // .tmp/*.part orphan sweep with dry_run, future cutoff, and zero grace
    let part_path = fx.root.join(".tmp").join("orphan.part");
    fs::write(&part_path, b"partial-ciphertext")?;

    // Cutoff in the past (file appears to have future timestamp) -> skipped even at zero grace!
    let past_cutoff = SystemTime::now() - Duration::from_secs(3600);
    let future_stats = gc_store
        .sweep_tmp_orphans(Duration::ZERO, past_cutoff, false)
        .await?;
    let found = TmpSweepStats {
        scanned: 1,
        ..Default::default()
    };
    let too_new = TmpSweepStats {
        skipped_grace: 1,
        ..found
    };
    assert_eq!(future_stats, too_new);
    let still_new = gc_store
        .sweep_tmp_orphans(Duration::from_secs(3600), SystemTime::now(), false)
        .await?;
    assert_eq!(still_new, too_new);
    assert!(part_path.exists());

    // Dry run past grace -> reports would_delete without deleting
    let later_cutoff = SystemTime::now() + Duration::from_secs(7200);
    let dry_stats = gc_store
        .sweep_tmp_orphans(Duration::from_secs(3600), later_cutoff, true)
        .await?;
    let eligible = TmpSweepStats {
        eligible: 1,
        ..found
    };
    assert_eq!(
        dry_stats,
        TmpSweepStats {
            would_delete: 1,
            would_free_bytes: 18,
            ..eligible
        }
    );
    assert!(part_path.exists());

    // Real sweep past grace -> deletes .part file
    let real_stats = gc_store
        .sweep_tmp_orphans(Duration::from_secs(3600), later_cutoff, false)
        .await?;
    assert_eq!(
        real_stats,
        TmpSweepStats {
            deleted: 1,
            freed_bytes: 18,
            ..eligible
        }
    );
    assert!(!part_path.exists());

    Ok(())
}

/// `<hh>/<jj>/<id>`.
fn place_of(entry: &BlobListEntry) -> String {
    let BlobRef::StoreV1 { ref blob_id, .. } = entry.blob_ref else {
        return String::new();
    };
    let (hh, jj) = blob_id.shard_components();
    format!("{hh}/{jj}/{blob_id}")
}

#[tokio::test]
async fn cleanup_names_what_it_cannot_delete() -> Result<()> {
    let fx = TestLocalEncFixture::open_new(
        "local-enc-gc-failed",
        "local_enc",
        RecipientPolicy::PqRequired,
    )
    .await?;
    for contents in [b"1", b"2", b"3"] {
        fx.store.put(Box::pin(&contents[..]), 1024).await?;
    }
    let cleanup = LocalEncryptedGcStore::open(fx.store_name, &fx.root, fx.store_id)?;
    let listed = cleanup.list_page(None, 10).await?.entries;
    let [stored, missing, folder] = &listed[..] else {
        anyhow::bail!("expected 3 files, not {listed:?}");
    };
    let path = |entry: &BlobListEntry| fx.root.join("blobs").join(place_of(entry));
    fs::remove_file(path(missing))?;
    fs::remove_file(path(folder))?;
    fs::create_dir(path(folder))?;

    let done = cleanup.delete_batch(&listed).await?;
    assert_eq!(
        done.deleted,
        [stored.blob_ref.clone(), missing.blob_ref.clone()]
    );
    assert!(
        matches!(&done.failed[..], [(blob, reason)] if *blob == folder.blob_ref && reason.contains("non-regular")),
        "{done:?}"
    );
    assert!(!path(stored).exists());
    assert!(path(folder).is_dir());
    Ok(())
}

#[tokio::test]
async fn fifo_oversize_mount_replacement_and_readonly_rejected() -> Result<()> {
    let fx = TestLocalEncFixture::open_new(
        "local-enc-hardening",
        "local_enc",
        RecipientPolicy::PqRequired,
    )
    .await?;

    // 1. Oversize put fails with PayloadTooLarge and cleans .tmp/
    let err = fx
        .store
        .put(Box::pin(Cursor::new(vec![b'X'; 101])), 100)
        .await
        .err()
        .context("oversized put must fail")?;
    assert!(matches!(err, BlobError::PayloadTooLarge(_)));
    assert!(fs::read_dir(fx.root.join(".tmp"))?.next().is_none());

    // 2. Store a valid blob
    let put = fx.store.put(Box::pin(&b"scan"[..]), 1024).await?;
    let BlobRef::StoreV1 { blob_id, .. } = put.blob_ref else {
        anyhow::bail!("expected StoreV1");
    };
    let (hh, jj) = blob_id.shard_components();
    let blob_path = fx
        .root
        .join("blobs")
        .join(&hh)
        .join(&jj)
        .join(blob_id.to_string());

    // 3. Planted FIFO at blob path MUST be rejected immediately without hanging (O_NONBLOCK + fstat)
    let fifo_id = BlobId::now_v7();
    let (fhh, fjj) = fifo_id.shard_components();
    let fifo_hh = fx.root.join("blobs").join(&fhh);
    let fifo_shard = fifo_hh.join(&fjj);
    fs::create_dir_all(&fifo_shard)?;
    fs::set_permissions(&fifo_hh, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&fifo_shard, fs::Permissions::from_mode(0o700))?;
    let fifo_path = fifo_shard.join(fifo_id.to_string());
    let mkfifo_status = std::process::Command::new("mkfifo")
        .arg(&fifo_path)
        .status()?;
    assert!(mkfifo_status.success());
    let fifo_ref = BlobRef::StoreV1 {
        store: fx.store_name.clone(),
        blob_id: fifo_id,
    };
    let fifo_err = fx
        .store
        .open_range(&fifo_ref, 0, None, None, &put.sha256_hex)
        .await
        .err()
        .context("FIFO must be rejected")?;
    assert!(matches!(fifo_err, BlobError::Forbidden(_)));

    // A restore as another user can leave a file that this program may not read. The error says so.
    fs::set_permissions(&blob_path, fs::Permissions::from_mode(0o000))?;
    let refused = fs::File::open(&blob_path).is_err();
    let unreadable = fx
        .store
        .open_range(&put.blob_ref, 0, None, None, &put.sha256_hex)
        .await;
    fs::set_permissions(&blob_path, fs::Permissions::from_mode(0o600))?;
    // The user root may read every file.
    if refused {
        let error = anyhow::Error::from(unreadable.err().context("the file cannot be read")?);
        assert!(
            error
                .chain()
                .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
                .any(|cause| cause.raw_os_error().is_some()),
            "{error:#}"
        );
    }

    // 4. LegacyReadOnly policy rejects puts
    let mut ro_cfg = fx.options.clone();
    ro_cfg.encryption.recipient_policy = RecipientPolicy::LegacyReadOnly;
    let ro_store =
        LocalEncryptedBlobStore::open(fx.store_name.clone(), ro_cfg, &fx.identities).await?;
    let ro_err = ro_store
        .put(Box::pin(Cursor::new(b"nope".to_vec())), 1024)
        .await
        .err()
        .context("LegacyReadOnly must reject writes")?;
    assert!(matches!(ro_err, BlobError::Forbidden(_)));

    // 5. The check for `/readyz` detects replaced directory inode
    let stores = BTreeMap::from([(fx.store_name.clone(), fx.store_options())]);
    let registry = StoreRegistry::open(fx.store_name.clone(), stores).await?;
    registry.verify_local_stores_health()?;
    let moved = TestTempDir::uncreated("local-enc-hardening-moved");
    fs::rename(&fx.root, moved.path())?;
    fs::create_dir_all(&fx.root)?;
    fs::set_permissions(&fx.root, fs::Permissions::from_mode(0o700))?;
    fs::copy(moved.join(".myctx-store"), fx.root.join(".myctx-store"))?;
    assert_refused(registry.verify_local_stores_health(), "was replaced");

    Ok(())
}

#[tokio::test]
async fn a_cancelled_put_leaves_no_file() -> Result<()> {
    let fx = TestLocalEncFixture::open_new(
        "local-enc-put-cancel",
        "local_enc",
        RecipientPolicy::PqRequired,
    )
    .await?;
    let staged = || anyhow::Ok(fs::read_dir(fx.root.join(".tmp"))?.count());
    // The sender never finishes, so the store is still writing when the request ends.
    let (_sender, receiver) = tokio::io::duplex(64);
    let put = fx.store.put(Box::pin(receiver), 1024);
    let wait_for = async |count| {
        tokio::time::timeout(Duration::from_secs(10), async {
            while staged()? != count {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            anyhow::Ok(())
        })
        .await
        .with_context(|| format!("expected {count} unfinished files"))?
    };
    tokio::select! {
        _ = put => anyhow::bail!("the upload ended before its sender"),
        found = wait_for(1) => found?,
    }
    // Not at once, because a background thread may still hold the file and removes it later.
    wait_for(0).await?;
    let cleanup = LocalEncryptedGcStore::open(fx.store_name, &fx.root, fx.store_id)?;
    let stored = cleanup.list_page(None, 10).await?;
    assert!(stored.entries.is_empty());
    Ok(())
}

#[tokio::test]
async fn warnings_name_keys_that_are_not_regular_files() -> Result<()> {
    let fx = TestLocalEncFixture::open_new(
        "local-enc-list-nonreg",
        "local_enc",
        RecipientPolicy::PqRequired,
    )
    .await?;

    // Create a directory and a symlink with canonical `gen-<N>.age` names inside `keys/`.
    fs::create_dir(fx.root.join("keys/gen-9.age"))?;
    symlink("/nonexistent/gen-12.age", fx.root.join("keys/gen-12.age"))?;

    assert_eq!(
        EncryptedStore::Local(Arc::new(fx.store)).warnings().await?,
        [
            r#"non-canonical key filename "gen-12.age (non-regular)" in keys/"#,
            r#"non-canonical key filename "gen-9.age (non-regular)" in keys/"#,
        ]
    );
    Ok(())
}

#[tokio::test]
async fn a_file_from_before_1970_is_listed_without_a_date_and_never_deleted() -> Result<()> {
    let fx = TestLocalEncFixture::open_new(
        "local-enc-no-date",
        "local_enc",
        RecipientPolicy::PqRequired,
    )
    .await?;
    let put = fx.store.put(Box::pin(Cursor::new(b"scan")), 1024).await?;
    let BlobRef::StoreV1 { blob_id, .. } = &put.blob_ref else {
        anyhow::bail!("not an encrypted file: {:?}", put.blob_ref);
    };
    let (outer, inner) = blob_id.shard_components();
    let path = fx.root.join("blobs").join(outer).join(inner);
    fs::File::open(path.join(blob_id.to_string()))?
        .set_modified(SystemTime::UNIX_EPOCH - Duration::from_secs(86_400))?;
    let cleanup = LocalEncryptedGcStore::open(fx.store_name.clone(), &fx.root, fx.store_id)?;
    let listed = cleanup.list_page(None, 10).await?.entries;
    assert!(
        matches!(&listed[..], [file] if file.modified_at.is_none()),
        "{listed:?}"
    );
    let done = cleanup.delete_batch(&listed).await?;
    assert!(
        done.deleted.is_empty() && done.failed.is_empty(),
        "{done:?}"
    );
    assert_eq!(fx.store.size(&put.blob_ref).await?, Some(4));
    Ok(())
}
