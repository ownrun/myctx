use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context as _, Result};
use myctx_age_keys::{AgeIdentities, AgeRecipient, ClassicalKeys};
use myctx_blobs::maintenance::{
    RecoverBlobOfflineOptions, run_keys_init_recover_existing, run_keys_inspect,
    run_recover_blob_offline,
};
use myctx_blobs::options::{KeyLocation, KeySetupOptions, LocalEncryptedOptions, RecipientPolicy};
use myctx_blobs::{
    BlobStore, BlobStoreGc, EncryptedStore, LocalEncryptedBlobStore, LocalEncryptedGcStore,
    LocalStoreError, OpenStoreError, StoreRegistry, run_local_filesystem_qualification,
};
use myctx_test_basics::TestTempDir;
use myctx_test_stores::{TestLocalEncFixture, init_keys};
use myctx_types::blob::{BlobError, BlobRef, LCB2_CHUNK_BYTES, lcb2_ciphertext_len};
use myctx_types::{BlobId, StoreId, StoreName};
use secrecy::ExposeSecret as _;
use tokio::io::AsyncReadExt as _;

#[tokio::test]
async fn put_range_stat_verify_and_offline_recover_interop() -> Result<()> {
    let fx =
        TestLocalEncFixture::open_new("local-enc-crud", "local_enc", RecipientPolicy::PqRequired)
            .await?;
    let (root, store_name, store_id, store) = (&fx.root, &fx.store_name, fx.store_id, &fx.store);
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
        assert_eq!(put.size_bytes, payload.len() as u64);
        assert_eq!(
            put.stored_size_bytes,
            lcb2_ciphertext_len(payload.len() as u64)
        );
        let BlobRef::StoreV1 { store: s, blob_id } = &put.blob_ref else {
            anyhow::bail!("expected StoreV1 BlobRef");
        };
        assert_eq!(s, store_name);

        // Stat matches plaintext length
        let meta = store
            .stat(&put.blob_ref)
            .await?
            .context("stat must return Some")?;
        assert_eq!(meta.size_bytes, payload.len() as u64);

        // Full read
        let mut full = store
            .open_range(
                &put.blob_ref,
                0,
                None,
                Some(put.size_bytes),
                Some(&put.sha256_hex),
            )
            .await?;
        let mut got = Vec::new();
        full.reader.read_to_end(&mut got).await?;
        assert_eq!(got, payload);

        // Interior / cross-chunk range read when non-empty
        if payload.len() > 20 {
            let start = if payload.len() > chunk {
                (chunk - 17) as u64
            } else {
                5
            };
            let end = if payload.len() > chunk {
                (chunk + 31) as u64
            } else {
                14
            };
            let mut range = store
                .open_range(
                    &put.blob_ref,
                    start,
                    Some(end),
                    Some(put.size_bytes),
                    Some(&put.sha256_hex),
                )
                .await?;
            assert_eq!(range.content_length, end - start + 1);
            let mut slice = Vec::new();
            range.reader.read_to_end(&mut slice).await?;
            assert_eq!(slice, payload[start as usize..=end as usize]);
        }

        // verify_blob headers-only and full
        let hdr = store
            .verify_blob(*blob_id, Some(put.size_bytes), Some(&put.sha256_hex), true)
            .await?;
        assert!(!hdr.full_payload_verified);
        assert_eq!(hdr.store_id, store_id);
        assert_eq!(hdr.gen_id, 1);

        let full_rep = store
            .verify_blob(*blob_id, Some(put.size_bytes), Some(&put.sha256_hex), false)
            .await?;
        assert!(full_rep.full_payload_verified);
        assert_eq!(full_rep.plaintext_sha256_hex, put.sha256_hex);

        // The file of the blob and the key file are enough to read it.
        let (hh, jj) = blob_id.shard_components();
        let output_path = recovered_dir.join(blob_id.to_string());
        let info = run_recover_blob_offline(
            &RecoverBlobOfflineOptions {
                key_file: root.join("keys/gen-1.age"),
                store_id,
                blob_id: *blob_id,
                input_path: root
                    .join("blobs")
                    .join(hh)
                    .join(jj)
                    .join(blob_id.to_string()),
                output_path: output_path.clone(),
            },
            fx.identities.clone(),
        )?;
        assert_eq!(fs::read(output_path)?, payload);
        assert_eq!(info.gen_id, 1);
        assert_eq!(info.plaintext_sha256_hex, put.sha256_hex.as_str());
    }

    // .tmp/ must have zero leaked .part files
    let leftovers: Vec<_> = fs::read_dir(root.join(".tmp"))?.collect();
    assert!(leftovers.is_empty());

    Ok(())
}

#[tokio::test]
async fn an_interrupted_init_can_be_finished() -> Result<()> {
    let identity = age::pq::Identity::generate();
    let recipient = AgeRecipient::try_new(identity.to_public().to_string())?;
    let identities = AgeIdentities::parse(
        &identity.to_string().expose_secret().into(),
        ClassicalKeys::Refused,
    )?;
    let dir = TestTempDir::new("local-enc-interrupted")?;
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    let setup = KeySetupOptions {
        store_name: StoreName::try_new("local_enc")?,
        location: KeyLocation::Local {
            blob_dir: dir.path().to_path_buf(),
        },
        recipient_policy: RecipientPolicy::PqRequired,
        recipients: vec![recipient.clone()],
        has_pinned_keys: false,
        local_roots: Vec::new(),
    };
    let init = async || init_keys(&setup.store_name, setup.location.clone(), &recipient).await;

    // It stopped after it made the folders.
    ["keys", "blobs", ".tmp"].into_iter().try_for_each(|name| {
        fs::create_dir(dir.join(name))?;
        fs::set_permissions(dir.join(name), fs::Permissions::from_mode(0o700))
    })?;
    let first = init().await?;
    // It checks the name and the ID in the marker.
    let check_marker = || {
        LocalEncryptedGcStore::open(setup.store_name.clone(), dir.path(), first.store_id).map(drop)
    };
    check_marker()?;
    let key = fs::read(dir.join("keys/gen-1.age"))?;
    assert!(init().await.is_err());

    // It stopped before it wrote the marker. Another start must not replace the key.
    fs::remove_file(dir.join(".myctx-store"))?;
    assert!(init().await.is_err());
    assert_eq!(fs::read(dir.join("keys/gen-1.age"))?, key);
    assert!(
        !run_keys_inspect(&setup, 1, &identities)
            .await?
            .marker_present
    );

    let recovered = run_keys_init_recover_existing(&setup, &identities).await?;
    assert!(recovered.marker_created);
    check_marker()?;
    assert_eq!(recovered.store_id, first.store_id);
    assert_eq!(recovered.commitment, first.commitment);

    let inspected = run_keys_inspect(&setup, 1, &identities).await?;
    assert!(inspected.marker_present);
    assert_eq!(inspected.store_id, first.store_id);
    assert_eq!(inspected.commitment, first.commitment);
    let again = run_keys_init_recover_existing(&setup, &identities).await?;
    assert!(!again.marker_created);
    assert_eq!(again.store_id, first.store_id);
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

    // Missing root fails closed (serve NEVER auto-initializes)
    let missing_dir = TestTempDir::uncreated("local-enc-does-not-exist");
    let missing_cfg = LocalEncryptedOptions {
        blob_dir: missing_dir.path().to_path_buf(),
        ..fx.options.clone()
    };
    assert!(
        LocalEncryptedBlobStore::open(
            StoreName::try_new("local_enc")?,
            missing_cfg,
            &fx.identities
        )
        .await
        .is_err()
    );

    assert!(!missing_dir.path().exists());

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
    assert!(
        init_keys(&fx.store_name, location, &fx.recipient)
            .await
            .is_err()
    );
    assert!(!sha_root.join("keys").exists());
    assert!(!sha_root.join(".myctx-store").exists());

    Ok(())
}

#[tokio::test]
async fn gc_store_sorted_pagination_and_tmp_orphan_sweep() -> Result<()> {
    let fx = TestLocalEncFixture::open_new(
        "local-enc-gc-page",
        "local_enc",
        RecipientPolicy::PqRequired,
    )
    .await?;

    let mut expected_refs = HashSet::new();
    for i in 0..7u8 {
        let put = fx
            .store
            .put(Box::pin(Cursor::new(vec![i; 64])), 1024)
            .await?;
        assert!(expected_refs.insert(put.blob_ref));
    }

    // Plant a symlink inside blobs/00/00 and verify pagination skips it
    let fake_id = BlobId::now_v7();
    let (fhh, fjj) = fake_id.shard_components();
    let shard = fx.root.join("blobs").join(&fhh).join(&fjj);
    fs::create_dir_all(&shard)?;
    fs::set_permissions(&shard, fs::Permissions::from_mode(0o700))?;
    symlink(
        fx.root.join(".myctx-store"),
        shard.join(fake_id.to_string()),
    )?;

    // Open identity-free GcStore and paginate with page size 2
    let gc_store = LocalEncryptedGcStore::open(fx.store_name.clone(), &fx.root, fx.store_id)?;
    let mut cursor: Option<String> = None;
    let mut seen_keys = Vec::new();
    loop {
        let page = gc_store.list_page(cursor.as_deref(), 2).await?;
        page.entries.into_iter().for_each(|e| {
            assert!(
                expected_refs.remove(&e.blob_ref),
                "unexpected or duplicate blob"
            );
            seen_keys.push(e.key);
        });
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    assert!(expected_refs.is_empty(), "pagination skipped a blob");
    assert!(
        seen_keys.is_sorted_by(|a, b| a < b),
        "keys must be strictly sorted"
    );

    // .tmp/*.part orphan sweep with dry_run, future cutoff, and zero grace
    let part_path = fx.root.join(".tmp").join("orphan.part");
    fs::write(&part_path, b"partial-ciphertext")?;

    // Cutoff in the past (file appears to have future timestamp) -> skipped even at zero grace!
    let past_cutoff = SystemTime::now() - Duration::from_secs(3600);
    let future_stats = gc_store
        .sweep_tmp_orphans(Duration::ZERO, past_cutoff, false)
        .await?;
    assert_eq!(future_stats.scanned, 1);
    assert_eq!(future_stats.skipped_grace, 1);
    assert_eq!(future_stats.deleted, 0);
    assert!(part_path.exists());

    // Dry run past grace -> reports would_delete without deleting
    let later_cutoff = SystemTime::now() + Duration::from_secs(7200);
    let dry_stats = gc_store
        .sweep_tmp_orphans(Duration::from_secs(3600), later_cutoff, true)
        .await?;
    assert_eq!(dry_stats.would_delete, 1);
    assert_eq!(dry_stats.deleted, 0);
    assert!(part_path.exists());

    // Real sweep past grace -> deletes .part file
    let real_stats = gc_store
        .sweep_tmp_orphans(Duration::from_secs(3600), later_cutoff, false)
        .await?;
    assert_eq!(real_stats.deleted, 1);
    assert_eq!(real_stats.freed_bytes, 18);
    assert!(!part_path.exists());

    Ok(())
}

#[tokio::test]
async fn tamper_truncation_fifo_symlink_oversize_mount_replacement_and_readonly_rejected()
-> Result<()> {
    let fx = TestLocalEncFixture::open_new(
        "local-enc-hardening",
        "local_enc",
        RecipientPolicy::PqRequired,
    )
    .await?;

    // 1. Oversize put fails with PayloadTooLarge and cleans .tmp/
    let err = fx
        .store
        .put(Box::pin(Cursor::new(vec![b'X'; 512])), 128)
        .await
        .err()
        .context("oversized put must fail")?;
    assert!(matches!(err, BlobError::PayloadTooLarge(_)));
    assert!(fs::read_dir(fx.root.join(".tmp"))?.next().is_none());

    // 2. Store a valid blob, then test tamper / truncation / extension / metadata mismatch
    let payload = b"sensitive local encrypted payload bytes 0123456789".to_vec();
    let put = fx
        .store
        .put(Box::pin(Cursor::new(payload.clone())), 4096)
        .await?;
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
    let orig_ct = fs::read(&blob_path)?;

    // Mismatched expected_external_size and expected_sha256 fail closed
    assert!(
        fx.store
            .open_range(
                &put.blob_ref,
                0,
                None,
                Some(put.size_bytes + 1),
                Some(&put.sha256_hex)
            )
            .await
            .is_err()
    );
    assert!(
        fx.store
            .open_range(
                &put.blob_ref,
                0,
                None,
                Some(put.size_bytes),
                Some(&"0".repeat(64))
            )
            .await
            .is_err()
    );

    // Corrupted payload byte fails authentication
    let mut tampered_payload = orig_ct.clone();
    tampered_payload[0] ^= 0xFF;
    fs::write(&blob_path, &tampered_payload)?;
    assert!(
        fx.store
            .verify_blob(blob_id, Some(put.size_bytes), Some(&put.sha256_hex), false)
            .await
            .is_err()
    );

    // Corrupted footer byte fails authentication
    let mut tampered_footer = orig_ct.clone();
    let last = tampered_footer.len() - 1;
    tampered_footer[last] ^= 0xFF;
    fs::write(&blob_path, &tampered_footer)?;
    assert!(
        fx.store
            .verify_blob(blob_id, Some(put.size_bytes), Some(&put.sha256_hex), true)
            .await
            .is_err()
    );

    // Truncated file fails closed
    fs::write(&blob_path, &orig_ct[..orig_ct.len() - 10])?;
    assert!(fx.store.stat(&put.blob_ref).await.is_err());

    // Extended file fails closed
    let mut extended = orig_ct.clone();
    extended.push(0x42);
    fs::write(&blob_path, &extended)?;
    assert!(fx.store.stat(&put.blob_ref).await.is_err());

    // Restore valid ciphertext
    fs::write(&blob_path, &orig_ct)?;
    assert!(
        fx.store
            .verify_blob(blob_id, None, None, false)
            .await
            .is_ok()
    );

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
    if mkfifo_status.success() {
        let fifo_ref = BlobRef::StoreV1 {
            store: fx.store_name.clone(),
            blob_id: fifo_id,
        };
        let fifo_err = fx
            .store
            .open_range(&fifo_ref, 0, None, None, None)
            .await
            .err()
            .context("FIFO must be rejected")?;
        assert!(matches!(fifo_err, BlobError::Forbidden(_)));
    }

    // A restore as another user can leave a file that this program may not read. The error says so.
    fs::set_permissions(&blob_path, fs::Permissions::from_mode(0o000))?;
    let refused = fs::File::open(&blob_path).is_err();
    let unreadable = fx
        .store
        .open_range(&put.blob_ref, 0, None, None, None)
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
    let changed = registry
        .verify_local_stores_health()
        .err()
        .context("the check must fail when mount/inode changes even with identical marker")?;
    let shown = format!("{:#}", anyhow::Error::from(changed));
    assert!(shown.contains("mount/inode changed"), "{shown}");

    // 6. Pre-init local-qualify on nonexistent root passes and leaves it clean
    let preinit = TestTempDir::uncreated("local-enc-preinit-qualify");
    let report = run_local_filesystem_qualification(preinit.path(), true)?;
    assert!(report.passed, "pre-init qualify failed: {report:?}");
    assert!(!preinit.path().exists());

    Ok(())
}

#[tokio::test]
async fn local_qualify_probes_tmp_to_blobs_shard_and_cleans_up_artifacts() -> Result<()> {
    let fx = TestLocalEncFixture::open_new(
        "local-enc-qualify-cross",
        "local_enc",
        RecipientPolicy::PqRequired,
    )
    .await?;

    let report = run_local_filesystem_qualification(&fx.root, true)?;
    assert!(report.passed, "local-qualify failed: {report:?}");

    let blobs_check = report
        .checks
        .iter()
        .find(|c| c.name == "atomic_publish_blobs_and_fsync")
        .context("missing atomic_publish_blobs_and_fsync check")?;
    assert!(blobs_check.passed);
    assert!(
        blobs_check.detail.contains(".tmp") && blobs_check.detail.contains("blobs/.qualify-shard-"),
        "expected .tmp -> blobs/.qualify-shard- probe detail, got: {}",
        blobs_check.detail
    );

    let keys_check = report
        .checks
        .iter()
        .find(|c| c.name == "atomic_publish_keys_and_fsync")
        .context("missing atomic_publish_keys_and_fsync check")?;
    assert!(keys_check.passed);
    assert!(
        keys_check.detail.contains("keys"),
        "expected keys probe detail, got: {}",
        keys_check.detail
    );

    // Zero leftover qualification artifacts in root, .tmp/, blobs/, or keys/.
    [
        &fx.root,
        &fx.root.join(".tmp"),
        &fx.root.join("blobs"),
        &fx.root.join("keys"),
    ]
    .into_iter()
    .try_for_each(|dir| {
        fs::read_dir(dir)?.into_iter().try_for_each(|entry| {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            assert!(
                !name.contains("qualify"),
                "leftover qualification artifact {name:?} in {}",
                dir.display()
            );
            anyhow::Ok(())
        })?;
        anyhow::Ok(())
    })?;

    // Non-root: read-only blobs/ fails atomic_publish_blobs_and_fsync while still cleaning up.
    {
        use std::os::unix::fs::MetadataExt as _;
        if fs::metadata(&fx.root)?.uid() != 0 {
            let blobs_dir = fx.root.join("blobs");
            fs::set_permissions(&blobs_dir, fs::Permissions::from_mode(0o500))?;
            let ro_report = run_local_filesystem_qualification(&fx.root, true)?;
            fs::set_permissions(&blobs_dir, fs::Permissions::from_mode(0o700))?;
            assert!(!ro_report.passed);
            let failed_blobs = ro_report
                .checks
                .iter()
                .find(|c| c.name == "atomic_publish_blobs_and_fsync")
                .context("missing blobs check")?;
            assert!(!failed_blobs.passed);
            assert!(fs::read_dir(fx.root.join(".tmp"))?.next().is_none());
            fs::read_dir(&fx.root)?.into_iter().try_for_each(|entry| {
                let name = entry?.file_name().to_string_lossy().to_string();
                assert!(
                    !name.starts_with(".qualify-probe-"),
                    "leftover probe dir {name:?} after failed blobs check"
                );
                anyhow::Ok(())
            })?;
        }
    }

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
    assert!(
        tokio::time::timeout(Duration::from_millis(500), async {
            tokio::join!(put, async {
                while staged()? == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                anyhow::Ok(())
            })
        })
        .await
        .is_err()
    );
    assert_eq!(staged()?, 0);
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
