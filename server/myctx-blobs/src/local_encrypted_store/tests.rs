use std::collections::HashSet;
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use anyhow::{Context as _, Result};
use myctx_config::{FilesConfig, LocalEncryptedConfig, RecipientPolicy};
use myctx_types::blob::{BlobError, BlobRef, LCB2_CHUNK_BYTES, lcb2_ciphertext_len};
use myctx_types::{AgeRecipient, BlobId, StoreId, StoreName};
use secrecy::ExposeSecret as _;
use tokio::io::AsyncReadExt as _;

use super::store::{PutPublishTestHooks, put_with_resolved_gen_for_test};
use super::*;
use crate::blob_store::{BlobStore, BlobStoreGc};
use crate::crypto::{
    GenKekEnvelope, ParsedIdentities, decrypt_gen_kek_envelope_bootstrap,
    decrypt_lcb2_reader_to_writer, encrypt_gen_kek_envelope,
};
use crate::encrypted_store::{
    EnvelopeVersion, KeyEnvelopeBackend, ListedGenerations, resolve_write_gen_kek,
};
use crate::safe_fs::{MAINTENANCE_LOCK_FILE, create_root_dir_0700_and_sync_parent};
use crate::test_helpers::{TestLocalEncFixture, TestTempDir};

#[tokio::test]
async fn put_range_stat_verify_and_offline_recover_interop() -> Result<()> {
    let fx =
        TestLocalEncFixture::open_new("local-enc-crud", "local_enc", RecipientPolicy::PqRequired)
            .await?;
    let (root, store_name, store_id, pq_id, store) =
        (&fx.root, &fx.store_name, fx.store_id, &fx.pq_id, &fx.store);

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

        // Offline recovery interop using raw ciphertext file + keys/gen-1.age
        let (hh, jj) = blob_id.shard_components();
        let ct_path = root
            .join("blobs")
            .join(&hh)
            .join(&jj)
            .join(blob_id.to_string());
        let ct_bytes = fs::read(&ct_path)?;
        let gen1_bytes = fs::read(root.join("keys/gen-1.age"))?;
        let parsed_ids = ParsedIdentities::parse(pq_id.to_string().expose_secret(), false)?;
        let (_env, gen_kek, _comm) =
            decrypt_gen_kek_envelope_bootstrap(&gen1_bytes, &parsed_ids, Some(1))?;
        let mut recovered = Vec::new();
        let info = decrypt_lcb2_reader_to_writer(
            &mut Cursor::new(ct_bytes),
            &mut recovered,
            store_id,
            *blob_id,
            |g| {
                assert_eq!(g, 1);
                Ok(gen_kek.clone())
            },
        )?;
        assert_eq!(recovered, payload);
        assert_eq!(info.plaintext_sha256_hex, put.sha256_hex.as_str());
    }

    // .tmp/ must have zero leaked .part files
    let leftovers: Vec<_> = fs::read_dir(root.join(".tmp"))?.collect();
    assert!(leftovers.is_empty());

    Ok(())
}

#[tokio::test]
async fn interrupted_init_recovery_and_inspect_all_three_states() -> Result<()> {
    let store_name = StoreName::try_new("local_enc")?;
    let pq_id = age::pq::Identity::generate();
    let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
    let parsed_ids = ParsedIdentities::parse(pq_id.to_string().expose_secret(), false)?;
    let store_id = StoreId::now_v7();
    let (env, _kek, commitment) = GenKekEnvelope::generate(store_id, 1)?;
    let env_ct = encrypt_gen_kek_envelope(
        &env,
        std::slice::from_ref(&recipient),
        RecipientPolicy::PqRequired,
    )?;

    // State 1: empty interrupted root (dirs/lock exist, neither gen-1.age nor marker exists)
    let root1 = TestTempDir::uncreated("local-enc-interrupted-empty");
    let safe1 = create_root_dir_0700_and_sync_parent(root1.path())?;
    let _ = safe1.ensure_child_dir_0700("keys")?;
    let _ = safe1.ensure_child_dir_0700("blobs")?;
    let _ = safe1.ensure_child_dir_0700(".tmp")?;
    let _ = safe1.open_or_create_lock_file_0600(MAINTENANCE_LOCK_FILE)?;
    let marker1 =
        init_local_encrypted_store(root1.path(), &store_name, store_id, &env_ct, &[]).await?;
    assert_eq!(marker1.store_id, store_id);

    // Re-running init on completed store MUST fail closed
    assert!(
        init_local_encrypted_store(root1.path(), &store_name, StoreId::now_v7(), &env_ct, &[])
            .await
            .is_err()
    );

    // State 2: envelope-only root (keys/gen-1.age exists, .myctx-store missing)
    let root2 = TestTempDir::uncreated("local-enc-interrupted-envelope-only");
    let safe2 = create_root_dir_0700_and_sync_parent(root2.path())?;
    let keys2 = safe2.ensure_child_dir_0700("keys")?;
    let _ = safe2.ensure_child_dir_0700("blobs")?;
    let _ = safe2.ensure_child_dir_0700(".tmp")?;
    let _ = safe2.open_or_create_lock_file_0600(MAINTENANCE_LOCK_FILE)?;
    let backend2 = LocalKeyEnvelopeBackend::new(keys2);
    let _ = backend2.create_envelope_exclusive(1, &env_ct).await?;

    // Plain init MUST fail closed without overwriting keys/gen-1.age
    assert!(
        init_local_encrypted_store(root2.path(), &store_name, StoreId::now_v7(), &env_ct, &[])
            .await
            .is_err()
    );

    // Recover-existing writes missing marker and returns original store_id + commitment
    let rec =
        recover_existing_local_encrypted_store(root2.path(), &store_name, &parsed_ids, &[]).await?;
    assert!(rec.marker_created);
    assert_eq!(rec.marker.store_id, store_id);
    assert_eq!(rec.commitment, commitment);

    // State 3: completed-but-unconfigured root -> inspect + idempotent recover-existing
    let insp = inspect_local_encrypted_store(root2.path(), 1, &parsed_ids).await?;
    assert_eq!(insp.envelope.store_id, store_id);
    assert_eq!(insp.commitment, commitment);
    assert_eq!(insp.marker.as_ref().map(|m| m.store_id), Some(store_id));
    let rec_again =
        recover_existing_local_encrypted_store(root2.path(), &store_name, &parsed_ids, &[]).await?;
    assert!(!rec_again.marker_created);
    assert_eq!(rec_again.marker.store_id, store_id);

    Ok(())
}

#[tokio::test]
async fn rewrap_cas_enforces_version_and_local_qualify_passes() -> Result<()> {
    let fx =
        TestLocalEncFixture::open_new("local-enc-rewrap", "local_enc", RecipientPolicy::PqRequired)
            .await?;

    // Qualification passes on initialized store
    let qual = run_local_filesystem_qualification(&fx.root, true)?;
    assert!(qual.passed, "local-qualify failed: {qual:?}");

    // Rewrap CAS under maintenance lock
    let (backend, _lock) =
        open_local_key_envelope_backend_for_maintenance(&fx.root, &fx.store_name, fx.store_id)
            .await?;
    assert_eq!(
        backend.list_generations().await?,
        ListedGenerations {
            canonical: vec![1],
            non_canonical: vec![],
        }
    );
    let current = backend.read_envelope(1).await?;

    // Wrong expected SHA-256 must fail closed
    let wrong_ver = EnvelopeVersion::LocalSha256("0".repeat(64));
    assert!(
        backend
            .replace_envelope_cas(1, &wrong_ver, &current.bytes)
            .await
            .is_err()
    );

    // Re-encrypt to new identity + old identity and CAS-replace
    let pq_id2 = age::pq::Identity::generate();
    let rec2 = AgeRecipient::try_new(pq_id2.to_public().to_string())?;
    let parsed1 = ParsedIdentities::parse(fx.pq_id.to_string().expose_secret(), false)?;
    let (env, _kek, _comm) = decrypt_gen_kek_envelope_bootstrap(&current.bytes, &parsed1, Some(1))?;
    let rewrapped = encrypt_gen_kek_envelope(
        &env,
        &[fx.recipient.clone(), rec2],
        RecipientPolicy::PqRequired,
    )?;
    let new_ver = backend
        .replace_envelope_cas(1, &current.version, &rewrapped)
        .await?;
    assert_ne!(new_ver, current.version);

    // Verify new identity independently decrypts
    let parsed2 = ParsedIdentities::parse(pq_id2.to_string().expose_secret(), false)?;
    let reread = backend.read_envelope(1).await?;
    let (env2, _, _) = decrypt_gen_kek_envelope_bootstrap(&reread.bytes, &parsed2, Some(1))?;
    assert_eq!(env2.store_id, fx.store_id);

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
    let files_cfg = FilesConfig::try_default()?;

    // Missing root fails closed (serve NEVER auto-initializes)
    let missing_dir = TestTempDir::uncreated("local-enc-does-not-exist");
    let missing_cfg = LocalEncryptedConfig {
        blob_dir: missing_dir.path().to_path_buf(),
        encryption: fx.config.encryption.clone(),
    };
    assert!(
        LocalEncryptedBlobStore::open(
            StoreName::try_new("local_enc")?,
            missing_cfg,
            &files_cfg,
            &fx.identities_raw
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
    symlink(&fx.config.blob_dir, &link)?;
    let open_to_others = folder("open")?;
    fs::set_permissions(&open_to_others, fs::Permissions::from_mode(0o755))?;
    let plaintext = folder("plaintext")?;
    symlink("/nonexistent/target", plaintext.join("sha256"))?;
    [
        (link, "O_NOFOLLOW"),
        (open_to_others, "expected 0700"),
        (folder("empty")?, ".myctx-store"),
        (plaintext, "sha256"),
    ]
    .into_iter()
    .try_for_each(|(blob_dir, reason)| {
        let config = LocalEncryptedConfig {
            blob_dir,
            encryption: fx.config.encryption.clone(),
        };
        let error = LocalEncryptedDirs::open(&StoreName::try_new("local_enc")?, &config)
            .err()
            .with_context(|| format!("expected an error with {reason}"))?;
        assert!(format!("{error:#}").contains(reason), "{error:#}");
        anyhow::Ok(())
    })?;

    // Mismatched store_id fails closed
    let mut bad_id_cfg = fx.config.clone();
    bad_id_cfg.encryption.store_id = Some(StoreId::now_v7());
    assert!(
        LocalEncryptedBlobStore::open(
            StoreName::try_new("local_enc")?,
            bad_id_cfg,
            &files_cfg,
            &fx.identities_raw
        )
        .await
        .is_err()
    );

    // Renamed store_name: GcStore FAILS CLOSED, while runtime opener succeeds with warning
    let renamed = StoreName::try_new("renamed_store")?;
    assert!(LocalEncryptedGcStore::open(renamed.clone(), fx.config.clone()).is_err());
    let opened_renamed =
        LocalEncryptedBlobStore::open(renamed, fx.config.clone(), &files_cfg, &fx.identities_raw)
            .await?;
    assert_eq!(opened_renamed.marker().store_id, fx.store_id);

    // Presence of sha256 (even dangling symlink) fails closed before mutation
    let sha_root = TestTempDir::new("local-enc-has-sha256")?;
    fs::set_permissions(sha_root.path(), fs::Permissions::from_mode(0o700))?;
    symlink("/nonexistent/target", sha_root.join("sha256"))?;
    assert!(
        init_local_encrypted_store(
            sha_root.path(),
            &StoreName::try_new("local_enc")?,
            fx.store_id,
            b"dummy",
            &[],
        )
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
    let gc_store = LocalEncryptedGcStore::open(fx.store_name.clone(), fx.config.clone())?;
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
    let lock = gc_store.acquire_exclusive_lock().await?;

    // Cutoff in the past (file appears to have future timestamp) -> skipped even at zero grace!
    let past_cutoff = SystemTime::now() - Duration::from_secs(3600);
    let future_stats = gc_store
        .sweep_tmp_orphans(&lock, Duration::ZERO, past_cutoff, false)
        .await?;
    assert_eq!(future_stats.scanned, 1);
    assert_eq!(future_stats.skipped_grace, 1);
    assert_eq!(future_stats.deleted, 0);
    assert!(part_path.exists());

    // Dry run past grace -> reports would_delete without deleting
    let later_cutoff = SystemTime::now() + Duration::from_secs(7200);
    let dry_stats = gc_store
        .sweep_tmp_orphans(&lock, Duration::from_secs(3600), later_cutoff, true)
        .await?;
    assert_eq!(dry_stats.would_delete, 1);
    assert_eq!(dry_stats.deleted, 0);
    assert!(part_path.exists());

    // Real sweep past grace -> deletes .part file
    let real_stats = gc_store
        .sweep_tmp_orphans(&lock, Duration::from_secs(3600), later_cutoff, false)
        .await?;
    assert_eq!(real_stats.deleted, 1);
    assert_eq!(real_stats.freed_bytes, 18);
    assert!(!part_path.exists());

    drop(lock);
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

    // 4. LegacyReadOnly policy rejects puts
    let mut ro_cfg = fx.config.clone();
    ro_cfg.encryption.recipient_policy = RecipientPolicy::LegacyReadOnly;
    let ro_store = LocalEncryptedBlobStore::open(
        fx.store_name.clone(),
        ro_cfg,
        &FilesConfig::try_default()?,
        &fx.identities_raw,
    )
    .await?;
    let ro_err = ro_store
        .put(Box::pin(Cursor::new(b"nope".to_vec())), 1024)
        .await
        .err()
        .context("LegacyReadOnly must reject writes")?;
    assert!(matches!(ro_err, BlobError::Forbidden(_)));

    // 5. Mount-aware verify_health detects replaced directory inode
    fx.store.verify_health()?;
    let moved = TestTempDir::uncreated("local-enc-hardening-moved");
    fs::rename(&fx.root, moved.path())?;
    fs::create_dir_all(&fx.root)?;
    fs::set_permissions(&fx.root, fs::Permissions::from_mode(0o700))?;
    fs::copy(moved.join(".myctx-store"), fx.root.join(".myctx-store"))?;
    assert!(
        fx.store.verify_health().is_err(),
        "verify_health must fail when mount/inode changes even with identical marker"
    );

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
async fn maintenance_mutations_fail_closed_after_exclusive_lock_dropped() -> Result<()> {
    let fx = TestLocalEncFixture::open_new(
        "local-enc-lock-bound",
        "local_enc",
        RecipientPolicy::PqRequired,
    )
    .await?;
    fx.store
        .put(Box::pin(Cursor::new(b"lock-bound-blob".to_vec())), 1024)
        .await?;
    let listed = fx.store.list_page(None, 10).await?.entries;

    // 1. LocalEncryptedGcStore::delete_batch requires an active exclusive lock.
    let gc_store = LocalEncryptedGcStore::open(fx.store_name.clone(), fx.config.clone())?;
    assert!(
        gc_store.delete_batch(&listed).await.is_err(),
        "delete_batch without acquiring exclusive lock must fail closed"
    );
    let gc_lock = gc_store.acquire_exclusive_lock().await?;
    drop(gc_lock);
    assert!(
        gc_store.delete_batch(&listed).await.is_err(),
        "delete_batch after dropping exclusive lock must fail closed"
    );

    // 2. LocalKeyEnvelopeBackend opened for maintenance releases lock immediately when idle
    //    and fails closed if mutated after the guard is dropped.
    let (backend, maint_lock) =
        open_local_key_envelope_backend_for_maintenance(&fx.root, &fx.store_name, fx.store_id)
            .await?;
    let current = backend.read_envelope(1).await?;
    drop(maint_lock);

    // Dropping maint_lock while backend is idle must release flock immediately.
    let reacquired = gc_store
        .acquire_exclusive_lock_with_timeout(Duration::from_secs(1))
        .await?;
    drop(reacquired);

    assert!(
        backend
            .replace_envelope_cas(1, &current.version, &current.bytes)
            .await
            .is_err(),
        "replace_envelope_cas after dropping maintenance lock must fail closed"
    );

    Ok(())
}

#[tokio::test]
async fn init_and_recover_enforce_post_open_stage2_overlap_checks() -> Result<()> {
    let base = TestTempDir::new("local-enc-post-open-init-recover")?;
    let sibling_root = base.join("sibling_cas");
    fs::create_dir_all(&sibling_root)?;
    fs::set_permissions(&sibling_root, fs::Permissions::from_mode(0o755))?;

    let pq_id = age::pq::Identity::generate();
    let rec = AgeRecipient::try_new_pq(pq_id.to_public().to_string())?;
    let parsed_ids = ParsedIdentities::parse(pq_id.to_string().expose_secret(), false)?;
    let enc_name = StoreName::try_new("local_enc")?;
    let sib_name = StoreName::try_new("local")?;
    let store_id = StoreId::now_v7();
    let (env, _kek, _commit) = GenKekEnvelope::generate(store_id, 1)?;
    let env_ct = encrypt_gen_kek_envelope(&env, &[rec], RecipientPolicy::PqRequired)?;

    // 1. Newly created target nested inside a sibling store fails post-open validation
    //    without creating keys/, blobs/, .tmp/, .maintenance.lock, or .myctx-store.
    let nested_new = sibling_root.join("nested_new");
    let err_new = init_local_encrypted_store(
        &nested_new,
        &enc_name,
        store_id,
        &env_ct,
        &[(sib_name.clone(), sibling_root.clone())],
    )
    .await
    .err()
    .context("nested newly created target must fail post-open overlap check")?;
    assert!(
        format!("{err_new:#}").contains("post-open overlap check failed"),
        "unexpected error: {err_new:#}"
    );
    assert!(
        !nested_new.exists(),
        "failed post-open check must remove newly created empty leaf dir"
    );

    // 2. Existing non-0700 target aliasing a sibling store fails post-open validation
    //    BEFORE chmodding or creating store artifacts.
    let err_existing = init_local_encrypted_store(
        &sibling_root,
        &enc_name,
        store_id,
        &env_ct,
        &[(sib_name.clone(), sibling_root.clone())],
    )
    .await
    .err()
    .context("existing overlapping target must fail post-open overlap check")?;
    assert!(
        format!("{err_existing:#}").contains("post-open overlap check failed"),
        "unexpected error: {err_existing:#}"
    );
    assert_eq!(
        fs::metadata(&sibling_root)?.permissions().mode() & 0o777,
        0o755,
        "overlapping sibling directory permissions must not be mutated"
    );
    assert!(!sibling_root.join("keys").exists());
    assert!(!sibling_root.join(".myctx-store").exists());

    // 3. Disjoint newly created and existing targets succeed with sibling roots passed.
    let disjoint_new = base.join("disjoint_new");
    let m1 = init_local_encrypted_store(
        &disjoint_new,
        &enc_name,
        store_id,
        &env_ct,
        &[(sib_name.clone(), sibling_root.clone())],
    )
    .await?;
    assert_eq!(m1.store_id, store_id);

    let disjoint_existing = base.join("disjoint_existing");
    fs::create_dir_all(&disjoint_existing)?;
    fs::set_permissions(&disjoint_existing, fs::Permissions::from_mode(0o755))?;
    let m2 = init_local_encrypted_store(
        &disjoint_existing,
        &enc_name,
        store_id,
        &env_ct,
        &[(sib_name.clone(), sibling_root.clone())],
    )
    .await?;
    assert_eq!(m2.store_id, store_id);
    assert_eq!(
        fs::metadata(&disjoint_existing)?.permissions().mode() & 0o777,
        0o700
    );

    // 4. `recover_existing_local_encrypted_store` rejects an envelope-only
    //    root that overlaps a sibling (including via symlinked parent) BEFORE creating
    //    blobs/, .tmp/, .maintenance.lock, or .myctx-store.
    let env_only = base.join("env_only");
    fs::create_dir_all(env_only.join("keys"))?;
    fs::set_permissions(&env_only, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(env_only.join("keys"), fs::Permissions::from_mode(0o700))?;
    fs::write(env_only.join("keys/gen-1.age"), &env_ct)?;
    fs::set_permissions(
        env_only.join("keys/gen-1.age"),
        fs::Permissions::from_mode(0o600),
    )?;
    let parent_alias = base.join("parent_alias");
    symlink(base.path(), &parent_alias)?;

    let err_recover = recover_existing_local_encrypted_store(
        &parent_alias.join("env_only"),
        &enc_name,
        &parsed_ids,
        &[(sib_name.clone(), env_only.clone())],
    )
    .await
    .err()
    .context("overlapping recover target must fail post-open overlap check")?;
    assert!(
        format!("{err_recover:#}").contains("post-open overlap check failed"),
        "unexpected recover error: {err_recover:#}"
    );
    assert!(!env_only.join(".myctx-store").exists());
    assert!(!env_only.join("blobs").exists());
    assert!(!env_only.join(".tmp").exists());
    assert!(!env_only.join(MAINTENANCE_LOCK_FILE).exists());

    // 5. Recovery succeeds when sibling roots are disjoint.
    let rec_ok = recover_existing_local_encrypted_store(
        &env_only,
        &enc_name,
        &parsed_ids,
        &[(sib_name, sibling_root)],
    )
    .await?;
    assert!(rec_ok.marker_created);
    assert_eq!(rec_ok.envelope.store_id, store_id);
    assert!(env_only.join(".myctx-store").exists());

    Ok(())
}

#[tokio::test]
async fn put_cancellation_unlinks_staging_and_holds_shared_lock_until_blocking_publish_exits()
-> Result<()> {
    let fx = TestLocalEncFixture::open_new(
        "local-enc-put-cancel-lock",
        "local_enc",
        RecipientPolicy::PqRequired,
    )
    .await?;
    let (gen_id, gen_kek) = resolve_write_gen_kek(
        fx.store.store_name(),
        fx.store.store_config().encryption.recipient_policy,
        fx.store.key_runtime(),
        None,
    )?;
    let gc_store = fx.store.gc_store()?;

    // 1. Holding an exclusive maintenance lock MUST fail `put` closed before publishing.
    let excl = fx.store.acquire_exclusive_lock().await?;
    let put_err = fx
        .store
        .put(
            Box::pin(Cursor::new(b"blocked-by-exclusive".to_vec())),
            1024,
        )
        .await;
    assert!(
        put_err.is_err(),
        "put must fail closed while exclusive maintenance lock is held"
    );
    drop(excl);
    assert!(
        gc_store.list_page(None, 10).await?.entries.is_empty(),
        "failed put must not publish any blob"
    );
    assert!(
        fs::read_dir(fx.root.join(".tmp"))?.next().is_none(),
        "failed put must not leave .part staging files behind"
    );

    // 2. Cancelling the outer `put` future (and dropping caller's shared write lock) while
    //    the detached blocking publish holds its shared lock right BEFORE `publish_no_replace`:
    //    - exclusive maintenance CANNOT acquire `.maintenance.lock` while blocking task runs;
    //    - outer `tmp_guard` immediately unlinks `.part` on cancellation so the detached task
    //      cannot publish an orphaned blob;
    //    - once the detached task finishes, exclusive maintenance immediately succeeds.
    let caller_write_lock = fx.store.acquire_write_lock().await?;
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

    let store_for_task = fx.store.clone();
    let kek_for_task = gen_kek.clone();
    let task = tokio::spawn(async move {
        struct NotifyDone(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for NotifyDone {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take()
                    && tx.send(()).is_err()
                {
                    tracing::debug!("test completion receiver dropped");
                }
            }
        }
        let done_guard = NotifyDone(Some(done_tx));
        let hooks = PutPublishTestHooks {
            after_lock_before_publish: Some(Box::new(move || {
                let _done_guard = done_guard;
                assert!(entered_tx.send(()).is_ok());
                assert!(release_rx.recv().is_ok());
            })),
            after_publish_before_unlock: None,
        };
        put_with_resolved_gen_for_test(
            &store_for_task,
            Box::pin(Cursor::new(b"cancelled-before-publish".to_vec())),
            1024,
            gen_id,
            kek_for_task,
            hooks,
        )
        .await
    });

    entered_rx
        .await
        .context("blocking publish task did not reach pre-publish barrier")?;

    // Simulate request timeout/cancellation: abort outer future + drop caller's write lock.
    task.abort();
    assert!(matches!(task.await, Err(err) if err.is_cancelled()));
    drop(caller_write_lock);

    // Outer `tmp_guard` must have unlinked `.part` upon cancellation.
    assert!(
        fs::read_dir(fx.root.join(".tmp"))?.next().is_none(),
        "outer cancellation must unlink staged .part file immediately"
    );

    // Exclusive maintenance lock MUST STILL BE BLOCKED by the detached blocking publish fd!
    assert!(
        fx.store
            .acquire_exclusive_lock_with_timeout(Duration::from_millis(60))
            .await
            .is_err(),
        "exclusive maintenance lock must not overlap detached blocking publish"
    );

    // Release the blocking task and wait for its closure to finish and release `_publish_lock`.
    release_tx
        .send(())
        .map_err(|e| anyhow::anyhow!("failed releasing pre-publish barrier: {e}"))?;
    done_rx
        .await
        .context("pre-publish barrier cleanup did not complete")?;

    // Wait briefly for the blocking closure to unwind after dropping `done_guard` and verify
    // exclusive maintenance lock now succeeds cleanly, with ZERO blobs published.
    let excl_after = fx
        .store
        .acquire_exclusive_lock_with_timeout(Duration::from_secs(2))
        .await?;
    drop(excl_after);
    assert!(
        gc_store.list_page(None, 10).await?.entries.is_empty(),
        "cancelled put before publish must not publish any blob"
    );
    assert!(
        fs::read_dir(fx.root.join(".tmp"))?.next().is_none(),
        "cancelled put must leave .tmp/ empty"
    );

    // 3. Cancelling the outer `put` future (and dropping caller's shared write lock) mid-publish
    //    AFTER `publish_no_replace_and_sync` has run, before blocking closure returns:
    //    exclusive maintenance MUST STILL BE BLOCKED until the blocking closure exits!
    let caller_write_lock2 = fx.store.acquire_write_lock().await?;
    let (entered2_tx, entered2_rx) = tokio::sync::oneshot::channel::<()>();
    let (release2_tx, release2_rx) = std::sync::mpsc::channel::<()>();

    let store_for_task2 = fx.store.clone();
    let kek_for_task2 = gen_kek.clone();
    let task2 = tokio::spawn(async move {
        let hooks = PutPublishTestHooks {
            after_lock_before_publish: None,
            after_publish_before_unlock: Some(Box::new(move || {
                assert!(entered2_tx.send(()).is_ok());
                assert!(release2_rx.recv().is_ok());
            })),
        };
        put_with_resolved_gen_for_test(
            &store_for_task2,
            Box::pin(Cursor::new(b"cancelled-mid-publish".to_vec())),
            1024,
            gen_id,
            kek_for_task2,
            hooks,
        )
        .await
    });

    entered2_rx
        .await
        .context("blocking publish task did not reach post-publish barrier")?;

    task2.abort();
    assert!(matches!(task2.await, Err(err) if err.is_cancelled()));
    drop(caller_write_lock2);

    assert!(
        fx.store
            .acquire_exclusive_lock_with_timeout(Duration::from_millis(60))
            .await
            .is_err(),
        "exclusive maintenance lock must not overlap mid-publish blocking task"
    );

    release2_tx
        .send(())
        .map_err(|e| anyhow::anyhow!("failed releasing post-publish barrier: {e}"))?;

    let excl_after2 = fx
        .store
        .acquire_exclusive_lock_with_timeout(Duration::from_secs(2))
        .await?;
    drop(excl_after2);

    Ok(())
}

#[tokio::test]
async fn local_list_generations_records_non_regular_canonical_names_in_non_canonical() -> Result<()>
{
    let fx = TestLocalEncFixture::open_new(
        "local-enc-list-nonreg",
        "local_enc",
        RecipientPolicy::PqRequired,
    )
    .await?;

    // Create a directory and a symlink with canonical `gen-<N>.age` names inside `keys/`.
    fs::create_dir(fx.root.join("keys/gen-9.age"))?;
    symlink("/nonexistent/gen-12.age", fx.root.join("keys/gen-12.age"))?;

    let backend = fx.store.key_envelope_backend();
    let listed = backend.list_generations().await?;
    assert_eq!(listed.canonical, vec![1]);
    assert_eq!(
        listed.non_canonical,
        vec![
            "gen-12.age (non-regular)".to_string(),
            "gen-9.age (non-regular)".to_string(),
        ]
    );
    Ok(())
}
