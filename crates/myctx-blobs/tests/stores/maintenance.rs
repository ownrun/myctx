use std::fs;
use std::os::unix::{ffi::OsStrExt as _, fs::PermissionsExt as _};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use myctx_age_keys::{AgeIdentities, AgeRecipient, ClassicalKeys};
use myctx_blobs::maintenance::{
    NewKeyCheck, RecoverBlobFromFileOptions, RecoverBlobFromStoreOptions, add_generation,
    finish_init, init_keys, inspect_key, recover_blob_from_file, recover_blob_from_store,
    rewrap_keys,
};
use myctx_blobs::options::{
    EncryptedStoreOptions, EncryptionOptions, KeyLocation, KeySetupOptions, LocalEncryptedOptions,
    MaintenanceOptions, RecipientPolicy,
};
use myctx_blobs::{BlobStore as _, EncryptedStore};
use myctx_test_basics::TestTempDir;
use myctx_test_stores::{
    MockS3Server, TestLocalEncFixture, test_encryption_options, test_s3_credentials,
    test_s3_location, test_s3_store_options,
};
use myctx_types::{BlobId, BlobRef, GenerationCommitment, GenerationId, StoreId, StoreName};
use secrecy::ExposeSecret as _;

use crate::assert_refused;

fn parsed(id: &age::pq::Identity) -> Result<AgeIdentities> {
    Ok(AgeIdentities::parse(
        &id.to_string().expose_secret().into(),
        ClassicalKeys::Refused,
    )?)
}

fn recipient(id: &age::pq::Identity) -> Result<AgeRecipient> {
    Ok(AgeRecipient::try_new(id.to_public().to_string())?)
}

/// A store without keys. No other local store is configured.
fn new_store(
    store_name: &str,
    location: KeyLocation,
    key: &AgeRecipient,
) -> Result<KeySetupOptions> {
    let store_name = StoreName::parse_strict(store_name)?;
    let local_roots = match &location {
        KeyLocation::Local { blob_dir } => vec![(store_name.clone(), blob_dir.clone())],
        KeyLocation::S3 { .. } => Vec::new(),
    };
    Ok(KeySetupOptions {
        store_name,
        location,
        recipient_policy: RecipientPolicy::PqRequired,
        recipients: vec![key.clone()],
        local_roots,
    })
}

fn new_s3_store(mock: &MockS3Server, key: &AgeRecipient) -> Result<KeySetupOptions> {
    let location = KeyLocation::S3 {
        location: Box::new(test_s3_location(&mock.endpoint(), mock.bucket(), "prod")?),
        credentials: test_s3_credentials("AKIAUNIT", "secretunit"),
    };
    new_store("myb2", location, key)
}

fn new_local_store(blob_dir: &Path, key: &AgeRecipient) -> Result<KeySetupOptions> {
    let blob_dir = blob_dir.to_path_buf();
    new_store("local_enc", KeyLocation::Local { blob_dir }, key)
}

fn s3_store(mock: &MockS3Server, encryption: EncryptionOptions) -> Result<MaintenanceOptions> {
    let location = test_s3_location(&mock.endpoint(), mock.bucket(), "prod")?;
    Ok(MaintenanceOptions {
        store_name: StoreName::parse_strict("myb2")?,
        store: EncryptedStoreOptions::S3 {
            store: Box::new(test_s3_store_options(location, encryption)),
            credentials: test_s3_credentials("AKIAUNIT", "secretunit"),
        },
    })
}

fn local_store(blob_dir: &Path, encryption: EncryptionOptions) -> Result<MaintenanceOptions> {
    Ok(MaintenanceOptions {
        store_name: StoreName::parse_strict("local_enc")?,
        store: EncryptedStoreOptions::Local(Box::new(LocalEncryptedOptions {
            blob_dir: blob_dir.to_path_buf(),
            encryption,
            max_bytes_in_memory: 1024 * 1024,
        })),
    })
}

async fn open_store(
    options: &MaintenanceOptions,
    identities: &AgeIdentities,
) -> Result<EncryptedStore> {
    Ok(EncryptedStore::open(
        options.store_name.clone(),
        options.store.clone(),
        identities,
    )
    .await?)
}

async fn new_local_fixture(label: &str) -> Result<TestLocalEncFixture> {
    TestLocalEncFixture::open_new(label, "local_enc", RecipientPolicy::PqRequired).await
}

/// The store of the fixture, with generation 1 only.
fn generation_1(fx: &TestLocalEncFixture) -> MaintenanceOptions {
    MaintenanceOptions {
        store_name: fx.store_name.clone(),
        store: EncryptedStoreOptions::Local(Box::new(fx.options.clone())),
    }
}

/// What the settings say about generation 1.
fn commitment_1(fx: &TestLocalEncFixture) -> Result<GenerationCommitment> {
    let pinned = fx.options.encryption.generation(GenerationId::FIRST);
    Ok(pinned.context("generation 1")?.commitment.clone())
}

/// Saves `contents` and returns where the encrypted file is.
async fn put_file(fx: &TestLocalEncFixture, contents: &'static [u8]) -> Result<(BlobId, PathBuf)> {
    let put = fx.store.put(Box::pin(contents), 1024).await?;
    let BlobRef::StoreV1 { blob_id, .. } = put.blob_ref else {
        anyhow::bail!("expected StoreV1");
    };
    let (hh, jj) = blob_id.shard_components();
    let folder = fx.root.join("blobs").join(hh).join(jj);
    Ok((blob_id, folder.join(blob_id.to_string())))
}

#[tokio::test]
async fn recover_blob_offline_refuses_existing_output_and_writes_0600_atomically() -> Result<()> {
    let dir = TestTempDir::new("lc-recover-unit")?;

    let plaintext = b"offline disaster recovery test payload 0123456789";
    let fx = new_local_fixture("lc-recover-store").await?;
    let store_id = fx.store_id;
    let (blob_id, blob_file) = put_file(&fx, plaintext).await?;
    let blob_ct = fs::read(blob_file)?;

    let key_file = fx.root.join("keys/gen-1.age");
    let input_file = dir.join("blob.lcb2");
    let output_file = dir.join("recovered.bin");
    fs::write(&input_file, &blob_ct)?;

    // 1. A file that exists stays as it is, also if it is `--input`.
    let other = dir.join("other.bin");
    fs::write(&other, b"other")?;
    let existing = recover_blob_from_file(
        &RecoverBlobFromFileOptions {
            key_file: key_file.clone(),
            store_id,
            commitment: None,
            blob_id,
            input_path: input_file.clone(),
            output_path: other.clone(),
        },
        fx.identities.clone(),
    );
    assert_refused(existing, "already exists; refusing to overwrite");
    assert_eq!(fs::read(&other)?, b"other");
    let same = recover_blob_from_file(
        &RecoverBlobFromFileOptions {
            key_file: key_file.clone(),
            store_id,
            commitment: None,
            blob_id,
            input_path: input_file.clone(),
            output_path: input_file.clone(),
        },
        fx.identities.clone(),
    );
    assert_refused(same, "already exists; refusing to overwrite");
    assert_eq!(fs::read(&input_file)?, blob_ct);
    let bad_name = recover_blob_from_file(
        &RecoverBlobFromFileOptions {
            key_file: key_file.clone(),
            store_id,
            commitment: None,
            blob_id,
            input_path: input_file.clone(),
            output_path: dir.join(std::ffi::OsStr::from_bytes(b"\xff")),
        },
        fx.identities.clone(),
    );
    assert_refused(bad_name, "a file name in UTF-8");

    // 2. Corrupted blob fails AND leaves zero partial/output files behind!
    let bad_input = dir.join("bad.lcb2");
    let mut bad_ct = blob_ct;
    bad_ct[5] ^= 0xFF;
    fs::write(&bad_input, &bad_ct)?;
    let bad_res = recover_blob_from_file(
        &RecoverBlobFromFileOptions {
            key_file: key_file.clone(),
            store_id,
            commitment: None,
            blob_id,
            input_path: bad_input,
            output_path: output_file.clone(),
        },
        fx.identities.clone(),
    );
    assert_refused(bad_res, "LCB2 record authentication failed");
    assert!(!output_file.exists());
    let partials = || -> Result<usize> {
        Ok(fs::read_dir(dir.path())?
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".partial-"))
            .count())
    };
    assert_eq!(partials()?, 0);

    // 3. Valid recovery writes exact plaintext with mode 0600 on Unix! The folder can be a link.
    let link = dir.join("link");
    std::os::unix::fs::symlink(dir.path(), &link)?;
    let info = recover_blob_from_file(
        &RecoverBlobFromFileOptions {
            key_file,
            store_id,
            commitment: Some(commitment_1(&fx)?),
            blob_id,
            input_path: input_file,
            output_path: link.join("recovered.bin"),
        },
        fx.identities.clone(),
    )?;
    assert_eq!(info.plaintext_len, plaintext.len() as u64);
    assert_eq!(fs::read(&output_file)?, plaintext);
    assert_eq!(partials()?, 0);
    let mode = fs::metadata(&output_file)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "recovered plaintext must have mode 0600");
    Ok(())
}

#[tokio::test]
async fn offline_recovery_says_which_key_is_needed() -> Result<()> {
    let dir = TestTempDir::new("lc-recover-key")?;
    let fx = new_local_fixture("lc-recover-key-store").await?;
    let (blob_id, input_path) = put_file(&fx, b"payload").await?;
    add_generation(&generation_1(&fx), None).await?;

    let key = |name: &str| fx.root.join("keys").join(name);
    let sized_key = |size: usize| -> Result<PathBuf> {
        let path = fx.root.join(format!("{size}.age"));
        fs::write(&path, vec![0; size])?;
        Ok(path)
    };
    let (longest, too_long) = (sized_key(64 * 1024)?, sized_key(64 * 1024 + 1)?);
    let other_generation = format!(
        "with key file {}: blob requires generation 1, but the key file contains generation 2",
        key("gen-2.age").display()
    );
    let expected = commitment_1(&fx)?;
    let size_refused = format!("key file {} exceeds maximum size", too_long.display());
    [
        (
            key("gen-2.age"),
            fx.store_id,
            None,
            other_generation.as_str(),
        ),
        // Another key than the settings say, as if somebody had replaced the file.
        (
            key("gen-2.age"),
            fx.store_id,
            Some(expected),
            "commitment mismatch",
        ),
        (
            key("gen-1.age"),
            StoreId::now_v7(),
            None,
            "key file store_id mismatch",
        ),
        (longest, fx.store_id, None, "invalid age ciphertext header"),
        (too_long, fx.store_id, None, &size_refused),
    ]
    .into_iter()
    .try_for_each(|(key_file, store_id, commitment, reason)| {
        let options = RecoverBlobFromFileOptions {
            key_file,
            store_id,
            commitment,
            blob_id,
            input_path: input_path.clone(),
            output_path: dir.join("recovered.bin"),
        };
        assert_refused(
            recover_blob_from_file(&options, fx.identities.clone()),
            reason,
        );
        // Not even a `.partial-` file.
        assert_eq!(fs::read_dir(dir.path())?.count(), 0, "{reason}");
        Ok(())
    })
}

#[tokio::test]
async fn keys_rewrap_roundtrip_check_blocks_wrong_recipient_and_escape_hatch_allows() -> Result<()>
{
    let mock = MockS3Server::start("rewrap-check-bucket").await?;
    let id1 = age::pq::Identity::generate();
    let id_unrelated = age::pq::Identity::generate();
    let parsed_id1 = parsed(&id1)?;
    let parsed_unrelated = parsed(&id_unrelated)?;

    let bootstrap = new_s3_store(&mock, &recipient(&id1)?)?;
    let init = init_keys(&bootstrap, Some(&parsed_id1)).await?;

    // `keys rewrap` to the key of `id_unrelated` while holding ONLY `id1`:
    // - default (`skip_roundtrip_check = false`) MUST FAIL BEFORE PUT (preserving gen-1.age intact!)
    let cli_bundle = s3_store(
        &mock,
        test_encryption_options(
            init.store_id,
            &[&init.commitment],
            &[&recipient(&id_unrelated)?],
        ),
    )?;
    let before_bytes = mock
        .get_raw_object("prod/keys/gen-1.age")
        .context("missing gen-1.age")?;
    assert_refused(
        rewrap_keys(&cli_bundle, None, &parsed_id1, NewKeyCheck::SameIdentities).await,
        "round-trip verification failed",
    );
    assert_eq!(
        mock.get_raw_object("prod/keys/gen-1.age").as_deref(),
        Some(before_bytes.as_slice()),
        "a refused rewrap must not overwrite S3 gen-1.age"
    );

    // With `--skip-roundtrip-check` escape hatch, rewrap succeeds and `id_unrelated` can open it.
    let out = rewrap_keys(&cli_bundle, None, &parsed_id1, NewKeyCheck::Skip).await?;
    assert_eq!(out.rewrapped.len(), 1);
    let inspected = inspect_key(&bootstrap, GenerationId::FIRST, &parsed_unrelated).await?;
    assert_eq!(inspected.commitment, init.commitment);
    assert_refused(
        inspect_key(&bootstrap, GenerationId::FIRST, &parsed_id1).await,
        "failed to decrypt key file",
    );
    Ok(())
}

#[tokio::test]
async fn a_new_key_that_its_owner_cannot_open_is_not_saved() -> Result<()> {
    let base = TestTempDir::new("lc-unrelated-key")?;
    let mock = MockS3Server::start("unrelated-key-bucket").await?;
    let key = recipient(&age::pq::Identity::generate())?;
    let unrelated = parsed(&age::pq::Identity::generate())?;
    let reason = "so it was not saved";

    let folder = base.join("enc");
    let local = new_local_store(&folder, &key)?;
    assert_refused(init_keys(&local, Some(&unrelated)).await, reason);
    assert!(!folder.exists());

    let s3 = new_s3_store(&mock, &key)?;
    assert_refused(init_keys(&s3, Some(&unrelated)).await, reason);
    assert!(mock.list_keys().is_empty());

    let first = init_keys(&s3, None).await?;
    let encryption = test_encryption_options(first.store_id, &[&first.commitment], &[&key]);
    let options = s3_store(&mock, encryption)?;
    assert_refused(add_generation(&options, Some(&unrelated)).await, reason);
    assert_eq!(mock.list_keys(), ["prod/keys/gen-1.age"]);
    Ok(())
}

#[tokio::test]
async fn the_keys_of_a_read_only_store_are_never_written() -> Result<()> {
    let mock = MockS3Server::start("read-only-bucket").await?;
    let id = age::pq::Identity::generate();
    let (key, identities) = (recipient(&id)?, parsed(&id)?);
    let setup = new_s3_store(&mock, &key)?;
    let init = init_keys(&setup, None).await?;

    let recipient_policy = RecipientPolicy::LegacyReadOnly;
    let setup = KeySetupOptions {
        recipient_policy,
        ..setup
    };
    let encryption = EncryptionOptions {
        recipient_policy,
        ..test_encryption_options(init.store_id, &[&init.commitment], &[&key])
    };
    let options = s3_store(&mock, encryption)?;
    mock.reset_request_count();
    assert_refused(
        init_keys(&setup, None).await,
        "\"legacy-read-only\" and cannot be initialized",
    );
    assert_refused(
        rewrap_keys(&options, None, &identities, NewKeyCheck::SameIdentities).await,
        "\"legacy-read-only\" and cannot be rewrapped",
    );
    assert_refused(
        add_generation(&options, None).await,
        "\"legacy-read-only\" and cannot mint new generations",
    );
    assert_eq!(mock.request_count(), 0);
    Ok(())
}

#[tokio::test]
async fn keys_rotate_gen_init_honors_min_next_gen_and_rejects_noncanonical_key_names() -> Result<()>
{
    let mock = MockS3Server::start("rotate-init-bucket").await?;

    let id1 = age::pq::Identity::generate();
    let key1 = recipient(&id1)?;
    let parsed_id1 = parsed(&id1)?;

    let boot = new_s3_store(&mock, &key1)?;
    let init = init_keys(&boot, Some(&parsed_id1)).await?;

    // Put a higher retired key `gen-4.age` in S3 AND set `min_next_gen = 3` in config ->
    // next_id MUST be max(3, 4 + 1) = 5, new min_next_gen = 6!
    mock.put_raw_object("prod/keys/gen-4.age", b"retired-placeholder".to_vec());
    let encryption = EncryptionOptions {
        min_next_gen: 3,
        ..test_encryption_options(init.store_id, &[&init.commitment], &[&key1])
    };
    let bundle = s3_store(&mock, encryption)?;
    let out = add_generation(&bundle, Some(&parsed_id1)).await?;
    assert_eq!(out.gen_id.get(), 5);
    assert_eq!(out.min_next_gen, 6);
    assert_eq!(out.location, "s3://rotate-init-bucket/prod/keys/gen-5.age");
    assert!(out.roundtrip_verified);

    // Non-canonical leading-zero key `gen-07.age` MUST fail closed!
    mock.put_raw_object("prod/keys/gen-07.age", b"ambiguous".to_vec());
    assert_refused(
        add_generation(&bundle, Some(&parsed_id1)).await,
        "gen-07.age",
    );
    Ok(())
}

#[tokio::test]
async fn local_keys_rotate_gen_init_fails_closed_on_non_regular_canonical_key_entry() -> Result<()>
{
    use std::os::unix::fs::symlink;

    let fx = new_local_fixture("lc-rotate-local-nonreg").await?;
    let bundle = generation_1(&fx);

    // 1. Directory named `gen-9.age` inside `keys/` MUST fail rotation closed (never skipped).
    let dir_entry = fx.root.join("keys/gen-9.age");
    fs::create_dir(&dir_entry)?;
    assert_refused(
        add_generation(&bundle, Some(&fx.identities)).await,
        "gen-9.age (non-regular)",
    );
    assert!(
        !fx.root.join("keys/gen-2.age").exists(),
        "failed rotation must not publish gen-2.age"
    );
    fs::remove_dir(&dir_entry)?;

    // 2. Symlink named `gen-9.age` (even dangling) inside `keys/` MUST also fail closed.
    let sym_entry = fx.root.join("keys/gen-9.age");
    symlink("/nonexistent/gen-9.age", &sym_entry)?;
    assert_refused(
        add_generation(&bundle, Some(&fx.identities)).await,
        "gen-9.age (non-regular)",
    );
    assert!(
        !fx.root.join("keys/gen-2.age").exists(),
        "failed rotation must not publish gen-2.age"
    );
    fs::remove_file(&sym_entry)?;

    // 3. Removing the bogus entry allows normal rotation to mint `gen-2.age`.
    let out = add_generation(&bundle, Some(&fx.identities)).await?;
    assert_eq!(out.gen_id.get(), 2);
    assert_eq!(out.min_next_gen, 3);
    assert!(fx.root.join("keys/gen-2.age").is_file());
    Ok(())
}

#[tokio::test]
async fn recover_blob_from_s3_streams_verifies_0600_and_refuses_clobber() -> Result<()> {
    let dir = TestTempDir::new("lc-recover-s3-unit")?;

    let mock = MockS3Server::start("recover-s3-unit").await?;
    let id1 = age::pq::Identity::generate();
    let key1 = recipient(&id1)?;
    let parsed_id1 = parsed(&id1)?;

    let boot = new_s3_store(&mock, &key1)?;
    let init = init_keys(&boot, Some(&parsed_id1)).await?;

    let bundle = s3_store(
        &mock,
        test_encryption_options(init.store_id, &[&init.commitment], &[&key1]),
    )?;

    let store = open_store(&bundle, &parsed_id1).await?;
    let payload = b"direct S3 streaming recovery unit payload 0123456789abcdef".to_vec();
    let put = store
        .put(Box::pin(std::io::Cursor::new(payload.clone())), 1024 * 1024)
        .await?;
    let BlobRef::StoreV1 { blob_id, .. } = put.blob_ref else {
        anyhow::bail!("expected StoreV1");
    };

    let out_path = dir.join("recovered-s3.bin");
    let info = recover_blob_from_store(
        &bundle,
        parsed_id1.clone(),
        &RecoverBlobFromStoreOptions {
            blob_id,
            output_path: out_path.clone(),
        },
    )
    .await?;
    assert_eq!(info.store_id, init.store_id);
    assert_eq!(info.gen_id.get(), 1);
    assert_eq!(info.blob_id, blob_id);
    assert_eq!(info.plaintext_len, payload.len() as u64);
    assert_eq!(info.plaintext_sha256_hex, put.sha256_hex.as_str());
    assert_eq!(fs::read(&out_path)?, payload);
    let mode = fs::metadata(&out_path)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // A file that exists stays as it is.
    let other = dir.join("other.bin");
    fs::write(&other, b"other")?;
    let existing = recover_blob_from_store(
        &bundle,
        parsed_id1.clone(),
        &RecoverBlobFromStoreOptions {
            blob_id,
            output_path: other.clone(),
        },
    )
    .await;
    assert_refused(existing, "already exists; refusing to overwrite");
    assert_eq!(fs::read(&other)?, b"other");
    Ok(())
}

#[tokio::test]
async fn an_interrupted_init_can_be_finished() -> Result<()> {
    let base = TestTempDir::new("lc-interrupted-init")?;
    let root = base.join("enc");
    let id = age::pq::Identity::generate();
    let identities = parsed(&id)?;
    let setup = new_local_store(&root, &recipient(&id)?)?;
    let init = async || init_keys(&setup, Some(&identities)).await;

    // It stopped after it made the folders.
    ["", "keys", "blobs", ".tmp"]
        .into_iter()
        .try_for_each(|name| {
            fs::create_dir(root.join(name))?;
            fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o700))
        })?;
    let first = init().await?;
    assert_eq!((first.gen_id.get(), first.min_next_gen), (1, 2));
    assert!(first.roundtrip_verified);
    let check_marker = async |name: Option<&StoreName>| -> Result<()> {
        let inspected = inspect_key(&setup, GenerationId::FIRST, &identities).await?;
        assert_eq!(inspected.store_id, first.store_id);
        assert_eq!(inspected.commitment, first.commitment);
        assert_eq!(inspected.marker_initial_store_name.as_ref(), name);
        Ok(())
    };
    check_marker(Some(&setup.store_name)).await?;
    let key = fs::read(root.join("keys/gen-1.age"))?;
    assert_refused(init().await, "already initialized");

    // It stopped before it wrote the marker. Another start must not replace the key.
    fs::remove_file(root.join(".myctx-store"))?;
    assert_refused(init().await, "(interrupted init)");
    assert_eq!(fs::read(root.join("keys/gen-1.age"))?, key);
    check_marker(None).await?;

    let recovered = finish_init(&setup, &identities).await?;
    assert!(recovered.marker_created);
    assert_eq!(recovered.store_id, first.store_id);
    assert_eq!(recovered.commitment, first.commitment);
    check_marker(Some(&setup.store_name)).await?;

    let again = finish_init(&setup, &identities).await?;
    assert!(!again.marker_created);
    assert_eq!(again.store_id, first.store_id);
    assert_eq!(again.commitment, first.commitment);

    // The key file of another store, which the same person can open.
    let other_root = base.join("other");
    let other = new_local_store(&other_root, &recipient(&id)?)?;
    init_keys(&other, Some(&identities)).await?;
    fs::copy(
        other_root.join("keys/gen-1.age"),
        root.join("keys/gen-1.age"),
    )?;
    let reason = "does not match keys/gen-1.age";
    assert_refused(finish_init(&setup, &identities).await, reason);
    let inspected = inspect_key(&setup, GenerationId::FIRST, &identities).await;
    assert_refused(inspected, reason);
    Ok(())
}

#[tokio::test]
async fn local_encrypted_keys_rewrap_verify_identity_and_rotate_gen_init() -> Result<()> {
    let fx = new_local_fixture("lc-local-rewrap").await?;
    let id2 = age::pq::Identity::generate();
    let id_unrelated = age::pq::Identity::generate();
    let key2 = recipient(&id2)?;
    let parsed_id2 = parsed(&id2)?;

    // Mint gen 2 via `rotate-gen --init-only`
    let g1_bundle = generation_1(&fx);
    let g2 = add_generation(&g1_bundle, Some(&fx.identities)).await?;
    assert_eq!(g2.gen_id.get(), 2);
    assert_eq!(g2.min_next_gen, 3);
    assert!(g2.roundtrip_verified);

    // Non-canonical `gen-07.age` in local `keys/` MUST fail closed on `rotate-gen --init-only`!
    let bad_key = fx.root.join("keys/gen-07.age");
    fs::write(&bad_key, b"ambiguous")?;
    fs::set_permissions(&bad_key, fs::Permissions::from_mode(0o600))?;
    assert_refused(
        add_generation(&g1_bundle, Some(&fx.identities)).await,
        "gen-07.age",
    );
    fs::remove_file(&bad_key)?;

    // Staged Step 1 rewrap: recipients = [key1, key2].
    let staged = |recipients: &[&AgeRecipient]| {
        let commitments = [&fx.commitment, &g2.commitment];
        let encryption = EncryptionOptions {
            active_gen: GenerationId::try_from(2)?,
            ..test_encryption_options(fx.store_id, &commitments, recipients)
        };
        local_store(&fx.root, encryption)
    };
    let staged_bundle = staged(&[&fx.recipient, &key2])?;

    // Passing `--verify-identity` pointing to `id_unrelated` MUST FAIL before modifying disk,
    // even though `--identity` (`id1`) CAN decrypt `[key1, key2]`!
    let g1_before = fs::read(fx.root.join("keys/gen-1.age"))?;
    let verify = parsed(&id_unrelated)?;
    assert_refused(
        rewrap_keys(
            &staged_bundle,
            None,
            &fx.identities,
            NewKeyCheck::Only(&verify),
        )
        .await,
        "--verify-identity check failed",
    );
    assert_eq!(
        fs::read(fx.root.join("keys/gen-1.age"))?,
        g1_before,
        "failed --verify-identity must not mutate gen-1.age"
    );

    // Passing `--verify-identity id2` succeeds across BOTH generations
    let out_step1 = rewrap_keys(
        &staged_bundle,
        None,
        &fx.identities,
        NewKeyCheck::Only(&parsed_id2),
    )
    .await?;
    assert_eq!(out_step1.rewrapped.len(), 2);
    let boot = new_local_store(&fx.root, &fx.recipient)?;
    let commitments = [
        (GenerationId::FIRST, &fx.commitment),
        (g2.gen_id, &g2.commitment),
    ];
    for (gen_id, commitment) in commitments {
        let inspected = inspect_key(&boot, gen_id, &parsed_id2).await?;
        assert_eq!(&inspected.commitment, commitment);
    }

    // Staged Step 2 rewrap: drop `key1`, keep ONLY `key2`, decrypt with `id1`, verify with `id2`
    let step2_bundle = staged(&[&key2])?;
    let out_step2 = rewrap_keys(
        &step2_bundle,
        None,
        &fx.identities,
        NewKeyCheck::Only(&parsed_id2),
    )
    .await?;
    assert_eq!(out_step2.rewrapped.len(), 2);

    // Verify `id2` alone decrypts both gen 1 and gen 2, while `id1` can no longer decrypt!
    for (gen_id, commitment) in commitments {
        let inspected = inspect_key(&boot, gen_id, &parsed_id2).await?;
        assert_eq!(&inspected.commitment, commitment);
        assert_refused(
            inspect_key(&boot, gen_id, &fx.identities).await,
            "failed to decrypt key file",
        );
    }
    Ok(())
}

#[tokio::test]
async fn local_encrypted_recover_blob_from_store() -> Result<()> {
    let base = TestTempDir::new("lc-local-rec-qual")?;
    let enc_dir = base.join("enc");
    let id1 = age::pq::Identity::generate();
    let key1 = recipient(&id1)?;
    let parsed_id1 = parsed(&id1)?;

    let boot = new_local_store(&enc_dir, &key1)?;
    let init = init_keys(&boot, Some(&parsed_id1)).await?;

    let cli_bundle = local_store(
        &enc_dir,
        test_encryption_options(init.store_id, &[&init.commitment], &[&key1]),
    )?;

    let store = open_store(&cli_bundle, &parsed_id1).await?;
    let payload = b"local encrypted direct recover-blob --store payload 0123456789".to_vec();
    let put = store
        .put(Box::pin(std::io::Cursor::new(payload.clone())), 1024 * 1024)
        .await?;
    let BlobRef::StoreV1 { blob_id, .. } = put.blob_ref else {
        anyhow::bail!("expected StoreV1");
    };

    let out_path = base.join("recovered-local.bin");
    let info = recover_blob_from_store(
        &cli_bundle,
        parsed_id1.clone(),
        &RecoverBlobFromStoreOptions {
            blob_id,
            output_path: out_path.clone(),
        },
    )
    .await?;
    assert_eq!(info.store_id, init.store_id);
    assert_eq!(info.gen_id.get(), 1);
    assert_eq!(info.blob_id, blob_id);
    assert_eq!(info.plaintext_len, payload.len() as u64);
    assert_eq!(info.plaintext_sha256_hex, put.sha256_hex.as_str());
    assert_eq!(fs::read(&out_path)?, payload);
    assert_eq!(fs::metadata(&out_path)?.permissions().mode() & 0o777, 0o600);

    // A file that exists stays as it is.
    let other = base.join("other.bin");
    fs::write(&other, b"other")?;
    let existing = recover_blob_from_store(
        &cli_bundle,
        parsed_id1.clone(),
        &RecoverBlobFromStoreOptions {
            blob_id,
            output_path: other.clone(),
        },
    )
    .await;
    assert_refused(existing, "already exists; refusing to overwrite");
    assert_eq!(fs::read(&other)?, b"other");

    // A store that cannot be opened is named
    fs::remove_file(enc_dir.join(".myctx-store"))?;
    let error = recover_blob_from_store(
        &cli_bundle,
        parsed_id1.clone(),
        &RecoverBlobFromStoreOptions {
            blob_id,
            output_path: base.join("not-recovered.bin"),
        },
    )
    .await
    .err()
    .context("opened a store without a marker")?;
    assert_eq!(
        error.to_string(),
        format!("failed opening store {:?}", cli_bundle.store_name)
    );
    Ok(())
}

#[tokio::test]
async fn init_and_recover_refuse_a_folder_that_overlaps_through_a_symlink() -> Result<()> {
    let base = TestTempDir::new("lc-init-overlap")?;
    let cas_dir = base.join("cas");
    fs::create_dir_all(cas_dir.join("sha256"))?;
    fs::set_permissions(&cas_dir, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(cas_dir.join("sha256"), fs::Permissions::from_mode(0o700))?;

    let symlink_to_cas = base.join("alias_to_cas");
    let id1 = age::pq::Identity::generate();
    let key1 = recipient(&id1)?;
    let id1 = parsed(&id1)?;
    let beside = |blob_dir: &Path, local: &Path| -> Result<KeySetupOptions> {
        let mut options = new_local_store(blob_dir, &key1)?;
        let local = (StoreName::parse_strict("local")?, local.to_path_buf());
        options.local_roots.push(local);
        Ok(options)
    };

    // 1. `keys init` with a symlink root aliasing the existing `local` store, and
    // 2. nested under that alias. The settings look distinct, only the opened folders do not.
    let boot1 = beside(&symlink_to_cas, &cas_dir)?;
    let boot2 = beside(&symlink_to_cas.join("nested_enc"), &cas_dir)?;

    std::os::unix::fs::symlink(&cas_dir, &symlink_to_cas)?;

    assert_refused(init_keys(&boot1, None).await, "must not be a symlink");
    assert_refused(
        init_keys(&boot2, None).await,
        "resolves inside configured local store",
    );
    assert!(
        !cas_dir.join("nested_enc").exists(),
        "failed overlap check must not create directories inside sibling store"
    );

    // 3. `keys init --recover-existing` rejects existing root overlapping another local store
    //    via symlinked parent (created after Stage 1 config load).
    let real_enc = base.join("real_enc");
    let parent_alias = base.join("parent_alias");
    let solo_boot = new_local_store(&real_enc, &key1)?;
    let _ = init_keys(&solo_boot, None).await?;

    let recover_boot = beside(&parent_alias.join("real_enc"), &real_enc)?;
    std::os::unix::fs::symlink(base.path(), &parent_alias)?;
    assert_refused(
        finish_init(&recover_boot, &id1).await,
        "resolve to the same physical directory",
    );

    // 4. Disjoint newly-created target succeeds with sibling `local` store configured.
    let disjoint_new = base.join("disjoint_new");
    let disjoint_boot = beside(&disjoint_new, &cas_dir)?;
    let init_ok = init_keys(&disjoint_boot, None).await?;
    assert!(disjoint_new.join(".myctx-store").exists());
    let recover_ok = finish_init(&disjoint_boot, &id1).await?;
    assert_eq!(recover_ok.store_id, init_ok.store_id);
    assert!(!recover_ok.marker_created);
    Ok(())
}

#[tokio::test]
async fn auto_fallback_on_501_supports_b2_lifecycle_with_head_guards() -> Result<()> {
    let mock = MockS3Server::start("b2-cli-test").await?;
    mock.set_reject_conditional_put(true);

    let id1 = age::pq::Identity::generate();
    let id2 = age::pq::Identity::generate();
    let parsed_id1 = parsed(&id1)?;

    // 1. Zero-config: keys init automatically falls back on 501 and refuses duplicate overwrite.
    let boot = new_s3_store(&mock, &recipient(&id1)?)?;
    let init = init_keys(&boot, Some(&parsed_id1)).await?;
    assert_eq!(init.gen_id.get(), 1);

    let again = init_keys(&boot, Some(&parsed_id1)).await;
    let shown = again.err().map(|error| format!("{error:#}"));
    assert!(
        shown.as_ref().is_some_and(|shown| {
            shown.contains("already exists")
                && shown.contains("myctx keys --store myb2 inspect --gen 1 --identity")
        }),
        "{shown:?}"
    );

    // 2. keys rewrap automatically falls back on 501 and rotates recipients cleanly.
    let encryption =
        test_encryption_options(init.store_id, &[&init.commitment], &[&recipient(&id2)?]);
    let bundle = s3_store(&mock, encryption)?;
    let both = AgeIdentities::parse(
        &[&id1, &id2]
            .map(|id| id.to_string().expose_secret().to_owned())
            .join("\n")
            .into(),
        ClassicalKeys::Refused,
    )?;
    let rewrap = rewrap_keys(&bundle, None, &both, NewKeyCheck::SameIdentities).await?;
    assert_eq!(rewrap.rewrapped.len(), 1);
    assert_ne!(rewrap.rewrapped[0].old_etag, rewrap.rewrapped[0].new_etag);

    // 3. rotate-gen --init-only automatically falls back on 501 and refuses duplicates.
    let rot = add_generation(&bundle, Some(&parsed(&id2)?)).await?;
    assert_eq!(rot.gen_id.get(), 2);
    assert_eq!(rot.min_next_gen, 3);

    Ok(())
}
