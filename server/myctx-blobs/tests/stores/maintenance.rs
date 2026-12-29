use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use myctx_blobs::maintenance::{
    KeysInitOutcome, RecoverBlobFromStoreOptions, RecoverBlobOfflineOptions,
    run_keys_init_encrypted, run_keys_init_recover_existing, run_keys_inspect,
    run_keys_rewrap_encrypted, run_keys_rotate_gen_init_encrypted, run_recover_blob_from_store,
    run_recover_blob_offline,
};
use myctx_blobs::{
    BlobStore as _, EncryptedStore, EncryptedStoreOptions, EncryptionOptions, GenKekEnvelope,
    KeyEnvelopeBackend as _, KeyLocation, KeySetupOptions, LocalEncryptedOptions,
    MaintenanceOptions, RecipientPolicy, S3Client, S3KeyEnvelopeBackend, decrypt_gen_kek_envelope,
    encrypt_gen_kek_envelope, encrypt_lcb2_bytes,
};
use myctx_blobs_test_support::{
    MockS3Server, test_encryption_options, test_s3_connection, test_s3_credentials,
    test_s3_store_options,
};
use myctx_keyfiles::{AgeRecipient, ParsedIdentities};
use myctx_test_basics::TestTempDir;
use myctx_types::{BlobId, BlobRef, StoreId, StoreName};
use secrecy::{ExposeSecret as _, SecretString};

fn write_0600_key(dir: &Path, filename: &str, id: &age::pq::Identity) -> Result<PathBuf> {
    let path = dir.join(filename);
    fs::write(&path, id.to_string().expose_secret())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(path)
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
        has_pinned_keys: false,
        local_roots,
    })
}

fn new_s3_store(mock: &MockS3Server, key: &AgeRecipient) -> Result<KeySetupOptions> {
    let location = KeyLocation::S3 {
        connection: Box::new(test_s3_connection(&mock.endpoint(), mock.bucket(), "prod")?),
        credentials: test_s3_credentials("AKIAUNIT", "secretunit"),
    };
    new_store("myb2", location, key)
}

fn new_local_store(blob_dir: &Path, key: &AgeRecipient) -> Result<KeySetupOptions> {
    let blob_dir = blob_dir.to_path_buf();
    new_store("local_enc", KeyLocation::Local { blob_dir }, key)
}

fn s3_store(
    mock: &MockS3Server,
    encryption: EncryptionOptions,
    identities: Option<&str>,
) -> Result<MaintenanceOptions> {
    let connection = test_s3_connection(&mock.endpoint(), mock.bucket(), "prod")?;
    Ok(MaintenanceOptions {
        store_name: StoreName::parse_strict("myb2")?,
        store: EncryptedStoreOptions::S3 {
            store: Box::new(test_s3_store_options(connection, encryption)),
            credentials: test_s3_credentials("AKIAUNIT", "secretunit"),
        },
        identities: identities.map(SecretString::from),
    })
}

fn local_store(
    blob_dir: &Path,
    encryption: EncryptionOptions,
    identities: Option<&str>,
) -> Result<MaintenanceOptions> {
    Ok(MaintenanceOptions {
        store_name: StoreName::parse_strict("local_enc")?,
        store: EncryptedStoreOptions::Local(Box::new(LocalEncryptedOptions {
            blob_dir: blob_dir.to_path_buf(),
            encryption,
            upload_cutoff_bytes: 1024 * 1024,
        })),
        identities: identities.map(SecretString::from),
    })
}

async fn open_store(options: &MaintenanceOptions, identities: &str) -> Result<EncryptedStore> {
    EncryptedStore::open(
        options.store_name.clone(),
        options.store.clone(),
        &SecretString::from(identities),
    )
    .await
}

#[cfg(unix)]
struct TestLocalEncFixture {
    base: TestTempDir,
    enc_dir: PathBuf,
    store_name: StoreName,
    key1: AgeRecipient,
    id1_file: PathBuf,
    init: KeysInitOutcome,
}

#[cfg(unix)]
impl TestLocalEncFixture {
    async fn init_new(label: &str) -> Result<Self> {
        let base = TestTempDir::new(label)?;
        let enc_dir = base.join("enc");
        let id1 = age::pq::Identity::generate();
        let key1 = recipient(&id1)?;
        let id1_file = write_0600_key(base.path(), "id1.key", &id1)?;
        let parsed_id1 = ParsedIdentities::from_file(&id1_file, false)?;
        let boot = new_local_store(&enc_dir, &key1)?;
        let init = run_keys_init_encrypted(&boot, Some(&parsed_id1), false).await?;
        Ok(Self {
            base,
            enc_dir,
            store_name: boot.store_name,
            key1,
            id1_file,
            init,
        })
    }

    /// The store with generation 1, whose keys are encrypted for `recipients` from now on.
    fn generation_1(&self, recipients: &[&AgeRecipient]) -> Result<MaintenanceOptions> {
        let commitments = [&self.init.commitment];
        let encryption = test_encryption_options(self.init.store_id, &commitments, recipients);
        local_store(&self.enc_dir, encryption, None)
    }
}

#[test]
fn recover_blob_offline_refuses_existing_output_and_writes_0600_atomically() -> Result<()> {
    let dir = TestTempDir::new("lc-recover-unit")?;

    let id = age::pq::Identity::generate();
    let rec = AgeRecipient::try_new(id.to_public().to_string())?;
    let store_id = StoreId::now_v7();
    let blob_id = BlobId::now_v7();
    let (env, kek, _commit) = GenKekEnvelope::generate(store_id, 1)?;
    let key_ct = encrypt_gen_kek_envelope(&env, &[rec], RecipientPolicy::PqRequired)?;

    let plaintext = b"offline disaster recovery test payload 0123456789";
    let (blob_ct, _sha) = encrypt_lcb2_bytes(plaintext, store_id, 1, &kek, blob_id)?;

    let key_file = dir.join("gen-1.age");
    let id_file = write_0600_key(dir.path(), "recovery.key", &id)?;
    let input_file = dir.join("blob.lcb2");
    let output_file = dir.join("recovered.bin");
    fs::write(&key_file, &key_ct)?;
    fs::write(&input_file, &blob_ct)?;

    // 1. `--output == --input` MUST fail and preserve `--input` untouched!
    let same_err = run_recover_blob_offline(&RecoverBlobOfflineOptions {
        key_file: key_file.clone(),
        identity_file: id_file.clone(),
        store_id,
        blob_id,
        input_path: input_file.clone(),
        output_path: input_file.clone(),
    });
    assert!(same_err.is_err());
    assert_eq!(fs::read(&input_file)?, blob_ct);

    // 2. Corrupted blob fails AND leaves zero partial/output files behind!
    let bad_input = dir.join("bad.lcb2");
    let mut bad_ct = blob_ct;
    bad_ct[5] ^= 0xFF;
    fs::write(&bad_input, &bad_ct)?;
    let bad_res = run_recover_blob_offline(&RecoverBlobOfflineOptions {
        key_file: key_file.clone(),
        identity_file: id_file.clone(),
        store_id,
        blob_id,
        input_path: bad_input,
        output_path: output_file.clone(),
    });
    assert!(bad_res.is_err());
    assert!(!output_file.exists());
    let leftover_partials: Vec<_> = fs::read_dir(dir.path())?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".partial-"))
        .collect();
    assert!(leftover_partials.is_empty());

    // 3. Valid recovery writes exact plaintext with mode 0600 on Unix!
    let info = run_recover_blob_offline(&RecoverBlobOfflineOptions {
        key_file,
        identity_file: id_file,
        store_id,
        blob_id,
        input_path: input_file,
        output_path: output_file.clone(),
    })?;
    assert_eq!(info.plaintext_len, plaintext.len() as u64);
    assert_eq!(fs::read(&output_file)?, plaintext);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&output_file)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "recovered plaintext must have mode 0600");
    }
    Ok(())
}

#[tokio::test]
async fn keys_rewrap_roundtrip_check_blocks_wrong_recipient_and_escape_hatch_allows() -> Result<()>
{
    let mock = MockS3Server::start("rewrap-check-bucket").await?;
    let id1 = age::pq::Identity::generate();
    let id_unrelated = age::pq::Identity::generate();
    let id1_str = id1.to_string().expose_secret().to_string();
    let parsed_id1 = ParsedIdentities::parse(&id1_str, false)?;

    let bootstrap = new_s3_store(&mock, &recipient(&id1)?)?;
    let init = run_keys_init_encrypted(&bootstrap, Some(&parsed_id1), false).await?;

    // `keys init` refuses when store_id/generations already pinned unless `--force`
    let pinned_boot = KeySetupOptions {
        has_pinned_keys: true,
        ..bootstrap
    };
    mock.reset_request_count();
    assert!(
        run_keys_init_encrypted(&pinned_boot, Some(&parsed_id1), false)
            .await
            .is_err(),
        "keys init without --force must refuse when store_id/generations already set"
    );
    assert_eq!(
        mock.request_count(),
        0,
        "the pinned keys must be the reason, not gen-1.age that already exists in S3"
    );

    // `keys rewrap` to the key of `id_unrelated` while holding ONLY `id1`:
    // - default (`skip_roundtrip_check = false`) MUST FAIL BEFORE PUT (preserving gen-1.age intact!)
    let cli_bundle = s3_store(
        &mock,
        test_encryption_options(
            init.store_id,
            &[&init.commitment],
            &[&recipient(&id_unrelated)?],
        ),
        Some(&id1_str),
    )?;
    let before_bytes = mock
        .get_raw_object("prod/keys/gen-1.age")
        .context("missing gen-1.age")?;
    assert!(
        run_keys_rewrap_encrypted(&cli_bundle, None, None, None, false)
            .await
            .is_err(),
        "rewrap must fail closed when loaded identities cannot decrypt new recipients"
    );
    assert_eq!(
        mock.get_raw_object("prod/keys/gen-1.age").as_deref(),
        Some(before_bytes.as_slice()),
        "failed roundtrip check must not overwrite S3 gen-1.age"
    );

    // With `--skip-roundtrip-check` escape hatch, rewrap succeeds and `id_unrelated` can open it.
    let out = run_keys_rewrap_encrypted(&cli_bundle, None, None, None, true).await?;
    assert_eq!(out.rewrapped.len(), 1);
    let parsed_unrelated =
        ParsedIdentities::parse(id_unrelated.to_string().expose_secret(), false)?;
    let after_bytes = mock
        .get_raw_object("prod/keys/gen-1.age")
        .context("missing rewrapped gen-1.age")?;
    let recovered = decrypt_gen_kek_envelope(
        &after_bytes,
        &parsed_unrelated,
        init.store_id,
        1,
        &init.commitment,
    )?;
    drop(recovered);
    Ok(())
}

#[tokio::test]
async fn keys_rotate_gen_init_honors_min_next_gen_and_rejects_noncanonical_key_names() -> Result<()>
{
    let mock = MockS3Server::start("rotate-init-bucket").await?;

    let id1 = age::pq::Identity::generate();
    let key1 = recipient(&id1)?;
    let parsed_id1 = ParsedIdentities::parse(id1.to_string().expose_secret(), false)?;

    let boot = new_s3_store(&mock, &key1)?;
    let init = run_keys_init_encrypted(&boot, Some(&parsed_id1), false).await?;

    // Put a higher retired key `gen-4.age` in S3 AND set `min_next_gen = 3` in config ->
    // next_id MUST be max(3, 4 + 1) = 5, new min_next_gen = 6!
    mock.put_raw_object("prod/keys/gen-4.age", b"retired-placeholder".to_vec());
    let encryption = EncryptionOptions {
        min_next_gen: 3,
        ..test_encryption_options(init.store_id, &[&init.commitment], &[&key1])
    };
    let bundle = s3_store(&mock, encryption, None)?;
    let out = run_keys_rotate_gen_init_encrypted(&bundle, Some(&parsed_id1)).await?;
    assert_eq!(out.gen_id, 5);
    assert_eq!(out.min_next_gen, 6);
    assert_eq!(out.object_key, "prod/keys/gen-5.age");
    assert!(out.roundtrip_verified);

    // Non-canonical leading-zero key `gen-07.age` MUST fail closed!
    mock.put_raw_object("prod/keys/gen-07.age", b"ambiguous".to_vec());
    assert!(
        run_keys_rotate_gen_init_encrypted(&bundle, Some(&parsed_id1))
            .await
            .is_err(),
        "non-canonical gen-07.age must fail closed"
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn local_keys_rotate_gen_init_fails_closed_on_non_regular_canonical_key_entry() -> Result<()>
{
    use std::os::unix::fs::symlink;

    let fx = TestLocalEncFixture::init_new("lc-rotate-local-nonreg").await?;
    let parsed_id1 = ParsedIdentities::from_file(&fx.id1_file, false)?;
    let bundle = fx.generation_1(&[&fx.key1])?;

    // 1. Directory named `gen-9.age` inside `keys/` MUST fail rotation closed (never skipped).
    let dir_entry = fx.enc_dir.join("keys/gen-9.age");
    fs::create_dir(&dir_entry)?;
    let Err(dir_err) = run_keys_rotate_gen_init_encrypted(&bundle, Some(&parsed_id1)).await else {
        anyhow::bail!("rotate-gen --init-only must fail closed when keys/gen-9.age is a directory");
    };
    assert!(
        format!("{dir_err:#}").contains("gen-9.age (non-regular)"),
        "unexpected error for directory gen-9.age: {dir_err:#}"
    );
    assert!(
        !fx.enc_dir.join("keys/gen-2.age").exists(),
        "failed rotation must not publish gen-2.age"
    );
    fs::remove_dir(&dir_entry)?;

    // 2. Symlink named `gen-9.age` (even dangling) inside `keys/` MUST also fail closed.
    let sym_entry = fx.enc_dir.join("keys/gen-9.age");
    symlink("/nonexistent/gen-9.age", &sym_entry)?;
    let Err(sym_err) = run_keys_rotate_gen_init_encrypted(&bundle, Some(&parsed_id1)).await else {
        anyhow::bail!("rotate-gen --init-only must fail closed when keys/gen-9.age is a symlink");
    };
    assert!(
        format!("{sym_err:#}").contains("gen-9.age (non-regular)"),
        "unexpected error for symlink gen-9.age: {sym_err:#}"
    );
    assert!(
        !fx.enc_dir.join("keys/gen-2.age").exists(),
        "failed rotation must not publish gen-2.age"
    );
    fs::remove_file(&sym_entry)?;

    // 3. Removing the bogus entry allows normal rotation to mint `gen-2.age`.
    let out = run_keys_rotate_gen_init_encrypted(&bundle, Some(&parsed_id1)).await?;
    assert_eq!(out.gen_id, 2);
    assert_eq!(out.min_next_gen, 3);
    assert!(fx.enc_dir.join("keys/gen-2.age").is_file());
    Ok(())
}

#[tokio::test]
async fn recover_blob_from_s3_streams_verifies_0600_and_refuses_clobber() -> Result<()> {
    let dir = TestTempDir::new("lc-recover-s3-unit")?;

    let mock = MockS3Server::start("recover-s3-unit").await?;
    let id1 = age::pq::Identity::generate();
    let key1 = recipient(&id1)?;
    let id1_str = id1.to_string().expose_secret().to_string();
    let parsed_id1 = ParsedIdentities::parse(&id1_str, false)?;

    let boot = new_s3_store(&mock, &key1)?;
    let init = run_keys_init_encrypted(&boot, Some(&parsed_id1), false).await?;

    let bundle = s3_store(
        &mock,
        test_encryption_options(init.store_id, &[&init.commitment], &[&key1]),
        Some(&id1_str),
    )?;

    let store = open_store(&bundle, &id1_str).await?;
    let payload = b"direct S3 streaming recovery unit payload 0123456789abcdef".to_vec();
    let put = store
        .put(Box::pin(std::io::Cursor::new(payload.clone())), 1024 * 1024)
        .await?;
    let BlobRef::StoreV1 { blob_id, .. } = put.blob_ref else {
        anyhow::bail!("expected StoreV1");
    };

    let out_path = dir.join("recovered-s3.bin");
    let info = run_recover_blob_from_store(
        &bundle,
        &RecoverBlobFromStoreOptions {
            blob_id,
            output_path: out_path.clone(),
            identity_override: None,
        },
    )
    .await?;
    assert_eq!(info.store_id, init.store_id);
    assert_eq!(info.gen_id, 1);
    assert_eq!(info.blob_id, blob_id);
    assert_eq!(info.plaintext_len, payload.len() as u64);
    assert_eq!(info.plaintext_sha256_hex, put.sha256_hex.as_str());
    assert_eq!(fs::read(&out_path)?, payload);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&out_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Refuses to overwrite existing output path!
    assert!(
        run_recover_blob_from_store(
            &bundle,
            &RecoverBlobFromStoreOptions {
                blob_id,
                output_path: out_path,
                identity_override: None,
            },
        )
        .await
        .is_err()
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn local_encrypted_keys_init_interrupted_recovery_and_inspect() -> Result<()> {
    let fx = TestLocalEncFixture::init_new("lc-local-init-rec").await?;
    let parsed_id1 = ParsedIdentities::from_file(&fx.id1_file, false)?;
    let boot = new_local_store(&fx.enc_dir, &fx.key1)?;

    // 1. Clean `keys init` on LocalEncrypted creates gen-1.age + .myctx-store
    assert_eq!(fx.init.gen_id, 1);
    assert_eq!(fx.init.min_next_gen, 2);
    assert!(fx.init.roundtrip_verified);
    assert!(fx.enc_dir.join(".myctx-store").is_file());
    assert!(fx.enc_dir.join("keys/gen-1.age").is_file());

    // 2. Re-running `keys init` MUST fail closed EVEN WITH `force == true`!
    let reinit_err = run_keys_init_encrypted(&boot, Some(&parsed_id1), true).await;
    assert!(
        reinit_err.is_err(),
        "local keys init must NEVER overwrite existing initialized root even with --force"
    );

    // 3. `keys inspect` is strictly read-only and matches `init` store_id & commitment
    let inspected = run_keys_inspect(&boot, 1, &fx.id1_file).await?;
    assert_eq!(inspected.store_id, fx.init.store_id);
    assert_eq!(inspected.commitment, fx.init.commitment);
    assert!(inspected.marker_present);
    assert_eq!(
        inspected.marker_initial_store_name.as_ref(),
        Some(&fx.store_name)
    );

    // 4. Simulate interrupted init (crash between committing keys/gen-1.age and .myctx-store)
    fs::remove_file(fx.enc_dir.join(".myctx-store"))?;
    assert!(
        run_keys_init_encrypted(&boot, Some(&parsed_id1), false)
            .await
            .is_err(),
        "normal keys init must refuse when keys/gen-1.age exists without marker"
    );

    // `keys init --recover-existing --identity` restores missing .myctx-store
    let recovered = run_keys_init_recover_existing(&boot, &fx.id1_file).await?;
    assert!(recovered.marker_created);
    assert_eq!(recovered.store_id, fx.init.store_id);
    assert_eq!(recovered.commitment, fx.init.commitment);
    assert!(fx.enc_dir.join(".myctx-store").is_file());

    // Re-running `--recover-existing` on already-complete root succeeds with marker_created=false
    let recovered_again = run_keys_init_recover_existing(&boot, &fx.id1_file).await?;
    assert!(!recovered_again.marker_created);
    assert_eq!(recovered_again.store_id, fx.init.store_id);
    assert_eq!(recovered_again.commitment, fx.init.commitment);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn local_encrypted_keys_rewrap_verify_identity_and_rotate_gen_init() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let fx = TestLocalEncFixture::init_new("lc-local-rewrap").await?;
    let id2 = age::pq::Identity::generate();
    let id_unrelated = age::pq::Identity::generate();
    let key2 = recipient(&id2)?;
    let id2_file = write_0600_key(fx.base.path(), "id2.key", &id2)?;
    let id_unrel_file = write_0600_key(fx.base.path(), "id_unrelated.key", &id_unrelated)?;
    let parsed_id1 = ParsedIdentities::from_file(&fx.id1_file, false)?;
    let parsed_id2 = ParsedIdentities::from_file(&id2_file, false)?;

    // Mint gen 2 via `rotate-gen --init-only`
    let g1_bundle = fx.generation_1(&[&fx.key1])?;
    let g2 = run_keys_rotate_gen_init_encrypted(&g1_bundle, Some(&parsed_id1)).await?;
    assert_eq!(g2.gen_id, 2);
    assert_eq!(g2.min_next_gen, 3);
    assert!(g2.roundtrip_verified);

    // Non-canonical `gen-07.age` in local `keys/` MUST fail closed on `rotate-gen --init-only`!
    let bad_key = fx.enc_dir.join("keys/gen-07.age");
    fs::write(&bad_key, b"ambiguous")?;
    fs::set_permissions(&bad_key, fs::Permissions::from_mode(0o600))?;
    assert!(
        run_keys_rotate_gen_init_encrypted(&g1_bundle, Some(&parsed_id1))
            .await
            .is_err(),
        "non-canonical gen-07.age in local keys/ must fail closed"
    );
    fs::remove_file(&bad_key)?;

    // Staged Step 1 rewrap: recipients = [key1, key2].
    let staged = |recipients: &[&AgeRecipient]| {
        let commitments = [&fx.init.commitment, &g2.commitment];
        let encryption = EncryptionOptions {
            active_gen: 2,
            ..test_encryption_options(fx.init.store_id, &commitments, recipients)
        };
        local_store(&fx.enc_dir, encryption, None)
    };
    let staged_bundle = staged(&[&fx.key1, &key2])?;

    // Passing `--verify-identity` pointing to `id_unrelated` MUST FAIL before modifying disk,
    // even though `--identity` (`id1`) CAN decrypt `[key1, key2]`!
    let g1_before = fs::read(fx.enc_dir.join("keys/gen-1.age"))?;
    assert!(
        run_keys_rewrap_encrypted(
            &staged_bundle,
            None,
            Some(&fx.id1_file),
            Some(&id_unrel_file),
            false,
        )
        .await
        .is_err(),
        "--verify-identity must independently verify decryption using ONLY verify-identity"
    );
    assert_eq!(
        fs::read(fx.enc_dir.join("keys/gen-1.age"))?,
        g1_before,
        "failed --verify-identity must not mutate gen-1.age"
    );

    // Passing `--verify-identity id2` succeeds across BOTH generations
    let out_step1 = run_keys_rewrap_encrypted(
        &staged_bundle,
        None,
        Some(&fx.id1_file),
        Some(&id2_file),
        false,
    )
    .await?;
    assert_eq!(out_step1.rewrapped.len(), 2);

    // Staged Step 2 rewrap: drop `key1`, keep ONLY `key2`, decrypt with `id1`, verify with `id2`
    let step2_bundle = staged(&[&key2])?;
    let out_step2 = run_keys_rewrap_encrypted(
        &step2_bundle,
        None,
        Some(&fx.id1_file),
        Some(&id2_file),
        false,
    )
    .await?;
    assert_eq!(out_step2.rewrapped.len(), 2);

    // Verify `id2` alone decrypts both gen 1 and gen 2, while `id1` can no longer decrypt!
    [(1u32, &fx.init.commitment), (2u32, &g2.commitment)]
        .into_iter()
        .try_for_each(|(gid, commit)| {
            let ct = fs::read(fx.enc_dir.join(format!("keys/gen-{gid}.age")))?;
            assert!(
                decrypt_gen_kek_envelope(&ct, &parsed_id2, fx.init.store_id, gid, commit).is_ok()
            );
            assert!(
                decrypt_gen_kek_envelope(&ct, &parsed_id1, fx.init.store_id, gid, commit).is_err()
            );
            anyhow::Ok(())
        })?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn local_encrypted_recover_blob_from_store_and_local_qualify() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    use myctx_blobs::run_local_filesystem_qualification;

    let base = TestTempDir::new("lc-local-rec-qual")?;
    let enc_dir = base.join("enc");
    let id1 = age::pq::Identity::generate();
    let key1 = recipient(&id1)?;
    let id1_str = id1.to_string().expose_secret().to_string();
    let parsed_id1 = ParsedIdentities::parse(&id1_str, false)?;

    // Pre-init `local-qualify` passes without DB, OAuth, or age identities
    let pre_report = run_local_filesystem_qualification(&enc_dir, true)?;
    assert!(
        pre_report.passed,
        "pre-init local-qualify failed: {pre_report:?}"
    );

    let boot = new_local_store(&enc_dir, &key1)?;
    let init = run_keys_init_encrypted(&boot, Some(&parsed_id1), false).await?;

    // Post-init `local-qualify` also passes (and probes both `blobs/` and `keys/`)
    let post_report = run_local_filesystem_qualification(&enc_dir, true)?;
    assert!(
        post_report.passed,
        "post-init local-qualify failed: {post_report:?}"
    );

    let cli_bundle = local_store(
        &enc_dir,
        test_encryption_options(init.store_id, &[&init.commitment], &[&key1]),
        Some(&id1_str),
    )?;

    let store = open_store(&cli_bundle, &id1_str).await?;
    let payload = b"local encrypted direct recover-blob --store payload 0123456789".to_vec();
    let put = store
        .put(Box::pin(std::io::Cursor::new(payload.clone())), 1024 * 1024)
        .await?;
    let BlobRef::StoreV1 { blob_id, .. } = put.blob_ref else {
        anyhow::bail!("expected StoreV1");
    };

    let out_path = base.join("recovered-local.bin");
    let info = run_recover_blob_from_store(
        &cli_bundle,
        &RecoverBlobFromStoreOptions {
            blob_id,
            output_path: out_path.clone(),
            identity_override: None,
        },
    )
    .await?;
    assert_eq!(info.store_id, init.store_id);
    assert_eq!(info.gen_id, 1);
    assert_eq!(info.blob_id, blob_id);
    assert_eq!(info.plaintext_len, payload.len() as u64);
    assert_eq!(info.plaintext_sha256_hex, put.sha256_hex.as_str());
    assert_eq!(fs::read(&out_path)?, payload);
    assert_eq!(fs::metadata(&out_path)?.permissions().mode() & 0o777, 0o600);

    // Refuses overwrite
    assert!(
        run_recover_blob_from_store(
            &cli_bundle,
            &RecoverBlobFromStoreOptions {
                blob_id,
                output_path: out_path,
                identity_override: None,
            },
        )
        .await
        .is_err()
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn keys_rewrap_with_identity_override_needs_no_configured_identities() -> Result<()> {
    let fx = TestLocalEncFixture::init_new("lc-rewrap-override").await?;
    let new_server_id = age::pq::Identity::generate();
    let new_server_path = write_0600_key(fx.base.path(), "new-server.key", &new_server_id)?;

    // `--identity` is enough, so the lost key of the server is not needed.
    let bundle = fx.generation_1(&[&fx.key1, &recipient(&new_server_id)?])?;
    assert!(bundle.identities.is_none());
    let outcome = run_keys_rewrap_encrypted(
        &bundle,
        None,
        Some(&fx.id1_file),
        Some(&new_server_path),
        false,
    )
    .await?;
    assert_eq!(outcome.rewrapped.len(), 1);
    assert_eq!(outcome.rewrapped[0].gen_id, 1);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn keys_init_and_recover_existing_reject_stage2_symlink_dirfd_overlaps() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let base = TestTempDir::new("lc-init-overlap")?;
    let cas_dir = base.join("cas");
    fs::create_dir_all(cas_dir.join("sha256"))?;
    fs::set_permissions(&cas_dir, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(cas_dir.join("sha256"), fs::Permissions::from_mode(0o700))?;

    let symlink_to_cas = base.join("alias_to_cas");
    let id1 = age::pq::Identity::generate();
    let key1 = recipient(&id1)?;
    let id1_path = write_0600_key(base.path(), "id1.key", &id1)?;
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

    assert!(
        run_keys_init_encrypted(&boot1, None, false).await.is_err(),
        "keys init must reject symlink root aliasing another local store"
    );

    let Err(err2) = run_keys_init_encrypted(&boot2, None, false).await else {
        anyhow::bail!("keys init must reject subdir under symlink into another local store");
    };
    assert!(
        format!("{err2:#}").contains("resolves inside configured local store"),
        "unexpected overlap diagnostic: {err2:#}"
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
    let _ = run_keys_init_encrypted(&solo_boot, None, false).await?;

    let recover_boot = beside(&parent_alias.join("real_enc"), &real_enc)?;
    std::os::unix::fs::symlink(base.path(), &parent_alias)?;
    assert!(
        run_keys_init_recover_existing(&recover_boot, &id1_path)
            .await
            .is_err(),
        "keys init --recover-existing must reject overlapping local store roots"
    );

    // 4. Disjoint newly-created target succeeds with sibling `local` store configured.
    let disjoint_new = base.join("disjoint_new");
    let disjoint_boot = beside(&disjoint_new, &cas_dir)?;
    let init_ok = run_keys_init_encrypted(&disjoint_boot, None, false).await?;
    assert!(disjoint_new.join(".myctx-store").exists());
    let recover_ok = run_keys_init_recover_existing(&disjoint_boot, &id1_path).await?;
    assert_eq!(recover_ok.store_id, init_ok.store_id);
    assert!(!recover_ok.marker_created);
    Ok(())
}

#[tokio::test]
async fn auto_fallback_on_501_supports_b2_lifecycle_with_head_guards() -> Result<()> {
    let mock = MockS3Server::start("b2-cli-test").await?;
    mock.set_reject_conditional_put(true);

    let id1 = age::pq::Identity::generate();
    let id1_str = id1.to_string().expose_secret().to_string();
    let parsed_id1 = ParsedIdentities::parse(&id1_str, false)?;

    let id2 = age::pq::Identity::generate();
    let id2_str = id2.to_string().expose_secret().to_string();

    // 1. Zero-config: keys init automatically falls back on 501 and refuses duplicate overwrite.
    let boot = new_s3_store(&mock, &recipient(&id1)?)?;
    let init = run_keys_init_encrypted(&boot, Some(&parsed_id1), false).await?;
    assert_eq!(init.gen_id, 1);

    let dup_err = run_keys_init_encrypted(&boot, Some(&parsed_id1), false)
        .await
        .err()
        .context("second keys init must refuse to overwrite existing gen-1.age")?;
    assert!(format!("{dup_err:#}").contains("already exists"));

    // 2. keys rewrap automatically falls back on 501 and rotates recipients cleanly.
    let encryption =
        test_encryption_options(init.store_id, &[&init.commitment], &[&recipient(&id2)?]);
    let bundle = s3_store(&mock, encryption, Some(&format!("{id1_str}\n{id2_str}")))?;
    let rewrap = run_keys_rewrap_encrypted(&bundle, None, None, None, false).await?;
    assert_eq!(rewrap.rewrapped.len(), 1);
    assert_ne!(rewrap.rewrapped[0].old_etag, rewrap.rewrapped[0].new_etag);

    // 3. rotate-gen --init-only automatically falls back on 501 and refuses duplicates.
    let parsed_id2 = ParsedIdentities::parse(&id2_str, false)?;
    let rot = run_keys_rotate_gen_init_encrypted(&bundle, Some(&parsed_id2)).await?;
    assert_eq!(rot.gen_id, 2);
    assert_eq!(rot.min_next_gen, 3);

    let EncryptedStoreOptions::S3 { store, credentials } = &bundle.store else {
        anyhow::bail!("expected S3 store target");
    };
    let client = S3Client::new(&store.connection, credentials)?;
    let backend = S3KeyEnvelopeBackend::new(client, store.connection.clone());
    assert!(
        backend
            .create_envelope_exclusive(rot.gen_id, b"overwrite")
            .await
            .is_err()
    );
    assert!(
        backend
            .replace_envelope_cas(
                1,
                &myctx_blobs::EnvelopeVersion::S3Etag(Some("\"stale-etag-mismatch\"".to_string())),
                b"stale",
            )
            .await
            .is_err()
    );

    Ok(())
}
