use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use myctx_blobs::test_helpers::TestTempDir;
use myctx_blobs::{
    BlobStore as _, GenKekEnvelope, KeyEnvelopeBackend as _, MAX_GEN_ENVELOPE_BYTES, MockS3Server,
    ParsedIdentities, S3Client, S3KeyEnvelopeBackend, decrypt_gen_kek_envelope,
    encrypt_gen_kek_envelope, encrypt_lcb2_bytes,
};
use myctx_core::config::{Config, EncryptedStoreCliTarget, RecipientPolicy};
use myctx_types::{AgeRecipient, BlobId, GenerationCommitment, StoreId, StoreName};
use secrecy::{ExposeSecret as _, SecretString};
use uuid::Uuid;

use super::*;
use crate::config::LOCAL_STORE_MARKER_FILE;
use crate::types::BlobRef;

fn no_fs_read(_: &str) -> std::io::Result<String> {
    Err(std::io::Error::new(ErrorKind::NotFound, "unused"))
}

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

type PinnedEnc<'a> = (StoreId, u32, u32, &'a [(u32, &'a str)]);

fn s3_toml(
    mock: &MockS3Server,
    store_name: &str,
    pinned: Option<PinnedEnc<'_>>,
    recipients: &[&str],
) -> String {
    let recs: Vec<String> = recipients.iter().map(|r| format!("\"{r}\"")).collect();
    let pin_lines = match pinned {
        Some((sid, active_gen, min_next_gen, gens)) => {
            let gens_list: Vec<String> = gens
                .iter()
                .map(|(id, c)| format!("{{ id = {id}, commitment = \"{c}\" }}"))
                .collect();
            format!(
                "store_id = \"{sid}\"\nactive_gen = {active_gen}\nmin_next_gen = {min_next_gen}\ngenerations = [{}]\n",
                gens_list.join(", ")
            )
        }
        None => String::new(),
    };
    format!(
        "[files]\ndefault_store = \"{store_name}\"\n\n\
         [files.stores.{store_name}]\n\
         type = \"s3\"\n\
         endpoint = \"{ep}\"\n\
         region = \"us-east-1\"\n\
         bucket = \"{bkt}\"\n\
         prefix = \"prod\"\n\
         path_style = true\n\
         allow_insecure_http = true\n\n\
         [files.stores.{store_name}.encryption]\n\
         mode = \"encrypted\"\n\
         {pin_lines}\
         recipient_policy = \"pq-required\"\n\
         recipients = [{recs}]\n",
        ep = mock.endpoint(),
        bkt = mock.bucket(),
        recs = recs.join(", "),
    )
}

fn local_enc_toml(
    store_name: &str,
    blob_dir: &Path,
    pinned: Option<PinnedEnc<'_>>,
    recipients: &[&str],
    cas_dir: Option<&Path>,
    default_store: Option<&str>,
) -> String {
    let def = default_store.unwrap_or(store_name);
    let cas_block = match cas_dir {
        Some(c) => format!(
            "\n[files.stores.local]\ntype = \"local\"\nblob_dir = \"{}\"\n",
            c.display()
        ),
        None => String::new(),
    };
    let recs: Vec<String> = recipients.iter().map(|r| format!("\"{r}\"")).collect();
    let pin_lines = match pinned {
        Some((sid, active_gen, min_next_gen, gens)) => {
            let gens_list: Vec<String> = gens
                .iter()
                .map(|(id, c)| format!("{{ id = {id}, commitment = \"{c}\" }}"))
                .collect();
            format!(
                "store_id = \"{sid}\"\nactive_gen = {active_gen}\nmin_next_gen = {min_next_gen}\ngenerations = [{}]\n",
                gens_list.join(", ")
            )
        }
        None => String::new(),
    };
    format!(
        "[files]\ndefault_store = \"{def}\"\n{cas_block}\n\
         [files.stores.{store_name}]\n\
         type = \"local\"\n\
         blob_dir = \"{root}\"\n\n\
         [files.stores.{store_name}.encryption]\n\
         mode = \"encrypted\"\n\
         {pin_lines}\
         recipient_policy = \"pq-required\"\n\
         recipients = [{recs}]\n",
        root = blob_dir.display(),
        recs = recs.join(", "),
    )
}

fn s3_env(id_str: Option<&str>) -> impl Fn(&str) -> Option<String> + '_ {
    move |v| match v {
        "MYCTX_STORE_MYB2_ACCESS_KEY_ID" => Some("AKIAUNIT".to_string()),
        "MYCTX_STORE_MYB2_SECRET_ACCESS_KEY" => Some("secretunit".to_string()),
        "MYCTX_STORE_MYB2_IDENTITIES" => id_str.map(ToOwned::to_owned),
        _ => None,
    }
}

#[cfg(unix)]
struct TestLocalEncFixture {
    base: TestTempDir,
    enc_dir: PathBuf,
    store_name: StoreName,
    pub1: String,
    id1_file: PathBuf,
    init: KeysInitOutcome,
}

#[cfg(unix)]
impl TestLocalEncFixture {
    async fn init_new(label: &str) -> Result<Self> {
        let base = TestTempDir::new(label)?;
        let enc_dir = base.join("enc");
        let id1 = age::pq::Identity::generate();
        let pub1 = id1.to_public().to_string();
        let id1_file = write_0600_key(base.path(), "id1.key", &id1)?;
        let parsed_id1 = ParsedIdentities::from_file(&id1_file, false)?;
        let store_name = StoreName::parse_strict("local_enc")?;
        let boot_toml = local_enc_toml("local_enc", &enc_dir, None, &[&pub1], None, None);
        let boot = Config::from_toml_for_encrypted_keys_init_with_env(
            &boot_toml,
            &store_name,
            |_| None,
            no_fs_read,
        )?;
        let init = run_keys_init_encrypted(&boot, Some(&parsed_id1), false).await?;
        Ok(Self {
            base,
            enc_dir,
            store_name,
            pub1,
            id1_file,
            init,
        })
    }

    fn boot_toml(&self) -> String {
        local_enc_toml("local_enc", &self.enc_dir, None, &[&self.pub1], None, None)
    }

    fn g1_toml(&self, recipients: &[&str]) -> String {
        local_enc_toml(
            "local_enc",
            &self.enc_dir,
            Some((
                self.init.store_id,
                1,
                2,
                &[(1, self.init.commitment.as_str())],
            )),
            recipients,
            None,
            None,
        )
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
    let store_name = StoreName::parse_strict("myb2")?;

    let id1 = age::pq::Identity::generate();
    let id_unrelated = age::pq::Identity::generate();
    let pub1 = id1.to_public().to_string();
    let pub_unrelated = id_unrelated.to_public().to_string();
    let id1_str = id1.to_string().expose_secret().to_string();
    let parsed_id1 = ParsedIdentities::parse(&id1_str, false)?;

    let bootstrap_toml = s3_toml(&mock, "myb2", None, &[&pub1]);
    let bootstrap = Config::from_toml_for_encrypted_keys_init_with_env(
        &bootstrap_toml,
        &store_name,
        s3_env(None),
        no_fs_read,
    )?;
    let init = run_keys_init_encrypted(&bootstrap, Some(&parsed_id1), false).await?;

    // `keys init` refuses when store_id/generations already pinned unless `--force`
    let already_pinned_toml = s3_toml(
        &mock,
        "myb2",
        Some((init.store_id, 1, 2, &[(1, init.commitment.as_str())])),
        &[&pub_unrelated],
    );
    let pinned_boot = Config::from_toml_for_encrypted_keys_init_with_env(
        &already_pinned_toml,
        &store_name,
        s3_env(None),
        no_fs_read,
    )?;
    assert!(
        run_keys_init_encrypted(&pinned_boot, Some(&parsed_id1), false)
            .await
            .is_err(),
        "keys init without --force must refuse when store_id/generations already set"
    );

    // `keys rewrap` to `pub_unrelated` while holding ONLY `id1`:
    // - default (`skip_roundtrip_check = false`) MUST FAIL BEFORE PUT (preserving gen-1.age intact!)
    let cli_bundle = Config::from_toml_for_encrypted_cli_with_env(
        &already_pinned_toml,
        &store_name,
        true,
        s3_env(Some(&id1_str)),
        no_fs_read,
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
    let store_name = StoreName::parse_strict("myb2")?;

    let id1 = age::pq::Identity::generate();
    let pub1 = id1.to_public().to_string();
    let parsed_id1 = ParsedIdentities::parse(id1.to_string().expose_secret(), false)?;

    let boot_toml = s3_toml(&mock, "myb2", None, &[&pub1]);
    let boot = Config::from_toml_for_encrypted_keys_init_with_env(
        &boot_toml,
        &store_name,
        s3_env(None),
        no_fs_read,
    )?;
    let init = run_keys_init_encrypted(&boot, Some(&parsed_id1), false).await?;

    // Put a higher retired key `gen-4.age` in S3 AND set `min_next_gen = 3` in config ->
    // next_id MUST be max(3, 4 + 1) = 5, new min_next_gen = 6!
    mock.put_raw_object("prod/keys/gen-4.age", b"retired-placeholder".to_vec());
    let strict_toml = s3_toml(
        &mock,
        "myb2",
        Some((init.store_id, 1, 3, &[(1, init.commitment.as_str())])),
        &[&pub1],
    );
    let bundle = Config::from_toml_for_encrypted_cli_with_env(
        &strict_toml,
        &store_name,
        false,
        s3_env(None),
        no_fs_read,
    )?;
    let out = run_keys_rotate_gen_init_encrypted(&bundle, Some(&parsed_id1)).await?;
    assert_eq!(out.gen_id, 5);
    assert_eq!(out.min_next_gen, 6);
    assert_eq!(out.object_key, "prod/keys/gen-5.age");
    assert!(out.roundtrip_verified);
    let hint = out.render_toml_update_hint();
    assert!(hint.contains("active_gen = 5"));
    assert!(hint.contains("min_next_gen = 6"));
    assert!(hint.contains(out.commitment.as_str()));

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
    let strict_toml = fx.g1_toml(&[&fx.pub1]);
    let bundle = Config::from_toml_for_encrypted_cli_with_env(
        &strict_toml,
        &fx.store_name,
        false,
        |_| None,
        no_fs_read,
    )?;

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
    let store_name = StoreName::parse_strict("myb2")?;
    let id1 = age::pq::Identity::generate();
    let pub1 = id1.to_public().to_string();
    let id1_str = id1.to_string().expose_secret().to_string();
    let parsed_id1 = ParsedIdentities::parse(&id1_str, false)?;

    let boot_toml = s3_toml(&mock, "myb2", None, &[&pub1]);
    let boot = Config::from_toml_for_encrypted_keys_init_with_env(
        &boot_toml,
        &store_name,
        s3_env(None),
        no_fs_read,
    )?;
    let init = run_keys_init_encrypted(&boot, Some(&parsed_id1), false).await?;

    let strict_toml = s3_toml(
        &mock,
        "myb2",
        Some((init.store_id, 1, 2, &[(1, init.commitment.as_str())])),
        &[&pub1],
    );
    let bundle = Config::from_toml_for_encrypted_cli_with_env(
        &strict_toml,
        &store_name,
        true,
        s3_env(Some(&id1_str)),
        no_fs_read,
    )?;

    let store = open_encrypted_store_from_cli_bundle(&bundle, &SecretString::from(id1_str)).await?;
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
    let boot_toml = fx.boot_toml();
    let boot = Config::from_toml_for_encrypted_keys_init_with_env(
        &boot_toml,
        &fx.store_name,
        |_| None,
        no_fs_read,
    )?;

    // 1. Clean `keys init` on LocalEncrypted creates gen-1.age + .myctx-store
    assert_eq!(fx.init.gen_id, 1);
    assert_eq!(fx.init.min_next_gen, 2);
    assert!(fx.init.roundtrip_verified);
    assert!(fx.enc_dir.join(LOCAL_STORE_MARKER_FILE).is_file());
    assert!(fx.enc_dir.join("keys/gen-1.age").is_file());

    // 2. Re-running `keys init` MUST fail closed EVEN WITH `force == true`!
    let reinit_err = run_keys_init_encrypted(&boot, Some(&parsed_id1), true).await;
    assert!(
        reinit_err.is_err(),
        "local keys init must NEVER overwrite existing initialized root even with --force"
    );

    // 3. `keys inspect` is strictly read-only and matches `init` store_id & commitment
    let inspect_boot = Config::from_toml_for_encrypted_inspect_with_env(
        &boot_toml,
        &fx.store_name,
        |_| None,
        no_fs_read,
    )?;
    let inspected = run_keys_inspect(&inspect_boot, 1, &fx.id1_file).await?;
    assert_eq!(inspected.store_id, fx.init.store_id);
    assert_eq!(inspected.commitment, fx.init.commitment);
    assert!(inspected.marker_present);
    assert_eq!(
        inspected.marker_initial_store_name.as_ref(),
        Some(&fx.store_name)
    );

    // 4. Simulate interrupted init (crash between committing keys/gen-1.age and .myctx-store)
    fs::remove_file(fx.enc_dir.join(LOCAL_STORE_MARKER_FILE))?;
    assert!(
        run_keys_init_encrypted(&boot, Some(&parsed_id1), false)
            .await
            .is_err(),
        "normal keys init must refuse when keys/gen-1.age exists without marker"
    );

    // `keys init --recover-existing --identity` restores missing .myctx-store
    let recovered = run_keys_init_recover_existing(&inspect_boot, &fx.id1_file).await?;
    assert!(recovered.marker_created);
    assert_eq!(recovered.store_id, fx.init.store_id);
    assert_eq!(recovered.commitment, fx.init.commitment);
    assert!(fx.enc_dir.join(LOCAL_STORE_MARKER_FILE).is_file());

    // Re-running `--recover-existing` on already-complete root succeeds with marker_created=false
    let recovered_again = run_keys_init_recover_existing(&inspect_boot, &fx.id1_file).await?;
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
    let pub2 = id2.to_public().to_string();
    let id2_file = write_0600_key(fx.base.path(), "id2.key", &id2)?;
    let id_unrel_file = write_0600_key(fx.base.path(), "id_unrelated.key", &id_unrelated)?;
    let parsed_id1 = ParsedIdentities::from_file(&fx.id1_file, false)?;
    let parsed_id2 = ParsedIdentities::from_file(&id2_file, false)?;

    // Mint gen 2 via `rotate-gen --init-only`
    let g1_toml = fx.g1_toml(&[&fx.pub1]);
    let g1_bundle = Config::from_toml_for_encrypted_cli_with_env(
        &g1_toml,
        &fx.store_name,
        false,
        |_| None,
        no_fs_read,
    )?;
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

    // Staged Step 1 rewrap: recipients = [pub1, pub2].
    let staged_toml = local_enc_toml(
        "local_enc",
        &fx.enc_dir,
        Some((
            fx.init.store_id,
            2,
            3,
            &[
                (1, fx.init.commitment.as_str()),
                (2, g2.commitment.as_str()),
            ],
        )),
        &[&fx.pub1, &pub2],
        None,
        None,
    );
    let staged_bundle = Config::from_toml_for_encrypted_cli_with_env(
        &staged_toml,
        &fx.store_name,
        false,
        |_| None,
        no_fs_read,
    )?;

    // Passing `--verify-identity` pointing to `id_unrelated` MUST FAIL before modifying disk,
    // even though `--identity` (`id1`) CAN decrypt `[pub1, pub2]`!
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

    // Staged Step 2 rewrap: drop `pub1`, keep ONLY `pub2`, decrypt with `id1`, verify with `id2`
    let step2_toml = staged_toml.replace(&format!("\"{}\", ", fx.pub1), "");
    let step2_bundle = Config::from_toml_for_encrypted_cli_with_env(
        &step2_toml,
        &fx.store_name,
        false,
        |_| None,
        no_fs_read,
    )?;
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
    let pub1 = id1.to_public().to_string();
    let id1_str = id1.to_string().expose_secret().to_string();
    let parsed_id1 = ParsedIdentities::parse(&id1_str, false)?;
    let store_name = StoreName::parse_strict("local_enc")?;
    let boot_toml = local_enc_toml("local_enc", &enc_dir, None, &[&pub1], None, None);

    // Pre-init `local-qualify` passes without DB, OAuth, or age identities
    let qual_cfg = Config::from_toml_for_local_qualify(&boot_toml, &store_name)?;
    assert!(qual_cfg.is_encrypted);
    let pre_report = run_local_filesystem_qualification(&qual_cfg.blob_dir, qual_cfg.is_encrypted)?;
    assert!(
        pre_report.passed,
        "pre-init local-qualify failed: {pre_report:?}"
    );

    let boot = Config::from_toml_for_encrypted_keys_init_with_env(
        &boot_toml,
        &store_name,
        |_| None,
        no_fs_read,
    )?;
    let init = run_keys_init_encrypted(&boot, Some(&parsed_id1), false).await?;

    // Post-init `local-qualify` also passes (and probes both `blobs/` and `keys/`)
    let post_report =
        run_local_filesystem_qualification(&qual_cfg.blob_dir, qual_cfg.is_encrypted)?;
    assert!(
        post_report.passed,
        "post-init local-qualify failed: {post_report:?}"
    );

    let strict_toml = local_enc_toml(
        "local_enc",
        &enc_dir,
        Some((init.store_id, 1, 2, &[(1, init.commitment.as_str())])),
        &[&pub1],
        None,
        None,
    );
    let cli_bundle = Config::from_toml_for_encrypted_cli_with_env(
        &strict_toml,
        &store_name,
        true,
        |v| match v {
            "MYCTX_STORE_LOCAL_ENC_IDENTITIES" => Some(id1_str.clone()),
            _ => None,
        },
        no_fs_read,
    )?;

    let store =
        open_encrypted_store_from_cli_bundle(&cli_bundle, &SecretString::from(id1_str)).await?;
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
async fn backup_manifest_json_null_and_fail_closed_cases() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let fx = TestLocalEncFixture::init_new("lc-backup-manifest").await?;
    let cas_dir = fx.base.join("cas");
    fs::create_dir_all(cas_dir.join("sha256"))?;
    fs::create_dir_all(cas_dir.join(".tmp"))?;
    [&cas_dir, &cas_dir.join("sha256"), &cas_dir.join(".tmp")]
        .into_iter()
        .try_for_each(|d| {
            fs::set_permissions(d, fs::Permissions::from_mode(0o700))?;
            anyhow::Ok(())
        })?;

    let cfg_path = fx.base.join("config.toml");
    let full_toml = format!(
        "{}\n\
         [files.stores.myb2]\n\
         type = \"s3\"\n\
         endpoint = \"https://s3.us-west-004.backblazeb2.com\"\n\
         region = \"us-west-004\"\n\
         bucket = \"example-bucket\"\n\
         prefix = \"prod\"\n\n\
         [files.stores.myb2.encryption]\n\
         mode = \"encrypted\"\n\
         store_id = \"{s3_sid}\"\n\
         recipient_policy = \"pq-required\"\n\
         active_gen = 1\n\
         min_next_gen = 2\n\
         generations = [{{ id = 1, commitment = \"{commit}\" }}]\n\
         recipients = [\"{pub1}\"]\n",
        local_enc_toml(
            "local_enc",
            &fx.enc_dir,
            Some((fx.init.store_id, 1, 2, &[(1, fx.init.commitment.as_str())])),
            &[&fx.pub1],
            Some(&cas_dir),
            Some("local_enc"),
        ),
        s3_sid = StoreId::now_v7(),
        commit = fx.init.commitment,
        pub1 = fx.pub1,
    );
    fs::write(&cfg_path, &full_toml)?;

    // 1. Happy path: JSON + NUL-delimited output
    let manifest = build_backup_manifest_with_env(&cfg_path, &[])?;
    assert_eq!(manifest.config_path, cfg_path);
    assert_eq!(manifest.local_stores.len(), 2);
    assert_eq!(manifest.local_stores[0].name, "local");
    assert_eq!(manifest.local_stores[0].kind, "local_cas");
    assert_eq!(manifest.local_stores[0].store_id, None);
    assert_eq!(manifest.local_stores[1].name, "local_enc");
    assert_eq!(manifest.local_stores[1].kind, "local_encrypted");
    assert_eq!(
        manifest.local_stores[1].store_id.as_deref(),
        Some(fx.init.store_id.to_string().as_str())
    );
    assert_eq!(manifest.restic_excludes, vec![".tmp", ".maintenance.lock"]);

    let expected_paths = vec![
        cfg_path.clone(),
        cas_dir.join("sha256"),
        fx.enc_dir.join(LOCAL_STORE_MARKER_FILE),
        fx.enc_dir.join("keys"),
        fx.enc_dir.join("blobs"),
    ];
    assert_eq!(manifest.backup_paths, expected_paths);
    // Never includes `.tmp` or `.maintenance.lock`
    manifest.backup_paths.iter().for_each(|p| {
        let s = p.to_string_lossy();
        assert!(!s.contains(".tmp"), "backup_paths must exclude .tmp: {s}");
        assert!(
            !s.contains(".maintenance.lock"),
            "backup_paths must exclude .maintenance.lock: {s}"
        );
    });

    // Verify JSON schema fields (`store_id` omitted on local_cas, present on local_encrypted)
    let json_val = serde_json::to_value(&manifest)?;
    assert!(json_val["local_stores"][0].get("store_id").is_none());
    assert_eq!(
        json_val["local_stores"][1]["store_id"],
        fx.init.store_id.to_string()
    );

    // Verify `--null` exact NUL-delimited byte stream
    let mut nul_buf = Vec::new();
    manifest.write_null_delimited(&mut nul_buf)?;
    assert_eq!(nul_buf.last(), Some(&0u8));
    let split: Vec<&[u8]> = nul_buf
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .collect();
    assert_eq!(split.len(), expected_paths.len());
    split
        .iter()
        .zip(expected_paths.iter())
        .try_for_each(|(actual, expected)| {
            assert_eq!(std::str::from_utf8(actual)?, expected.to_string_lossy());
            anyhow::Ok(())
        })?;

    // 2. Fail-closed: missing pinned `keys/gen-1.age`
    let gen1_path = fx.enc_dir.join("keys/gen-1.age");
    let gen1_backup = fs::read(&gen1_path)?;
    fs::remove_file(&gen1_path)?;
    assert!(
        build_backup_manifest_with_env(&cfg_path, &[]).is_err(),
        "missing pinned keys/gen-1.age must fail closed"
    );
    fs::write(&gen1_path, &gen1_backup)?;
    fs::set_permissions(&gen1_path, fs::Permissions::from_mode(0o600))?;

    // 3. Fail-closed: missing `.myctx-store` marker
    let marker_path = fx.enc_dir.join(LOCAL_STORE_MARKER_FILE);
    let marker_backup = fs::read(&marker_path)?;
    fs::remove_file(&marker_path)?;
    assert!(
        build_backup_manifest_with_env(&cfg_path, &[]).is_err(),
        "missing .myctx-store must fail closed"
    );
    fs::write(&marker_path, &marker_backup)?;
    fs::set_permissions(&marker_path, fs::Permissions::from_mode(0o600))?;

    // 4. Fail-closed: missing `sha256/` in LocalPlaintext
    fs::remove_dir(cas_dir.join("sha256"))?;
    assert!(
        build_backup_manifest_with_env(&cfg_path, &[]).is_err(),
        "missing LocalPlaintext sha256/ must fail closed"
    );
    fs::create_dir(cas_dir.join("sha256"))?;
    fs::set_permissions(cas_dir.join("sha256"), fs::Permissions::from_mode(0o700))?;

    // 5. Fail-closed: missing config file
    assert!(
        build_backup_manifest_with_env(&fx.base.join("nonexistent.toml"), &[]).is_err(),
        "missing config.toml must fail closed"
    );

    // 6. Fail-closed: 0-byte pinned `keys/gen-1.age`
    fs::write(&gen1_path, [])?;
    fs::set_permissions(&gen1_path, fs::Permissions::from_mode(0o600))?;
    let Err(empty_err) = build_backup_manifest_with_env(&cfg_path, &[]) else {
        anyhow::bail!("0-byte pinned keys/gen-1.age must fail closed");
    };
    assert!(
        format!("{empty_err:#}").contains("empty"),
        "expected empty envelope diagnostic, got: {empty_err:#}"
    );

    // 7. Fail-closed: oversize pinned `keys/gen-1.age` (> MAX_GEN_ENVELOPE_BYTES)
    fs::write(&gen1_path, vec![b'x'; MAX_GEN_ENVELOPE_BYTES + 1])?;
    fs::set_permissions(&gen1_path, fs::Permissions::from_mode(0o600))?;
    let Err(oversize_err) = build_backup_manifest_with_env(&cfg_path, &[]) else {
        anyhow::bail!("oversize pinned keys/gen-1.age must fail closed");
    };
    assert!(
        format!("{oversize_err:#}").contains("exceeds maximum envelope size"),
        "expected oversize envelope diagnostic, got: {oversize_err:#}"
    );
    fs::write(&gen1_path, &gen1_backup)?;
    fs::set_permissions(&gen1_path, fs::Permissions::from_mode(0o600))?;

    // 8. Fail-closed: symlinked `config.toml`
    let symlink_cfg = fx.base.join("config-link.toml");
    std::os::unix::fs::symlink(&cfg_path, &symlink_cfg)?;
    let Err(sym_err) = build_backup_manifest_with_env(&symlink_cfg, &[]) else {
        anyhow::bail!("symlinked config.toml must fail closed");
    };
    assert!(
        format!("{sym_err:#}").contains("symlink"),
        "expected symlink diagnostic, got: {sym_err:#}"
    );

    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn backup_manifest_validates_identities_and_escapes_restic_excludes() -> Result<()> {
    use std::os::unix::fs::symlink;

    let fx = TestLocalEncFixture::init_new("lc-manifest-id-check").await?;
    let cfg_path = fx.base.join("config.toml");
    fs::write(&cfg_path, fx.g1_toml(&[&fx.pub1]))?;

    let sibling_keys_dir = fx.base.join("enc-keys");
    let glob_keys_dir = fx.base.join("keys");
    fs::create_dir_all(&sibling_keys_dir)?;
    fs::create_dir_all(&glob_keys_dir)?;
    let sibling_id = sibling_keys_dir.join("id.key");
    fs::write(&sibling_id, b"dummy-id")?;
    let glob_id = glob_keys_dir.join(r"id[*]?\.key");
    fs::write(&glob_id, b"dummy-glob-id")?;

    // 1. Relative identity path is rejected fail-closed.
    let Err(rel_err) = build_backup_manifest_with_env(
        &cfg_path,
        &[("MYCTX_BLOBS_IDENTITIES_FILE", "secrets/id.key")],
    ) else {
        anyhow::bail!("relative identity path must be rejected");
    };
    assert!(
        format!("{rel_err:#}").contains("must be an absolute path"),
        "unexpected error: {rel_err:#}"
    );

    // 2. Identity paths containing `.` or `..` components are rejected fail-closed.
    [
        format!("{}/blobs/../keys/id.key", fx.enc_dir.display()),
        format!("{}/./id.key", sibling_keys_dir.display()),
    ]
    .into_iter()
    .try_for_each(|bad_id| {
        let Err(dot_err) =
            build_backup_manifest_with_env(&cfg_path, &[("MYCTX_BLOBS_IDENTITIES_FILE", &bad_id)])
        else {
            anyhow::bail!("identity path with '.' or '..' must be rejected: {bad_id}");
        };
        assert!(
            format!("{dot_err:#}").contains("must not contain '.' or '..' path components"),
            "unexpected error for {bad_id}: {dot_err:#}"
        );
        anyhow::Ok(())
    })?;

    // 3. Identity path inside store via symlinked parent (even when leaf doesn't exist yet).
    let store_alias = fx.base.join("store_alias");
    symlink(&fx.enc_dir, &store_alias)?;
    let aliased_id = store_alias.join("keys/id.key").display().to_string();
    assert!(
        build_backup_manifest_with_env(&cfg_path, &[("MYCTX_BLOBS_IDENTITIES_FILE", &aliased_id)],)
            .is_err(),
        "identity path aliasing inside store via symlink must be rejected"
    );

    // 3b. Symlinked final identity file pointing into store (absolute, relative, and dangling).
    let secret_inside = fx.enc_dir.join("keys/leaked.key");
    fs::write(&secret_inside, b"secret-inside-store")?;
    let abs_sym = sibling_keys_dir.join("abs-to-store.key");
    symlink(&secret_inside, &abs_sym)?;
    let rel_sym = sibling_keys_dir.join("rel-to-store.key");
    symlink("../enc/keys/leaked.key", &rel_sym)?;
    let dangling_rel_sym = sibling_keys_dir.join("dangling-to-store.key");
    symlink("../enc/keys/future.key", &dangling_rel_sym)?;
    [&abs_sym, &rel_sym, &dangling_rel_sym]
        .into_iter()
        .try_for_each(|sym_id| {
            let s = sym_id.display().to_string();
            let Err(err) =
                build_backup_manifest_with_env(&cfg_path, &[("MYCTX_BLOBS_IDENTITIES_FILE", &s)])
            else {
                anyhow::bail!("symlinked identity file into store must fail: {s}");
            };
            assert!(
                format!("{err:#}").contains("refusing to back up path"),
                "unexpected error for {s}: {err:#}"
            );
            anyhow::Ok(())
        })?;

    // 3c. Symlink loop as identity file fails closed.
    let loop_a = sibling_keys_dir.join("loop-a.key");
    let loop_b = sibling_keys_dir.join("loop-b.key");
    symlink(&loop_b, &loop_a)?;
    symlink(&loop_a, &loop_b)?;
    let loop_s = loop_a.display().to_string();
    assert!(
        build_backup_manifest_with_env(&cfg_path, &[("MYCTX_BLOBS_IDENTITIES_FILE", &loop_s)],)
            .is_err(),
        "symlink loop identity file must fail closed"
    );

    // 4. Similarly prefixed sibling dir (`enc-keys`), glob metacharacters (`\`, `*`, `?`,
    //    `[`, `]`), and safe outside symlink emit exact anchored escaped excludes for both
    //    link and resolved physical target.
    let safe_link = glob_keys_dir.join("safe-link.key");
    symlink(&sibling_id, &safe_link)?;
    let safe_link_s = safe_link.display().to_string();
    let glob_id_s = glob_id.display().to_string();
    let manifest = build_backup_manifest_with_env(
        &cfg_path,
        &[
            ("MYCTX_BLOBS_IDENTITIES_FILE", &safe_link_s),
            ("MYCTX_STORE_LOCAL_ENC_IDENTITIES_FILE", &glob_id_s),
        ],
    )?;

    let canonical_sibling_id = sibling_id.canonicalize()?;
    let expected_escaped_glob = format!("{}/id\\[\\*\\]\\?\\\\.key", glob_keys_dir.display());
    assert!(manifest.restic_excludes.contains(&".tmp".to_string()));
    assert!(
        manifest
            .restic_excludes
            .contains(&".maintenance.lock".to_string())
    );
    assert!(manifest.restic_excludes.contains(&safe_link_s));
    assert!(
        manifest
            .restic_excludes
            .contains(&canonical_sibling_id.display().to_string())
    );
    assert!(manifest.restic_excludes.contains(&expected_escaped_glob));
    assert!(
        !manifest.restic_excludes.contains(&glob_id_s),
        "raw unescaped glob pattern must never be emitted: {:?}",
        manifest.restic_excludes
    );

    // Verify `--restic-excludes-null` NUL-delimited serialization matches `restic_excludes`.
    let mut ex_buf = Vec::new();
    manifest.write_restic_excludes_null_delimited(&mut ex_buf)?;
    assert_eq!(ex_buf.last(), Some(&0u8));
    let parsed_excludes: Vec<String> = ex_buf
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).to_string())
        .collect();
    assert_eq!(parsed_excludes, manifest.restic_excludes);

    // 5. Env identity path whitespace handling matches `config.rs`: surrounding whitespace is
    //    trimmed, whitespace-only values are ignored, and interior spaces are preserved.
    let spaced_id = sibling_keys_dir.join("my secret id.key");
    fs::write(&spaced_id, b"dummy-spaced-id")?;
    let padded_spaced_id = format!("  \t{}  \n", spaced_id.display());
    let ws_manifest = build_backup_manifest_with_env(
        &cfg_path,
        &[
            ("MYCTX_BLOBS_IDENTITIES_FILE", "   \t  "),
            ("MYCTX_STORE_LOCAL_ENC_IDENTITIES_FILE", &padded_spaced_id),
        ],
    )?;
    assert!(
        ws_manifest
            .restic_excludes
            .contains(&spaced_id.display().to_string()),
        "trimmed path with interior spaces must be emitted in restic_excludes: {:?}",
        ws_manifest.restic_excludes
    );
    let padded_inside = format!("  {}  ", secret_inside.display());
    assert!(
        build_backup_manifest_with_env(
            &cfg_path,
            &[("MYCTX_BLOBS_IDENTITIES_FILE", &padded_inside)],
        )
        .is_err(),
        "whitespace-padded identity path inside store must still fail containment check"
    );

    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn keys_rewrap_with_identity_override_ignores_missing_env_identity_file() -> Result<()> {
    let fx = TestLocalEncFixture::init_new("lc-rewrap-override").await?;
    let new_server_id = age::pq::Identity::generate();
    let new_server_pub = new_server_id.to_public().to_string();
    let new_server_path = write_0600_key(fx.base.path(), "new-server.key", &new_server_id)?;

    let rewrap_toml = fx.g1_toml(&[&fx.pub1, &new_server_pub]);
    let missing_path = fx.base.join("lost-server.key").display().to_string();
    let lookup = |k: &str| match k {
        "MYCTX_BLOBS_IDENTITIES_FILE" => Some(missing_path.clone()),
        _ => None,
    };

    // Without skipping env identities, missing MYCTX_BLOBS_IDENTITIES_FILE fails.
    assert!(
        Config::from_toml_for_encrypted_cli_with_env(
            &rewrap_toml,
            &fx.store_name,
            true,
            lookup,
            |p| fs::read_to_string(p),
        )
        .is_err(),
        "loading env identities must fail when MYCTX_BLOBS_IDENTITIES_FILE is missing"
    );

    // When `--identity` is passed, `load_identities = false` skips the broken env path
    // and lost-key recovery rewrap succeeds cleanly!
    let bundle = Config::from_toml_for_encrypted_cli_with_env(
        &rewrap_toml,
        &fx.store_name,
        false,
        lookup,
        |p| fs::read_to_string(p),
    )?;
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
    let pub1 = id1.to_public().to_string();
    let id1_path = write_0600_key(base.path(), "id1.key", &id1)?;
    let enc_name = StoreName::parse_strict("local_enc")?;

    // 1. `keys init` with a symlink root aliasing existing `local` store fails closed in
    //    Stage 2 even if the symlink appears after Stage 1 TOML validation.
    let alias_root_toml = local_enc_toml(
        "local_enc",
        &symlink_to_cas,
        None,
        &[&pub1],
        Some(&cas_dir),
        Some("local"),
    );
    let boot1 = Config::from_toml_for_encrypted_keys_init_with_env(
        &alias_root_toml,
        &enc_name,
        |_| None,
        no_fs_read,
    )?;
    // 2. Also parse the nested-under-alias config before creating the symlink so Stage 1 sees
    //    distinct lexical paths while Stage 2 inspects real `(st_dev, st_ino)`.
    let nested_under_alias = symlink_to_cas.join("nested_enc");
    let nested_toml = local_enc_toml(
        "local_enc",
        &nested_under_alias,
        None,
        &[&pub1],
        Some(&cas_dir),
        Some("local"),
    );
    let boot2 = Config::from_toml_for_encrypted_keys_init_with_env(
        &nested_toml,
        &enc_name,
        |_| None,
        no_fs_read,
    )?;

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
    let init_solo_toml = local_enc_toml("local_enc", &real_enc, None, &[&pub1], None, None);
    let solo_boot = Config::from_toml_for_encrypted_keys_init_with_env(
        &init_solo_toml,
        &enc_name,
        |_| None,
        no_fs_read,
    )?;
    let _ = run_keys_init_encrypted(&solo_boot, None, false).await?;

    let recover_overlap_toml = local_enc_toml(
        "local_enc",
        &parent_alias.join("real_enc"),
        None,
        &[&pub1],
        Some(&real_enc),
        Some("local"),
    );
    let recover_boot = Config::from_toml_for_encrypted_inspect_with_env(
        &recover_overlap_toml,
        &enc_name,
        |_| None,
        no_fs_read,
    )?;
    std::os::unix::fs::symlink(base.path(), &parent_alias)?;
    assert!(
        run_keys_init_recover_existing(&recover_boot, &id1_path)
            .await
            .is_err(),
        "keys init --recover-existing must reject overlapping local store roots"
    );

    // 4. Disjoint newly-created target succeeds with sibling `local` store configured.
    let disjoint_new = base.join("disjoint_new");
    let disjoint_toml = local_enc_toml(
        "local_enc",
        &disjoint_new,
        None,
        &[&pub1],
        Some(&cas_dir),
        Some("local"),
    );
    let disjoint_boot = Config::from_toml_for_encrypted_keys_init_with_env(
        &disjoint_toml,
        &enc_name,
        |_| None,
        no_fs_read,
    )?;
    let init_ok = run_keys_init_encrypted(&disjoint_boot, None, false).await?;
    assert!(disjoint_new.join(LOCAL_STORE_MARKER_FILE).exists());
    let recover_ok = run_keys_init_recover_existing(&disjoint_boot, &id1_path).await?;
    assert_eq!(recover_ok.store_id, init_ok.store_id);
    assert!(!recover_ok.marker_created);
    Ok(())
}

#[test]
fn validate_referenced_store_uris_rejects_unconfigured_and_malformed_stores() -> Result<()> {
    let id1 = age::pq::Identity::generate();
    let pub1 = id1.to_public().to_string();
    let store_id = StoreId::now_v7();
    let commit = GenerationCommitment::try_new("a".repeat(64))?;
    let toml = local_enc_toml(
        "local_enc",
        Path::new("/tmp/lc-val-uris-enc"),
        Some((store_id, 1, 2, &[(1, commit.as_str())])),
        &[&pub1],
        Some(Path::new("/tmp/lc-val-uris-cas")),
        Some("local_enc"),
    );
    let files = Config::from_toml_files_only(&toml)?;

    let blob1 = Uuid::now_v7();
    let blob2 = Uuid::now_v7();
    validate_referenced_store_uris(&files, &[format!("store:local_enc/v1/{blob1}")])?;

    // Unconfigured / renamed store AND plaintext store referenced via store:* both fail closed.
    let Err(unconf_err) = validate_referenced_store_uris(
        &files,
        &[
            format!("store:local_enc/v1/{blob1}"),
            format!("store:old_renamed/v1/{blob2}"),
            format!("store:local/v1/{blob2}"),
        ],
    ) else {
        anyhow::bail!("unconfigured or non-encrypted store references must fail closed");
    };
    let msg = format!("{unconf_err:#}");
    assert!(msg.contains("old_renamed"), "expected old_renamed in {msg}");
    assert!(msg.contains("local"), "expected local in {msg}");

    // Malformed store:* URI fails closed.
    let Err(bad_err) = validate_referenced_store_uris(&files, &["store:broken/not-v1".to_string()])
    else {
        anyhow::bail!("malformed store:* URI must fail closed");
    };
    assert!(
        format!("{bad_err:#}").contains("malformed"),
        "expected malformed diagnostic, got: {bad_err:#}"
    );
    Ok(())
}

#[test]
fn keys_inspect_snippet_includes_multigen_merge_note_and_parses_as_toml() -> Result<()> {
    let id1 = age::pq::Identity::generate();
    let rec = AgeRecipient::try_new_pq(id1.to_public().to_string())?;
    let outcome = KeysInspectOutcome {
        store_name: StoreName::parse_strict("local_enc")?,
        store_id: StoreId::now_v7(),
        gen_id: 2,
        min_next_gen: 3,
        commitment: GenerationCommitment::try_new("b".repeat(64))?,
        envelope_location: "/srv/enc/keys/gen-2.age".to_string(),
        marker_present: true,
        marker_initial_store_name: Some(StoreName::parse_strict("local_enc")?),
    };
    let snippet = outcome.render_toml_snippet(&[rec]);
    assert!(
        snippet.contains("# NOTE:") && snippet.contains("generations = [...]"),
        "inspect snippet must include multi-gen merge warning: {snippet}"
    );
    let full_toml = format!(
        "[files]\ndefault_store = \"local_enc\"\n\n[files.stores.local_enc]\ntype = \"local\"\nblob_dir = \"/tmp/lc-inspect-snippet-test\"\n\n{snippet}"
    );
    let files = Config::from_toml_files_only(&full_toml)?;
    let enc_name = StoreName::parse_strict("local_enc")?;
    let enc = files
        .encrypted_store(&enc_name)
        .context("expected local_enc in parsed snippet config")?;
    assert_eq!(enc.active_gen, Some(2));
    assert_eq!(enc.min_next_gen, Some(3));
    Ok(())
}

#[cfg(unix)]
#[test]
fn restic_backup_script_smoke_and_sanity_guards() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Command;

    let script_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/integrations/restic/backup.sh")
        .canonicalize()
        .context("failed locating examples/integrations/restic/backup.sh")?;

    let base = TestTempDir::new("lc-backup-sh")?;
    let bin_dir = base.join("bin");
    let staging_dir = base.join("staging");
    let store_dir = base.join("store");
    let restic_log = base.join("restic-args.log");
    let manifest_src = base.join("manifest.nul");
    let excludes_src = base.join("excludes.nul");
    let config_file = base.join("config.toml");

    fs::create_dir_all(&bin_dir)?;
    fs::create_dir_all(&staging_dir)?;
    fs::create_dir_all(store_dir.join("blobs"))?;
    fs::create_dir_all(store_dir.join("keys"))?;
    fs::write(&config_file, b"[files]\n")?;

    let write_stub = |name: &str, body: &str| -> Result<PathBuf> {
        let p = bin_dir.join(name);
        fs::write(&p, body)?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700))?;
        Ok(p)
    };
    let stub_lc = write_stub(
        "myctx",
        "#!/usr/bin/env bash\n\
         if [[ \"$1\" == \"backup-manifest\" ]]; then\n\
           for a in \"$@\"; do\n\
             if [[ \"$a\" == \"--restic-excludes-null\" ]]; then cat \"${MOCK_EXCLUDES_FILE}\"; exit 0; fi\n\
           done\n\
           cat \"${MOCK_MANIFEST_FILE}\"; exit 0;\n\
         fi\n\
         exit 1\n",
    )?;
    write_stub(
        "pg_dump",
        "#!/usr/bin/env bash\nwhile (( $# > 0 )); do if [[ \"$1\" == \"-f\" ]]; then printf 'PGDMP' > \"$2\"; exit 0; fi; shift; done\nexit 1\n",
    )?;
    write_stub(
        "restic",
        "#!/usr/bin/env bash\nif [[ \"$1\" == \"backup\" ]]; then : > \"${MOCK_RESTIC_LOG}\"; for a in \"$@\"; do printf '%s\\0' \"$a\" >> \"${MOCK_RESTIC_LOG}\"; done; fi\nexit 0\n",
    )?;

    let write_nul = |path: &Path, items: &[&str]| -> Result<()> {
        let mut bytes = Vec::new();
        items.iter().for_each(|item| {
            bytes.extend_from_slice(item.as_bytes());
            bytes.push(0);
        });
        fs::write(path, bytes)?;
        Ok(())
    };

    let base_path_env = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let run_script = || -> Result<std::process::Output> {
        if let Err(err) = fs::remove_file(&restic_log)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(error = %err, "failed to clean up temporary path");
        }
        Ok(Command::new("/bin/bash")
            .arg(&script_path)
            .env("PATH", &base_path_env)
            .env("RESTIC_REPOSITORY", "local:/tmp/unused-repo")
            .env("BACKUP_STAGING_DIR", &staging_dir)
            .env("ALLOW_UNLOCKED_BACKUP", "1")
            // Without it, root would switch to the postgres account.
            .env("PGHOST", "/run/postgresql")
            .env("MYCTX_BIN", &stub_lc)
            .env("MOCK_MANIFEST_FILE", &manifest_src)
            .env("MOCK_EXCLUDES_FILE", &excludes_src)
            .env("MOCK_RESTIC_LOG", &restic_log)
            .env_remove("CONFIG_FILE")
            .env_remove("MCP_CONFIG_FILE")
            .output()?)
    };

    // 1. Happy path: script forwards manifest paths + restic excludes from backup-manifest.
    let cfg_s = config_file.display().to_string();
    let blobs_s = store_dir.join("blobs").display().to_string();
    let keys_s = store_dir.join("keys").display().to_string();
    write_nul(&manifest_src, &[&cfg_s, &blobs_s, &keys_s])?;
    write_nul(
        &excludes_src,
        &[".tmp", ".maintenance.lock", r"/etc/keys/id\[\*\].key"],
    )?;
    let out_ok = run_script()?;
    assert!(
        out_ok.status.success(),
        "backup.sh smoke test failed; stderr={}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    let args: Vec<String> = fs::read(&restic_log)?
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).to_string())
        .collect();
    assert!(args.contains(&cfg_s));
    assert!(args.contains(&blobs_s));
    assert!(args.contains(&keys_s));
    let excludes: Vec<String> = args
        .windows(2)
        .filter(|w| w[0] == "--exclude")
        .map(|w| w[1].clone())
        .collect();
    assert_eq!(
        excludes,
        vec![".tmp", ".maintenance.lock", r"/etc/keys/id\[\*\].key"]
    );

    // 2. Bash 3.2 sanity guards reject relative paths, `.`/`..` components, `/` and `//` paths.
    let dot_path = store_dir.join("blobs/../keys").display().to_string();
    let double_slash_path = format!("{}//blobs", store_dir.display());
    [
        "relative/store/blobs",
        dot_path.as_str(),
        "/",
        "//",
        "///",
        double_slash_path.as_str(),
    ]
    .into_iter()
    .try_for_each(|bad_entry| {
        write_nul(&manifest_src, &[bad_entry])?;
        let out_bad = run_script()?;
        assert!(
            !out_bad.status.success(),
            "bad manifest path must be rejected: {bad_entry}"
        );
        assert!(
            !restic_log.exists(),
            "restic must not run on bad manifest path: {bad_entry}"
        );
        anyhow::Ok(())
    })?;

    Ok(())
}

#[tokio::test]
async fn auto_fallback_on_501_supports_b2_lifecycle_with_head_guards() -> Result<()> {
    let mock = myctx_blobs::mock_s3::MockS3Server::start("b2-cli-test").await?;
    mock.set_reject_conditional_put(true);
    let store_name = StoreName::try_new("myb2")?;

    let id1 = age::pq::Identity::generate();
    let pub1 = id1.to_public().to_string();
    let id1_str = id1.to_string().expose_secret().to_string();
    let parsed_id1 = ParsedIdentities::parse(&id1_str, false)?;

    let id2 = age::pq::Identity::generate();
    let pub2 = id2.to_public().to_string();
    let id2_str = id2.to_string().expose_secret().to_string();
    let both_ids = ParsedIdentities::parse(&format!("{id1_str}\n{id2_str}"), false)?;

    // 1. Zero-config: keys init automatically falls back on 501 and refuses duplicate overwrite.
    let boot_toml = format!(
        r#"
[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
endpoint = "{ep}"
region = "us-east-005"
bucket = "{bkt}"
prefix = "prod"
path_style = true
allow_insecure_http = true

[files.stores.myb2.encryption]
mode = "encrypted"
recipient_policy = "pq-required"
recipients = ["{pub1}"]
"#,
        ep = mock.endpoint(),
        bkt = mock.bucket(),
    );
    let boot = Config::from_toml_for_encrypted_keys_init_with_env(
        &boot_toml,
        &store_name,
        |v| match v {
            "MYCTX_STORE_MYB2_ACCESS_KEY_ID" => Some("AKIAUNIT".to_string()),
            "MYCTX_STORE_MYB2_SECRET_ACCESS_KEY" => Some("secretunit".to_string()),
            _ => None,
        },
        |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
    )?;
    let init = run_keys_init_encrypted(&boot, Some(&parsed_id1), false).await?;
    assert_eq!(init.gen_id, 1);

    let dup_err = run_keys_init_encrypted(&boot, Some(&parsed_id1), false)
        .await
        .err()
        .context("second keys init must refuse to overwrite existing gen-1.age")?;
    assert!(format!("{dup_err:#}").contains("already exists"));

    // 2. keys rewrap automatically falls back on 501 and rotates recipients cleanly.
    let strict_toml = format!(
        r#"
[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
endpoint = "{ep}"
region = "us-east-005"
bucket = "{bkt}"
prefix = "prod"
path_style = true
allow_insecure_http = true

[files.stores.myb2.encryption]
mode = "encrypted"
store_id = "{sid}"
recipient_policy = "pq-required"
active_gen = 1
min_next_gen = 2
generations = [{{ id = 1, commitment = "{commit}" }}]
recipients = ["{pub2}"]
"#,
        ep = mock.endpoint(),
        bkt = mock.bucket(),
        sid = init.store_id,
        commit = init.commitment,
    );
    let bundle = Config::from_toml_for_encrypted_cli_with_env(
        &strict_toml,
        &store_name,
        true,
        |v| match v {
            "MYCTX_STORE_MYB2_ACCESS_KEY_ID" => Some("AKIAUNIT".to_string()),
            "MYCTX_STORE_MYB2_SECRET_ACCESS_KEY" => Some("secretunit".to_string()),
            "MYCTX_STORE_MYB2_IDENTITIES" => Some(format!("{id1_str}\n{id2_str}")),
            _ => None,
        },
        |_| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unused")),
    )?;
    let rewrap =
        run_keys_rewrap_encrypted_with_parsed_identities(&bundle, None, both_ids, None, false)
            .await?;
    assert_eq!(rewrap.rewrapped.len(), 1);
    assert_ne!(rewrap.rewrapped[0].old_etag, rewrap.rewrapped[0].new_etag);

    // 3. rotate-gen --init-only automatically falls back on 501 and refuses duplicates.
    let parsed_id2 = ParsedIdentities::parse(&id2_str, false)?;
    let rot = run_keys_rotate_gen_init_encrypted(&bundle, Some(&parsed_id2)).await?;
    assert_eq!(rot.gen_id, 2);
    assert_eq!(rot.min_next_gen, 3);

    let EncryptedStoreCliTarget::S3 { store, credentials } = &bundle.target else {
        anyhow::bail!("expected S3 store target");
    };
    let client = S3Client::new(store, credentials)?;
    let backend = S3KeyEnvelopeBackend::new(client, (**store).clone());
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
