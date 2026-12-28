use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use myctx_config::{Config, EncryptedStoreCliTarget, RecipientPolicy};
use myctx_keyfiles::{AgeRecipient, ParsedIdentities};
use myctx_types::{BlobId, BlobRef, StoreId, StoreName};
use secrecy::{ExposeSecret as _, SecretString};

use super::keys::run_keys_rewrap_encrypted_with_parsed_identities;
use super::*;
use crate::test_helpers::TestTempDir;
use crate::{
    BlobStore as _, GenKekEnvelope, KeyEnvelopeBackend as _, MockS3Server, S3Client,
    S3KeyEnvelopeBackend, decrypt_gen_kek_envelope, encrypt_gen_kek_envelope, encrypt_lcb2_bytes,
};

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
    assert!(fx.enc_dir.join(".myctx-store").is_file());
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
    fs::remove_file(fx.enc_dir.join(".myctx-store"))?;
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
    assert!(fx.enc_dir.join(".myctx-store").is_file());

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

    use crate::run_local_filesystem_qualification;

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
    assert!(disjoint_new.join(".myctx-store").exists());
    let recover_ok = run_keys_init_recover_existing(&disjoint_boot, &id1_path).await?;
    assert_eq!(recover_ok.store_id, init_ok.store_id);
    assert!(!recover_ok.marker_created);
    Ok(())
}

#[tokio::test]
async fn auto_fallback_on_501_supports_b2_lifecycle_with_head_guards() -> Result<()> {
    let mock = crate::mock_s3::MockS3Server::start("b2-cli-test").await?;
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
                &crate::EnvelopeVersion::S3Etag(Some("\"stale-etag-mismatch\"".to_string())),
                b"stale",
            )
            .await
            .is_err()
    );

    Ok(())
}
