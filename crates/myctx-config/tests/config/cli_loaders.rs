use std::collections::HashMap;
use std::path::PathBuf;

use anyhow::Context;
use myctx_age_keys::new_identity;
use myctx_config::{Config, EncryptedStoreCliTarget, RuntimeSecrets};
use myctx_types::{StoreId, StoreName};

use crate::fixtures::{
    base_toml, local_enc_store_block, public_keys, s3_store_block, secret_file, store_test_secrets,
    wrap_files_toml,
};

#[test]
fn bootstrap_mode_loads_s3_store_before_keys_init_and_rejects_strict() -> anyhow::Result<()> {
    let pq = myctx_test_basics::test_pq_age_recipient(21)?;
    let pre_init_toml = base_toml(&format!(
        r#"
[files]
default_store = "myb2"

[files.stores.myb2]
type = "s3"
access_key_id = "AKIAEXAMPLE"
secret_access_key = "SECRETEXAMPLE"
endpoint = "https://s3.us-west-004.backblazeb2.com"
region = "us-west-004"
bucket = "myctx-blobs"
prefix = "prod"

[files.stores.myb2.encryption]
mode = "encrypted"
recipient_policy = "pq-required"
recipients = ["{pq}"]
"#
    ));

    let store_name = StoreName::try_new("myb2")?;

    // Strict mode MUST fail before store_id / generations exist
    assert!(Config::from_toml_and_secrets(&pre_init_toml, store_test_secrets(&["myb2"])?).is_err());

    // Bootstrap mode (`keys --store myb2 init`) succeeds without DB/OAuth/identities/store_id
    let boot = Config::from_toml_for_encrypted_keys_init(&pre_init_toml, &store_name)?;
    assert_eq!(boot.store_name, store_name);
    let boot = boot.target.into_s3(&store_name)?;
    assert!(boot.encryption.store_id.is_none());
    assert!(boot.encryption.generations.is_empty());
    assert_eq!(
        boot.credentials.access_key_id.as_ref().expose(),
        "AKIAEXAMPLE"
    );
    assert_eq!(
        boot.credentials.secret_access_key.as_ref().expose(),
        "SECRETEXAMPLE"
    );

    let empty = pre_init_toml.replace(
        "mode = \"encrypted\"",
        "mode = \"encrypted\"\nstore_id = '  '",
    );
    let boot = Config::from_toml_for_encrypted_keys_init(&empty, &store_name)?;
    assert!(boot.target.encryption().store_id.is_none());

    // Strict CLI loader rejects pre-init config
    assert!(
        Config::from_toml_for_encrypted_cli_with_env(&pre_init_toml, &store_name, true, |_| None)
            .is_err()
    );
    Ok(())
}

#[test]
fn backup_checks_s3_locations_and_pins_without_credentials() -> anyhow::Result<()> {
    let public = myctx_test_basics::test_pq_age_recipient(21)?;
    let store = s3_store_block(
        "archive",
        "https://s3.example.com",
        "archive",
        "files",
        &StoreId::now_v7().to_string(),
        &public,
    );
    let settings = format!("[files]\ndefault_store = 'archive'\n{store}")
        .replace("access_key_id = \"AKIAEXAMPLE\"", "")
        .replace("secret_access_key = \"SECRETEXAMPLE\"", "");
    let name = StoreName::try_new("archive")?;
    let files = Config::from_toml_files_only(&settings)?;
    let archive = files.s3_store(&name).context("missing archive")?;
    assert_eq!(archive.bucket.as_str(), "archive");
    assert!(Config::from_toml_for_encrypted_keys_init(&settings, &name).is_err());
    let invalid = settings.replace("active_gen = 1", "active_gen = 2");
    assert!(Config::from_toml_files_only(&invalid).is_err());
    Ok(())
}

#[test]
fn blob_commands_check_the_whole_config_but_files_only_commands_do_not() -> anyhow::Result<()> {
    let toml = base_toml("[files]\nmax_direct_upload_bytes = 3000000\nmax_blob_bytes = 4000000");
    let error = Config::from_toml_and_secrets(&toml, RuntimeSecrets::default())
        .err()
        .context("the server accepted an upload larger than a request")?;
    let reason = format!("{error:#}");
    assert!(
        reason.contains("server.mcp_max_request_body_bytes"),
        "{reason}"
    );
    [false, true]
        .into_iter()
        .try_for_each(|require_identities| {
            let error =
                Config::from_toml_for_blobs_cli_with_env(&toml, require_identities, |_| None)
                    .err()
                    .context("the command accepted an upload larger than a request")?;
            assert_eq!(format!("{error:#}"), reason);
            anyhow::Ok(())
        })?;
    let files = Config::from_toml_files_only(&toml)?;
    assert_eq!(files.max_direct_upload_bytes.into_inner(), 3_000_000);
    Ok(())
}

#[test]
fn each_command_loads_only_the_private_keys_that_it_needs() -> anyhow::Result<()> {
    let local_enc = StoreName::try_new("local_enc")?;
    let myb2 = StoreName::try_new("myb2")?;
    let pq = myctx_test_basics::test_pq_age_recipient(81)?;
    let id_local = StoreId::now_v7().to_string();
    let id_s3 = StoreId::now_v7().to_string();

    let dir = tempfile::tempdir()?;
    let (local_private, local_public) = new_identity()?;
    let (shared_private, shared_public) = new_identity()?;
    let local_id = secret_file(&dir, "local_id", local_private.as_ref().expose())?;
    let shared_id = secret_file(&dir, "shared_id", shared_private.as_ref().expose())?;
    let missing_id = dir.path().join("missing_id");
    let missing_id = missing_id.to_str().context("path")?;
    let env_map: HashMap<&str, &str> = HashMap::from([
        // Per-store identity for local_enc overrides shared MYCTX_BLOBS_IDENTITIES
        ("MYCTX_STORE_LOCAL_ENC_IDENTITIES_FILE", local_id.as_str()),
        ("MYCTX_BLOBS_IDENTITIES_FILE", shared_id.as_str()),
    ]);
    let lookup = |k: &str| env_map.get(k).map(|v| (*v).to_string());

    // Full TOML with 1 LocalEncrypted + 1 S3Encrypted
    let strict_toml = wrap_files_toml(&format!(
        "[files]\ndefault_store = \"local_enc\"\n{}\n{}",
        local_enc_store_block(
            "local_enc",
            "/tmp/lc-cli-enc",
            &id_local,
            &pq,
            "pq-required"
        ),
        s3_store_block("myb2", "https://s3.example.com", "bkt", "prod", &id_s3, &pq),
    ));

    // Every read of a file with identities fails.
    let missing = |k: &str| match k {
        "MYCTX_STORE_LOCAL_ENC_IDENTITIES_FILE" | "MYCTX_BLOBS_IDENTITIES_FILE" => {
            Some(missing_id.to_owned())
        }
        _ => lookup(k),
    };

    // blobs CLI with require_identities=false (gc-blobs) succeeds without reading any identity files
    let gc_cfg = Config::from_toml_for_blobs_cli_with_env(&strict_toml, false, missing)?;
    assert!(gc_cfg.secrets.store_identities(&local_enc).is_none());
    assert!(gc_cfg.secrets.store_identities(&myb2).is_none());

    let missing_keys = Config::from_toml_for_blobs_cli_with_env(&strict_toml, true, |_| None)
        .err()
        .context("verification accepted a missing identity")?;
    let reason = format!("{missing_keys:#}");
    assert!(
        reason.contains("MYCTX_STORE_LOCAL_ENC_IDENTITIES_FILE"),
        "{reason}"
    );

    // blobs CLI with require_identities=true loads identities for BOTH local_enc and myb2
    let verify_cfg = Config::from_toml_for_blobs_cli_with_env(&strict_toml, true, lookup)?;
    assert_eq!(
        public_keys(verify_cfg.secrets.store_identities(&local_enc))?,
        std::slice::from_ref(&local_public)
    );
    assert_eq!(
        public_keys(verify_cfg.secrets.store_identities(&myb2))?,
        std::slice::from_ref(&shared_public)
    );

    // Unified strict CLI loader for LocalEncrypted
    let local_cli =
        Config::from_toml_for_encrypted_cli_with_env(&strict_toml, &local_enc, true, lookup)?;
    assert!(matches!(
        local_cli.target,
        EncryptedStoreCliTarget::Local(_)
    ));
    assert_eq!(
        public_keys(local_cli.identities.as_ref())?,
        std::slice::from_ref(&local_public)
    );

    // Unified strict CLI loader with load_identities=false never touches identity files
    let local_cli_no_id =
        Config::from_toml_for_encrypted_cli_with_env(&strict_toml, &local_enc, false, missing)?;
    assert!(local_cli_no_id.identities.is_none());
    assert!(
        Config::from_toml_for_encrypted_cli_with_env(&strict_toml, &local_enc, true, missing,)
            .is_err(),
        "a missing identity file must fail when a command needs the identities"
    );

    // Only the shared identity file is set, and it is missing
    let lookups = std::cell::Cell::new(0);
    let shared_only = |k: &str| {
        (k == "MYCTX_BLOBS_IDENTITIES_FILE").then(|| {
            lookups.set(lookups.get() + 1);
            missing_id.to_owned()
        })
    };
    let load_shared_only = |load_identities| {
        Config::from_toml_for_encrypted_cli_with_env(
            &strict_toml,
            &local_enc,
            load_identities,
            shared_only,
        )
    };
    assert!(load_shared_only(false)?.identities.is_none());
    assert_eq!(
        lookups.get(),
        0,
        "no command looks for keys that it does not need"
    );
    let err = load_shared_only(true)
        .err()
        .context("a missing shared identity file must fail")?;
    let err = format!("{err:#}");
    assert!(err.contains("MYCTX_BLOBS_IDENTITIES_FILE names"), "{err}");
    assert!(!err.contains(missing_id), "{err}");
    assert_eq!(lookups.get(), 1);

    let s3_cli = Config::from_toml_for_encrypted_cli_with_env(&strict_toml, &myb2, true, lookup)?;
    assert!(matches!(s3_cli.target, EncryptedStoreCliTarget::S3(_)));

    // Pre-init LocalEncrypted bootstrap loader for `keys init` and `local-qualify`
    let pre_init_toml = format!(
        "[files]\ndefault_store = \"local_enc\"\n\
         [files.stores.local_enc]\ntype = \"local\"\nblob_dir = \"/tmp/lc-pre-init-enc\"\n\
         [files.stores.local_enc.encryption]\nmode = \"encrypted\"\n\
         recipient_policy = \"pq-required\"\nrecipients = [\"{pq}\"]\n"
    );
    let init_bundle = Config::from_toml_for_encrypted_keys_init(&pre_init_toml, &local_enc)?;
    assert!(matches!(
        init_bundle.target,
        EncryptedStoreCliTarget::Local(_)
    ));
    assert!(init_bundle.target.encryption().store_id.is_none());

    let qual = Config::from_toml_for_local_qualify(&pre_init_toml, &local_enc)?;
    assert!(qual.is_encrypted);
    assert_eq!(qual.blob_dir, PathBuf::from("/tmp/lc-pre-init-enc"));

    // local-qualify rejects S3 store
    assert!(Config::from_toml_for_local_qualify(&strict_toml, &myb2).is_err());

    // files-only strict loader works without any variable
    let files_only = Config::from_toml_files_only(&strict_toml)?;
    assert_eq!(files_only.encrypted_stores().len(), 2);

    Ok(())
}
