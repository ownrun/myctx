use std::path::PathBuf;

use anyhow::Context;
use myctx_age_keys::{AgeIdentities, AgeRecipient, new_identity};
use myctx_config::{Config, EncryptedStoreCliTarget, RuntimeSecrets};
use myctx_types::{StoreId, StoreName};

use crate::fixtures::{
    base_toml, local_enc_store_block, s3_store_block, secret_file, store_test_secrets,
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
    assert!(Config::from_toml_for_encrypted_cli(&pre_init_toml, &store_name, true).is_err());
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
            let error = Config::from_toml_for_blobs_cli(&toml, require_identities)
                .err()
                .context("the command accepted an upload larger than a request")?;
            assert_eq!(format!("{error:#}"), reason);
            anyhow::Ok(())
        })?;
    let files = Config::from_toml_files_only(&toml)?;
    assert_eq!(files.max_direct_upload_bytes.into_inner(), 3_000_000);
    Ok(())
}

/// The public keys tell which private ones were loaded.
fn public_keys(identities: Option<&AgeIdentities>) -> anyhow::Result<Vec<AgeRecipient>> {
    Ok(identities.context("no private keys")?.recipients()?)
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

    let local = local_enc_store_block(
        "local_enc",
        "/tmp/lc-cli-enc",
        &id_local,
        local_public.as_str(),
        "pq-required",
    );
    let remote = s3_store_block(
        "myb2",
        "https://s3.example.com",
        "bkt",
        "prod",
        &id_s3,
        shared_public.as_str(),
    );
    let settings = |local_key: &str, remote_key: &str| {
        wrap_files_toml(&format!(
            "[files]\ndefault_store = 'local_enc'\n{local}\n{local_key}\n{remote}\n{remote_key}"
        ))
    };
    let file = |path: &str| format!("store_key = {{ file = '{path}' }}");
    let strict_toml = settings(&file(&local_id), &file(&shared_id));
    let missing = settings(&file(missing_id), &file(&shared_id));
    let gc_cfg = Config::from_toml_for_blobs_cli(&missing, false)?;
    assert!(gc_cfg.secrets.store_identities(&local_enc).is_none());
    assert!(gc_cfg.secrets.store_identities(&myb2).is_none());

    let unset = settings("", &file(&shared_id));
    let error = Config::from_toml_for_blobs_cli(&unset, true)
        .err()
        .context("verification accepted a missing identity")?;
    assert!(format!("{error:#}").contains("files.stores.local_enc.encryption.store_key"));

    let verify_cfg = Config::from_toml_for_blobs_cli(&strict_toml, true)?;
    assert_eq!(
        public_keys(verify_cfg.secrets.store_identities(&local_enc))?,
        std::slice::from_ref(&local_public)
    );
    assert_eq!(
        public_keys(verify_cfg.secrets.store_identities(&myb2))?,
        std::slice::from_ref(&shared_public)
    );
    let shown = format!("{verify_cfg:?}");
    assert!(!shown.contains(local_private.as_ref().expose()));
    assert!(!shown.contains(shared_private.as_ref().expose()));

    // An existing shared key can still be named explicitly for both stores.
    let shared = settings(&file(&shared_id), &file(&shared_id));
    let config = Config::from_toml_and_secrets(&shared, RuntimeSecrets::default())?;
    assert_eq!(
        public_keys(config.secrets.store_identities(&local_enc))?,
        public_keys(config.secrets.store_identities(&myb2))?
    );

    let local_cli = Config::from_toml_for_encrypted_cli(&strict_toml, &local_enc, true)?;
    assert!(matches!(
        local_cli.target,
        EncryptedStoreCliTarget::Local(_)
    ));
    assert_eq!(public_keys(local_cli.identities.as_ref())?, [local_public]);

    let no_key = Config::from_toml_for_encrypted_cli(&missing, &local_enc, false)?;
    assert!(no_key.identities.is_none());
    let error = Config::from_toml_for_encrypted_cli(&missing, &local_enc, true)
        .err()
        .context("a missing key file was accepted")?;
    let shown = format!("{error:#}");
    assert!(shown.contains("files.stores.local_enc.encryption.store_key"));
    assert!(!shown.contains(missing_id));
    let s3_cli = Config::from_toml_for_encrypted_cli(&missing, &myb2, true)?;
    assert!(matches!(s3_cli.target, EncryptedStoreCliTarget::S3(_)));
    assert_eq!(public_keys(s3_cli.identities.as_ref())?, [shared_public]);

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
    let files_only = Config::from_toml_files_only(&missing)?;
    assert_eq!(files_only.encrypted_stores().len(), 2);

    Ok(())
}

#[test]
fn store_keys_follow_the_recipient_policy_without_showing_the_key() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let public = myctx_test_basics::test_pq_age_recipient(81)?;
    let old = myctx_test_basics::test_encode_bech32("age-secret-key-", &[7; 32])?.to_uppercase();
    let id = StoreId::now_v7().to_string();
    let name = StoreName::try_new("archive")?;
    let key_file = secret_file(&dir, "old", &old)?;
    let invalid_file = secret_file(&dir, "wrong", "DEMO-not-a-key")?;
    ["legacy-read-only", "pq-required"].into_iter().try_for_each(|policy| {
        let block = local_enc_store_block("archive", "/tmp/lc-keys", &id, &public, policy);
        let settings = wrap_files_toml(&format!(
            "[files]\ndefault_store = 'local'\n[files.stores.local]\ntype = 'local'\nblob_dir = '/tmp/lc-plain'\n{block}"
        ));
        [
            (format!("'{old}'"), true),
            (format!("{{ file = '{key_file}' }}"), true),
            ("'DEMO-not-a-key'".to_owned(), false),
            (format!("{{ file = '{invalid_file}' }}"), false),
        ].into_iter().try_for_each(|(key, classical)| {
            let toml = format!("{settings}\nstore_key = {key}");
            let full = Config::from_toml_and_secrets(&toml, RuntimeSecrets::default()).map(drop);
            let single = Config::from_toml_for_encrypted_cli(&toml, &name, true).map(drop);
            [full, single].into_iter().try_for_each(|result| {
                if classical && policy == "legacy-read-only" {
                    return result;
                }
                let error = result.err().context("invalid key accepted")?;
                let shown = format!("{error:#}");
                assert!(shown.contains("files.stores.archive.encryption.store_key"));
                assert!(!shown.contains("DEMO") && !shown.contains(&old));
                anyhow::Ok(())
            })
        })
    })
}
