//! The commands for an encrypted store take private keys from files. This needs no database.
use std::fs::{self, Permissions};
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt as _;
use std::process::Command;

use anyhow::{Context as _, Result};
use myctx_age_keys::{AgeIdentities, ClassicalKeys};
use myctx_blobs::BlobStore as _;
use myctx_config::{Config, stores};
use myctx_test_basics::TestTempDir;
use myctx_types::{BlobRef, StoreName};

const STORE_KEYS: &str = "MYCTX_STORE_LOCAL_ENC_IDENTITIES_FILE";

/// What the command printed to stdout. If it must fail, also what it said about the error.
fn myctx(works: bool, config: &str, settings: &[(&str, &str)], args: &[&str]) -> Result<String> {
    let result = Command::new(env!("CARGO_BIN_EXE_myctx"))
        .env_clear()
        .env("MYCTX_CONFIG_TOML", config)
        .envs(settings.iter().copied())
        .args(args)
        .output()?;
    let stdout = String::from_utf8(result.stdout)?;
    let stderr = String::from_utf8(result.stderr)?;
    anyhow::ensure!(
        result.status.success() == works,
        "{args:?}: {stdout}{stderr}"
    );
    Ok(if works { stdout } else { stdout + &stderr })
}

#[tokio::test]
async fn each_command_uses_the_key_file_that_was_named() -> Result<()> {
    let dir = TestTempDir::new("key-files")?;
    let make_key = |name: &str| -> Result<(String, String, String)> {
        let text = myctx(true, "", &[], &["db", "key", "new"])?;
        let public = text
            .lines()
            .find_map(|line| line.strip_prefix("# public key: "))
            .context("public key")?
            .to_owned();
        let file = dir.join(name);
        fs::write(&file, format!("\n{text}"))?;
        fs::set_permissions(&file, Permissions::from_mode(0o400))?;
        Ok((file.to_str().context("path")?.to_owned(), public, text))
    };
    let (old, old_public, old_text) = make_key("old")?;
    let (new, new_public, new_text) = make_key("new")?;
    let old_private = old_text.lines().last().context("private key")?;
    let new_private = new_text.lines().last().context("private key")?;
    let missing = dir.join("missing");
    let missing = missing.to_str().context("path")?;
    let done = |config: &str, settings: &[(&str, &str)], args: &[&str]| {
        myctx(true, config, settings, args)
    };
    // Names these two, and never shows the key.
    let refused = |config: &str, settings: &[(&str, &str)], args: &[&str], named: [&str; 2]| {
        let said = myctx(false, config, settings, args)?;
        assert!(named.iter().all(|name| said.contains(name)), "{said}");
        assert!(
            !said.contains(old_private) && !said.contains(new_private),
            "{said}"
        );
        anyhow::Ok(said)
    };
    let set_mode = |file: &str, mode| fs::set_permissions(file, Permissions::from_mode(mode));

    let store = format!(
        "[files]\ndefault_store = \"local_enc\"\n[files.stores.local_enc]\ntype = \"local\"\nblob_dir = \"{}\"\n",
        dir.join("store").display()
    );
    let before = format!(
        "{store}[files.stores.local_enc.encryption]\nmode = \"encrypted\"\nrecipient_policy = \"pq-required\"\nrecipients = [\"{old_public}\"]\n"
    );
    let keys = ["keys", "--store", "local_enc"];
    let init = [&keys[..], &["init"]].concat();

    // A file that others can read is refused, before anything is written.
    set_mode(&old, 0o644)?;
    let said = refused(
        &before,
        &[],
        &[&init[..], &["--identity", &old]].concat(),
        ["--identity", "0644"],
    )?;
    assert!(!said.contains(&old) && said.contains("0600"), "{said}");
    let said = refused(&before, &[(STORE_KEYS, &old)], &init, [STORE_KEYS, "0644"])?;
    assert!(!said.contains(&old), "{said}");
    // An invalid key names the variable that was used, and its file, but no other variable.
    let invalid = dir.join("invalid");
    fs::write(&invalid, "DEMO-not-a-key")?;
    let invalid = invalid.to_str().context("path")?;
    set_mode(invalid, 0o600)?;
    let shared = "MYCTX_BLOBS_IDENTITIES_FILE";
    [(shared, STORE_KEYS), (STORE_KEYS, shared)]
        .into_iter()
        .try_for_each(|(used, other)| {
            let said = refused(&before, &[(used, invalid)], &init, [used, invalid])?;
            assert!(!said.contains(other) && !said.contains("DEMO"), "{said}");
            anyhow::Ok(())
        })?;
    assert!(!dir.join("store").exists());
    set_mode(&old, 0o400)?;

    let printed = done(&before, &[(STORE_KEYS, &old)], &init)?;
    let config = format!("{store}{printed}");
    // `--identity` is enough. The lost key of the server is not read.
    let lost = [(STORE_KEYS, missing)];
    // A second store ID in the same settings would make all files useless. Even `--force` replaces no key.
    let without_id: String = config
        .split_inclusive('\n')
        .filter(|line| !line.starts_with("store_id"))
        .collect();
    assert_ne!(without_id, config);
    [&config, &without_id].into_iter().try_for_each(|config| {
        let why = ["already configures `store_id` or `generations`", "--force"];
        refused(config, &lost, &init, why).map(drop)
    })?;
    let forced = [&init[..], &["--force"]].concat();
    let why = ["is already initialized", "local_enc"];
    refused(&config, &[(STORE_KEYS, &old)], &forced, why)?;
    let inspect = |file| [&keys[..], &["inspect", "--identity", file]].concat();
    done(&config, &lost, &inspect(&old))?;
    done(
        &config,
        &lost,
        &[&init[..], &["--recover-existing", "--identity", &old]].concat(),
    )?;

    let name = StoreName::parse_strict("local_enc")?;
    let loaded = Config::from_toml_for_encrypted_cli_with_env(&config, &name, false, |_| None)?;
    let opened = stores::open_encrypted_store(
        &loaded,
        &AgeIdentities::parse(&old_text.as_str().into(), ClassicalKeys::Refused)?,
    )
    .await?;
    let put = opened
        .put(Box::pin(Cursor::new(b"DEMO".to_vec())), 64)
        .await?;
    let BlobRef::StoreV1 { blob_id, .. } = put.blob_ref else {
        anyhow::bail!("another kind of store");
    };

    // The new key replaces the old one. Each option keeps its own file.
    let config = config.replace(&old_public, &new_public);
    let rewrap = |old, new| {
        [
            &keys[..],
            &[
                "rewrap",
                "--all",
                "--identity",
                old,
                "--verify-identity",
                new,
            ],
        ]
        .concat()
    };
    refused(
        &config,
        &lost,
        &rewrap(missing, &new),
        ["--identity", "No such file"],
    )?;
    refused(
        &config,
        &lost,
        &rewrap(&old, missing),
        ["--verify-identity", "No such file"],
    )?;
    let said = myctx(false, &config, &lost, &rewrap(&old, &old))?;
    assert!(said.contains("--verify-identity check failed"), "{said}");
    // Without `--verify-identity`, the key that opened the old file must open the new one.
    let said = myctx(
        false,
        &config,
        &lost,
        &[&keys[..], &["rewrap", "--all", "--identity", &old]].concat(),
    )?;
    assert!(said.contains("round-trip verification failed"), "{said}");
    done(&config, &lost, &inspect(&old))?;
    done(&config, &lost, &rewrap(&old, &new))?;
    done(&config, &[], &inspect(&new))?;
    myctx(false, &config, &[], &inspect(&old))?;

    let id = blob_id.to_string();
    let output = dir.join("recovered");
    let to = output.to_str().context("path")?;
    let recover = [
        "recover-blob",
        "--store",
        "local_enc",
        "--blob-id",
        &id,
        "--output",
        to,
    ];
    let recover_with = |file| [&recover[..], &["--identity", file]].concat();
    let said = refused(
        &config,
        &[],
        &recover_with(invalid),
        ["--identity", "is not a private age key"],
    )?;
    assert!(!said.contains("DEMO"), "{said}");
    refused(&config, &[], &recover, [STORE_KEYS, "--identity"])?;
    done(&config, &[], &recover_with(&new))?;
    assert_eq!(fs::read(&output)?, b"DEMO");
    fs::remove_file(&output)?;
    done(&config, &[(STORE_KEYS, &new)], &recover)?;
    assert_eq!(fs::read(&output)?, b"DEMO");
    fs::remove_file(&output)?;

    // Without the store and its settings, `--commitment` says which key is the real one.
    let setting = |name: &str| {
        let (_, rest) = config.split_once(&format!("{name} = \""))?;
        rest.split('"').next()
    };
    let store_id = setting("store_id").context("store_id")?;
    let commitment = setting("commitment").context("commitment")?;
    let (hh, jj) = blob_id.shard_components();
    let key_file = dir.join("store/keys/gen-1.age");
    let input = dir.join("store/blobs").join(hh).join(jj).join(&id);
    let offline = [
        "recover-blob",
        "--gen-file",
        key_file.to_str().context("path")?,
        "--identity",
        &new,
        "--store-id",
        store_id,
        "--blob-id",
        &id,
        "--input",
        input.to_str().context("path")?,
        "--output",
        to,
    ];
    let other_key = "0".repeat(64);
    let offline_with = |commitment| [&offline[..], &["--commitment", commitment]].concat();
    refused(
        "",
        &[],
        &offline_with(&other_key),
        ["commitment mismatch", "gen-1.age"],
    )?;
    let mut pasted = offline_with(commitment);
    pasted[2] = "DEMO-key";
    let why = ["generation key file", "No such file"];
    let said = refused("", &[], &pasted, why)?;
    assert!(!said.contains("DEMO"), "{said}");
    assert!(!output.exists());
    done("", &[], &offline_with(commitment))?;
    assert_eq!(fs::read(&output)?, b"DEMO");
    refused("", &[], &offline, ["--commitment", "already exists"])?;
    Ok(())
}
