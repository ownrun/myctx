use std::fs;
use std::path::{Path, PathBuf};

use age::secrecy::ExposeSecret as _;
use anyhow::{Context, Result};
use myctx_age_keys::{AgeIdentities, ClassicalKeys};
use myctx_blobs::maintenance::{NewGeneration, init_keys};
use myctx_config::Config;
use myctx_config::stores;
use myctx_test_basics::TestTempDir;
use myctx_types::{StoreId, StoreName};

use super::*;

type PinnedEnc<'a> = (StoreId, u32, u32, &'a [(u32, &'a str)]);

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

#[cfg(unix)]
struct TestLocalEncFixture {
    base: TestTempDir,
    enc_dir: PathBuf,
    pub1: String,
    init: NewGeneration,
}

#[cfg(unix)]
impl TestLocalEncFixture {
    async fn init_new(label: &str) -> Result<Self> {
        let base = TestTempDir::new(label)?;
        let enc_dir = base.join("enc");
        let id1 = age::pq::Identity::generate();
        let pub1 = id1.to_public().to_string();
        let parsed_id1 = AgeIdentities::parse(
            &id1.to_string().expose_secret().into(),
            ClassicalKeys::Refused,
        )?;
        let store_name = StoreName::parse_strict("local_enc")?;
        let boot_toml = local_enc_toml("local_enc", &enc_dir, None, &[&pub1], None, None);
        let boot = Config::from_toml_for_encrypted_keys_init(&boot_toml, &store_name)?;
        let init = init_keys(&stores::key_setup(&boot), Some(&parsed_id1)).await?;
        Ok(Self {
            base,
            enc_dir,
            pub1,
            init,
        })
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
         access_key_id = \"AKIAEXAMPLE\"\n\
         secret_access_key = \"SECRETEXAMPLE\"\n\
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
        fx.enc_dir.join(".myctx-store"),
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
    let marker_path = fx.enc_dir.join(".myctx-store");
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
        "expected an error about the empty key file, got: {empty_err:#}"
    );

    // 7. Fail-closed: oversize pinned `keys/gen-1.age` (more than 64 KiB)
    fs::write(&gen1_path, vec![b'x'; 64 * 1024 + 1])?;
    fs::set_permissions(&gen1_path, fs::Permissions::from_mode(0o600))?;
    let Err(oversize_err) = build_backup_manifest_with_env(&cfg_path, &[]) else {
        anyhow::bail!("oversize pinned keys/gen-1.age must fail closed");
    };
    assert!(
        format!("{oversize_err:#}").contains("exceeds the maximum key file size"),
        "expected an error about the size of the key file, got: {oversize_err:#}"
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
    let rel_err = format!("{rel_err:#}");
    assert!(
        rel_err.contains("must be an absolute path") && !rel_err.contains("secrets/id.key"),
        "unexpected error: {rel_err}"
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
    let full_toml = fs::read_to_string(&cfg_path)?;
    fs::write(
        &cfg_path,
        format!("{full_toml}\n[secrets]\ntransport_key_file = {secret_inside:?}\n"),
    )?;
    let refused = build_backup_manifest_with_env(&cfg_path, &[])
        .err()
        .context("transport key in store")?;
    assert!(format!("{refused:#}").contains("refusing to back up path"));
    fs::write(&cfg_path, &full_toml)?;
    let key = secret_inside.to_str().context("key path")?;
    let error = build_backup_manifest_with_env(&cfg_path, &[("--key-file", key)])
        .err()
        .context("the main key must stay out of backups")?;
    assert!(format!("{error:#}").contains("refusing to back up path"));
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

    // A backup of the database with this key in it would be readable.
    let secret_inside_s = secret_inside.display().to_string();
    let error =
        build_backup_manifest_with_env(&cfg_path, &[("MYCTX_MAIN_KEY_FILE", &secret_inside_s)])
            .err()
            .context("the main key inside a store was accepted")?;
    assert!(
        format!("{error:#}").contains("MYCTX_MAIN_KEY_FILE"),
        "{error:#}"
    );
    let sibling_id_s = sibling_id.display().to_string();
    let outside =
        build_backup_manifest_with_env(&cfg_path, &[("MYCTX_MAIN_KEY_FILE", &sibling_id_s)])?;
    assert!(outside.restic_excludes.contains(&sibling_id_s));
    assert!(
        outside.restic_excludes.contains(
            &sibling_id
                .with_file_name("database_key")
                .display()
                .to_string()
        )
    );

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
#[test]
fn restic_backup_script_smoke_and_sanity_guards() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Command;

    let script_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../self-hosting/restic/backup.sh")
        .canonicalize()
        .context("failed locating self-hosting/restic/backup.sh")?;

    let base = TestTempDir::new("lc-backup-sh")?;
    let bin_dir = base.join("bin");
    let staging_dir = base.join("staging");
    let store_dir = base.join("store");
    let restic_log = base.join("restic-args.log");
    let pg_dump_log = base.join("pg-dump-args.log");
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
    // The integration drill exercises lock exclusion. This test isolates the manifest parser.
    write_stub("flock", "#!/bin/sh\nexit 0\n")?;
    let stub_lc = write_stub(
        "myctx",
        "#!/usr/bin/env bash\n\
         if [[ \"$1\" == \"db\" ]]; then\n\
           set -e\n\
           pg_dump --no-unlogged-table-data -f \"${BACKUP_STAGING_DIR}/context.dump\"\n\
           exec bash \"$5\" --capture\n\
         fi\n\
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
        "#!/usr/bin/env bash\n: > \"${MOCK_PG_DUMP_LOG}\"\nfor a in \"$@\"; do printf '%s\\0' \"$a\" >> \"${MOCK_PG_DUMP_LOG}\"; done\nwhile (( $# > 0 )); do if [[ \"$1\" == \"-f\" ]]; then printf 'PGDMP' > \"$2\"; exit 0; fi; shift; done\nexit 1\n",
    )?;
    write_stub(
        "restic",
        "#!/usr/bin/env bash\nif [[ \"$1\" == \"backup\" ]]; then : > \"${MOCK_RESTIC_LOG}\"; for a in \"$@\"; do printf '%s\\0' \"$a\" >> \"${MOCK_RESTIC_LOG}\"; done; echo '{\"message_type\":\"summary\",\"snapshot_id\":\"1234abcd\"}'; fi\nexit 0\n",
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
        if let Err(err) = fs::remove_file(&pg_dump_log)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(error = %err, "failed to clean up temporary path");
        }
        Ok(Command::new("/bin/bash")
            .arg(&script_path)
            .env("PATH", &base_path_env)
            .env("RESTIC_REPOSITORY", "local:/tmp/unused-repo")
            .env("PGDATABASE", "context")
            .env("BACKUP_STAGING_DIR", &staging_dir)
            .env("MYCTX_BIN", &stub_lc)
            .env("MOCK_MANIFEST_FILE", &manifest_src)
            .env("MOCK_EXCLUDES_FILE", &excludes_src)
            .env("MOCK_RESTIC_LOG", &restic_log)
            .env("MOCK_PG_DUMP_LOG", &pg_dump_log)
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
    let pg_dump_args: Vec<String> = fs::read(&pg_dump_log)?
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).to_string())
        .collect();
    assert!(
        pg_dump_args
            .iter()
            .any(|arg| arg == "--no-unlogged-table-data"),
        "backup.sh must pass --no-unlogged-table-data to pg_dump; got {pg_dump_args:?}"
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
            !pg_dump_log.exists(),
            "pg_dump must not run on bad manifest path: {bad_entry}"
        );
        assert!(
            !restic_log.exists(),
            "restic must not run on bad manifest path: {bad_entry}"
        );
        anyhow::Ok(())
    })?;

    Ok(())
}
