use std::fs;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::process::{Command, Stdio};

use anyhow::{Context as _, Result};
use myctx_test_basics::TestTempDir;
use rstest::rstest;

#[test]
fn version_prints_the_release() -> Result<()> {
    let output = Command::new(env!("CARGO_BIN_EXE_myctx"))
        .arg("--version")
        .output()?;
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8(output.stdout)?,
        concat!("myctx ", env!("CARGO_PKG_VERSION"), "\n")
    );
    Ok(())
}

#[test]
fn command_warnings_go_to_stderr_not_stdout() -> Result<()> {
    let dir = TestTempDir::new("cli-warnings")?;
    let config = dir.join("config.toml");
    let recipient = age::pq::Identity::generate().to_public();
    // Nothing listens on port 1, so the probe and its best-effort cleanup both fail.
    fs::write(
        &config,
        format!(
            r#"
[files]
default_store = "probe"

[files.stores.probe]
type = "s3"
access_key_id = "test"
secret_access_key = "test"
endpoint = "http://127.0.0.1:1"
bucket = "probe-bucket"
region = "us-east-1"
path_style = true
allow_insecure_http = true

[files.stores.probe.encryption]
mode = "encrypted"
recipient_policy = "pq-required"
recipients = ["{recipient}"]
"#
        ),
    )?;
    let run = |mode, settings: &[(&str, &str)]| {
        fs::set_permissions(&config, fs::Permissions::from_mode(mode))?;
        Command::new(env!("CARGO_BIN_EXE_myctx"))
            .env_clear()
            .env("MYCTX_CONFIG", &config)
            .envs(settings.iter().copied())
            .current_dir(dir.path())
            .args(["s3-qualify", "--store", "probe"])
            .output()
    };
    let refused = String::from_utf8(run(0o644, &[])?.stderr)?;
    assert!(refused.contains("has a secret"), "{refused}");
    let old = [("MYCTX_S3_ACCESS_KEY_ID", "DEMO-key")];
    let refused = String::from_utf8(run(0o600, &old)?.stderr)?;
    assert!(
        refused.contains("MYCTX_S3_ACCESS_KEY_ID is no longer read") && !refused.contains("DEMO"),
        "{refused}"
    );
    let output = run(0o600, &[])?;
    let stderr = String::from_utf8(output.stderr)?;
    assert!(!output.status.success());
    assert!(
        stderr.contains("failed to delete probe objects"),
        "{stderr}"
    );
    assert!(output.stdout.is_empty());
    Ok(())
}

/// The folder itself needs no secret, but the file with its name can have some.
#[test]
fn a_check_of_a_folder_reads_the_config_like_other_commands() -> Result<()> {
    let dir = TestTempDir::new("cli-local-qualify")?;
    let config = dir.join("config.toml");
    let recipient = age::pq::Identity::generate().to_public();
    fs::write(
        &config,
        format!(
            r#"
[files.stores.local]
type = "local"
blob_dir = "{}"

[files.stores.remote]
type = "s3"
access_key_id = "DEMO-id"
secret_access_key = "DEMO-secret"
endpoint = "https://s3.example.com"
bucket = "probe-bucket"
region = "us-east-1"

[files.stores.remote.encryption]
mode = "encrypted"
recipient_policy = "pq-required"
recipients = ["{recipient}"]
"#,
            dir.join("blobs").display()
        ),
    )?;
    let run = |mode, args: &[&str], variables: &[(&str, &str)]| {
        fs::set_permissions(&config, fs::Permissions::from_mode(mode))?;
        let output = Command::new(env!("CARGO_BIN_EXE_myctx"))
            .env_clear()
            .env("MYCTX_CONFIG", &config)
            .envs(variables.iter().copied())
            .current_dir(dir.path())
            .args(args)
            .output()?;
        anyhow::Ok((output.status.success(), format!("{output:?}")))
    };
    let old = [("MYCTX_S3_ACCESS_KEY_ID", "DEMO-key")];
    let local = ["local-qualify", "--store", "local"];
    [
        (
            run(0o644, &local, &[])?,
            "everybody on this machine can use the file (mode 0644)",
        ),
        (
            run(0o600, &local, &old)?,
            "MYCTX_S3_ACCESS_KEY_ID is no longer read",
        ),
        (
            run(0o600, &["local-qualify", "--store", "remote"], &[])?,
            "use `myctx s3-qualify --store remote` instead",
        ),
        (
            run(0o600, &["s3-qualify", "--store", "local"], &[])?,
            "use `myctx local-qualify --store local` instead",
        ),
        (
            run(0o600, &["local-qualify", "--store", "DEMO-key"], &[])?,
            "invalid --store",
        ),
        (
            run(0o600, &["s3-qualify", "--store", "DEMO-key"], &[])?,
            "invalid --store",
        ),
        (
            run(
                0o600,
                &["s3-qualify", "--store", "remote", "--prefix", "DEMO?key"],
                &[],
            )?,
            "invalid --prefix",
        ),
    ]
    .into_iter()
    .for_each(|((passed, shown), reason)| {
        assert!(!passed && shown.contains(reason), "{shown}");
        assert!(!shown.contains("DEMO"), "{shown}");
    });
    let (passed, shown) = run(0o600, &local, &[])?;
    assert!(passed, "{shown}");
    Ok(())
}

/// Somebody may paste a secret in place of a name, an ID or the path of a key file.
#[rstest]
#[case::keys("keys --store DEMO-key drain-uploads --all-gens", "invalid --store")]
#[case::migrate_from("migrate-blobs --from DEMO-key --to local", "invalid --from")]
#[case::migrate_to("migrate-blobs --from local --to DEMO-key", "invalid --to")]
#[case::recover_blob(
    "recover-blob --store local --blob-id DEMO-key --output out",
    "invalid --blob-id"
)]
#[case::recover_store(
    "recover-blob --store DEMO-key --blob-id 0190f000-0000-7000-8000-000000000001 --output out",
    "invalid --store"
)]
#[case::recover_store_id(
    "recover-blob --gen-file key --identity key --input in --store-id DEMO-key --blob-id 0190f000-0000-7000-8000-000000000001 --output out",
    "invalid --store-id"
)]
#[case::verify("verify-blobs --store DEMO-key", "invalid --store")]
#[case::gc("gc --store DEMO-key", "invalid --store")]
#[case::gc_blobs("gc-blobs --store DEMO-key", "invalid --store")]
#[case::identity(
    "recover-blob --gen-file key --identity DEMO-key --input in --store-id 0190f000-0000-7000-8000-000000000002 --blob-id 0190f000-0000-7000-8000-000000000001 --output out",
    "cannot use the file in --identity"
)]
#[case::restore_key(
    "db key test --restore-key-file DEMO-key",
    "cannot use the file in --restore-key-file"
)]
fn an_invalid_argument_is_named_but_not_shown(
    #[case] command: &str,
    #[case] reason: &str,
) -> Result<()> {
    let dir = TestTempDir::new("cli-invalid-argument")?;
    let output = Command::new(env!("CARGO_BIN_EXE_myctx"))
        .env_clear()
        .env(
            "MYCTX_DATABASE_URL",
            "postgresql://myctx_owner@127.0.0.1:1/context",
        )
        .current_dir(dir.path())
        .args(command.split(' '))
        .output()?;
    let shown = format!("{output:?}");
    assert!(!output.status.success(), "{shown}");
    assert!(shown.contains(reason), "{shown}");
    assert!(!shown.contains("DEMO"), "{shown}");
    Ok(())
}

/// Somebody may take `MYCTX_DATABASE_URL_FILE` for the address itself.
#[test]
fn an_address_in_place_of_its_file_is_not_shown() -> Result<()> {
    let dir = TestTempDir::new("cli-database-url-file")?;
    let output = Command::new(env!("CARGO_BIN_EXE_myctx"))
        .env_clear()
        .env(
            "MYCTX_DATABASE_URL_FILE",
            "postgresql://myctx_owner:DEMO-password@db.example.com/context",
        )
        .current_dir(dir.path())
        .args(["db", "status"])
        .output()?;
    let shown = format!("{output:?}");
    assert!(!output.status.success(), "{shown}");
    assert!(shown.contains("MYCTX_DATABASE_URL_FILE"), "{shown}");
    assert!(!shown.contains("DEMO-password"), "{shown}");
    Ok(())
}

#[test]
fn a_check_of_the_embedding_providers_needs_no_database() -> Result<()> {
    let dir = TestTempDir::new("cli-embeddings-check")?;
    let output = Command::new(env!("CARGO_BIN_EXE_myctx"))
        .env_clear()
        .env("MYCTX_CONFIG_TOML", "[embeddings]")
        .current_dir(dir.path())
        .args(["embeddings", "check"])
        .output()?;
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr)?;
    assert!(
        stderr.contains("no embedding provider is configured"),
        "{stderr}"
    );
    Ok(())
}

const WITH_A_TOKEN: &str = r#"
[server]
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
issuer = "https://id.example.com/auth/v1"
client_id = "myctx-console"
[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read"]
required_scopes = ["context:read"]
[embeddings.profiles.default]
provider = "bge-m3"
host = "novita"
token = "DEMO-token"
"#;

#[rstest]
#[case::open_file(0o644, &[], "everybody on this machine can use the file (mode 0644)")]
#[case::old_variable(
    0o600,
    &[("MYCTX_EMBEDDING_TOKEN_FILE", "/token")],
    "MYCTX_EMBEDDING_TOKEN_FILE is no longer read"
)]
fn the_server_refuses_an_open_token_and_an_old_variable(
    #[case] mode: u32,
    #[case] settings: &[(&str, &str)],
    #[case] reason: &str,
) -> Result<()> {
    let dir = TestTempDir::new("cli-token")?;
    let config = dir.join("config.toml");
    fs::write(&config, WITH_A_TOKEN)?;
    fs::set_permissions(&config, fs::Permissions::from_mode(mode))?;
    let output = Command::new(env!("CARGO_BIN_EXE_myctx"))
        .env_clear()
        .env("MYCTX_CONFIG", &config)
        .envs(settings.iter().copied())
        .current_dir(dir.path())
        .arg("doctor")
        .output()?;
    let shown = format!("{output:?}");
    assert!(!output.status.success(), "{shown}");
    assert!(shown.contains(reason), "{shown}");
    assert!(!shown.contains("DEMO"), "{shown}");
    Ok(())
}

/// The server is then more closed than its owner thinks, but it works.
#[rstest]
#[case::of_nobody("", false)]
#[case::that_count("registration = \"group\"\nallowed_groups = [\"family\"]", false)]
#[case::without_effect("allowed_groups = [\"family\"]", true)]
fn groups_without_an_effect_give_a_warning(
    #[case] provider: &str,
    #[case] warns: bool,
) -> Result<()> {
    let dir = TestTempDir::new("cli-groups")?;
    let config = WITH_A_TOKEN.replace(
        "[auth.external_as]",
        &format!("{provider}\n[auth.external_as]"),
    );
    let config = format!("{config}\n[files]\ndefault_store = \"missing\"\n");
    let output = Command::new(env!("CARGO_BIN_EXE_myctx"))
        .env_clear()
        .env("MYCTX_CONFIG_TOML", config)
        .current_dir(dir.path())
        .arg("doctor")
        .output()?;
    let stderr = String::from_utf8(output.stderr)?;
    // The files are read after the sign-in, so the warning had its chance.
    let stdout = String::from_utf8(output.stdout)?;
    assert!(stdout.contains("files.default_store"), "{stdout}");
    let warning = "auth.provider.allowed_groups is ignored";
    assert_eq!(stderr.contains(warning), warns, "{stderr}");
    Ok(())
}

fn answer_healthcheck(listener: TcpListener) {
    // Not joined: if the command goes to another address, no connection ever arrives.
    std::thread::spawn(move || -> std::io::Result<()> {
        let (mut stream, _) = listener.accept()?;
        let _ = stream.read(&mut [0; 1024])?;
        stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
    });
}

#[test]
fn healthcheck_ignores_the_proxy_environment() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?.to_string();
    answer_healthcheck(listener);
    let dir = TestTempDir::new("cli-healthcheck")?;
    // Nothing listens on port 1, so a proxied request fails.
    let output = Command::new(env!("CARGO_BIN_EXE_myctx"))
        .env_clear()
        .env("HTTP_PROXY", "http://127.0.0.1:1")
        .current_dir(dir.path())
        .args(["healthcheck", "--addr", &addr])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    Ok(())
}

/// Without them it would ask another address than the one where the server listens.
#[test]
fn healthcheck_needs_readable_settings() -> Result<()> {
    let dir = TestTempDir::new("cli-healthcheck-settings")?;
    let config = dir.join("config.toml");
    fs::write(&config, "[server")?;
    let output = Command::new(env!("CARGO_BIN_EXE_myctx"))
        .env_clear()
        .env("MYCTX_CONFIG", &config)
        .current_dir(dir.path())
        .arg("healthcheck")
        .output()?;
    let shown = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{shown}");
    assert!(shown.contains("failed to parse configuration"), "{shown}");
    assert!(!shown.contains("http://127.0.0.1:8090"), "{shown}");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn a_crash_cannot_dump_the_memory() -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?.to_string();
    let (sender, connected) = std::sync::mpsc::channel();
    std::thread::spawn(move || sender.send(listener.accept()));
    let dir = TestTempDir::new("cli-core-dump")?;
    // The command waits for an answer that never comes, so it is still running below.
    let mut child = Command::new(env!("CARGO_BIN_EXE_myctx"))
        .current_dir(dir.path())
        .args(["healthcheck", "--addr", &addr])
        .spawn()?;
    let connection = connected.recv_timeout(std::time::Duration::from_secs(30));
    let process = format!("/proc/{}", child.id());
    let user = fs::metadata(&process);
    let memory = fs::metadata(format!("{process}/mem"));
    child.kill()?;
    child.wait()?;
    let _open = connection??;
    // Linux gives the files of a process that it must not dump to root.
    assert_ne!(user?.uid(), 0, "run this test as an ordinary user");
    assert_eq!(memory?.uid(), 0);
    Ok(())
}

#[test]
fn backup_manifest_needs_a_configuration_file() -> Result<()> {
    let dir = TestTempDir::new("cli-manifest")?;
    let settings = "[auth]\nclient_secret = \"DEMO\"";
    // The second one has the settings where their path belongs.
    [
        ("MYCTX_CONFIG_TOML", "needs a file to back up"),
        ("MYCTX_CONFIG", "is not the path of a file"),
    ]
    .into_iter()
    .try_for_each(|(variable, reason)| {
        let output = Command::new(env!("CARGO_BIN_EXE_myctx"))
            .env_clear()
            .env(variable, settings)
            .current_dir(dir.path())
            .arg("backup-manifest")
            .output()?;
        let stderr = String::from_utf8(output.stderr)?;
        assert!(!output.status.success());
        assert!(
            stderr.contains(reason) && stderr.contains("--config"),
            "{stderr}"
        );
        assert!(!stderr.contains("DEMO"), "{stderr}");
        Ok(())
    })
}

#[test]
fn turned_off_connected_accounts_do_not_sync() -> Result<()> {
    let dir = TestTempDir::new("cli-connected-accounts-off")?;
    // Nothing listens on port 1.
    let config = r#"
[server]
db_url = "postgres://myctx_runtime:pw@127.0.0.1:1/context"
public_base_url = "https://ctx.example.com"
[auth.provider]
id = "rauthy"
issuer = "https://id.example.com/auth/v1"
client_id = "myctx-console"
client_auth = "none"
[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read"]
required_scopes = ["context:read"]
[files]
blob_dir = "blobs"
[connectors]
enabled = false
"#;
    let output = Command::new(env!("CARGO_BIN_EXE_myctx"))
        .env_clear()
        .env("MYCTX_CONFIG_TOML", config)
        .current_dir(dir.path())
        .arg("sync-connected-accounts")
        .output()?;
    let stderr = String::from_utf8(output.stderr)?;
    assert!(!output.status.success());
    assert!(
        stderr.contains("connected accounts are turned off"),
        "{stderr}"
    );
    Ok(())
}

#[test]
fn database_override_errors_name_the_setting_and_hide_the_value() -> Result<()> {
    let dir = TestTempDir::new("cli-override")?;
    let direct = "MYCTX_DATABASE_URL";
    let file = "MYCTX_DATABASE_URL_FILE";
    let secret = "DEMO-secret";
    fs::write(dir.join("empty"), "\r\n")?;
    fs::write(dir.join("invalid"), secret)?;
    let run = |settings: &[(&str, &str)], args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_myctx"))
            .env_clear()
            .current_dir(dir.path())
            .envs(settings.iter().copied())
            .args(args)
            .output()
    };
    [
        (
            &[("DATABASE_URL", secret), ("DATABASE_URL_FILE", secret)][..],
            "set MYCTX_DATABASE_URL or MYCTX_DATABASE_URL_FILE",
        ),
        (&[(direct, ""), (file, secret)], "set only one"),
        (&[(direct, " ")], "MYCTX_DATABASE_URL is empty"),
        (&[(direct, secret)], "invalid MYCTX_DATABASE_URL"),
        (&[(file, "empty")], "MYCTX_DATABASE_URL_FILE is empty"),
        (&[(file, "invalid")], "invalid MYCTX_DATABASE_URL_FILE"),
        (&[(file, secret)], "cannot read MYCTX_DATABASE_URL_FILE"),
    ]
    .into_iter()
    .try_for_each(|(settings, message)| -> Result<()> {
        let result = run(settings, &["db", "status"])?;
        let shown = format!("{result:?}");
        assert!(
            !result.status.success() && shown.contains(message) && !shown.contains(secret),
            "{shown}"
        );
        Ok(())
    })?;
    let removed = run(&[], &["db", "check", "--database-url=DEMO-secret"])?;
    let shown = format!("{removed:?}");
    assert!(
        !removed.status.success()
            && shown.contains(direct)
            && shown.contains(file)
            && !shown.contains(secret),
        "{shown}"
    );
    let offline = run(&[(direct, secret), (file, secret)], &["db", "setup-sql"])?;
    assert!(offline.status.success(), "{offline:?}");
    Ok(())
}

#[rstest]
#[case(&["recover-blob", "--key-file", "gen-1.age"])]
#[case(&["--key-file=gen-1.age", "recover-blob"])]
fn offline_recovery_explains_the_renamed_generation_file(#[case] args: &[&str]) -> Result<()> {
    let dir = TestTempDir::new("cli-old-generation")?;
    let output = Command::new(env!("CARGO_BIN_EXE_myctx"))
        .env_clear()
        .current_dir(dir.path())
        .args(args)
        .output()?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error = String::from_utf8(output.stderr)?;
    assert!(
        error.contains("recover-blob now takes the store generation in --gen-file")
            && error.contains("Use --key-file only for the main key with --store"),
        "{error}"
    );
    Ok(())
}

#[test]
fn only_the_store_check_needs_the_main_key() -> Result<()> {
    let dir = TestTempDir::new("cli-open-settings")?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let (key, recipient) = myctx_age_keys::new_identity()?;
    let message = age::encrypt_and_armor(
        &recipient.to_age()?,
        b"[files.stores.remote]\naccess_key_id = 'DEMO-id'\nsecret_access_key = 'DEMO-secret'",
    )?;
    let store_recipient = age::pq::Identity::generate().to_public();
    let config = dir.join("config.toml");
    let root = dir.join("blobs");
    fs::create_dir_all(root.join("sha256"))?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
    fs::write(
        &config,
        format!(
            r#"
[server]
bind_addr = "{addr}"
[secrets]
encrypted = '''{message}'''
[files]
default_store = "local"
[files.stores.local]
type = "local"
blob_dir = "{}"
[files.stores.remote]
type = "s3"
access_key_id = {{ encrypted = true }}
secret_access_key = {{ encrypted = true }}
endpoint = "https://s3.example.com"
bucket = "test-bucket"
region = "us-east-1"
[files.stores.remote.encryption]
mode = "encrypted"
store_id = "{}"
active_gen = 1
min_next_gen = 2
generations = [{{ id = 1, commitment = "{}" }}]
recipient_policy = "pq-required"
recipients = ["{store_recipient}"]
"#,
            root.display(),
            myctx_types::StoreId::now_v7(),
            "a".repeat(64)
        ),
    )?;
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600))?;
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_myctx"))
            .env_clear()
            .env("MYCTX_CONFIG", &config)
            .current_dir(dir.path())
            .args(args)
            .output()?;
        let shown = format!("{output:?}");
        assert!(!shown.contains("DEMO-") && !shown.contains("AGE-SECRET-KEY"));
        anyhow::Ok(output)
    };

    // Local qualification validates both stores without contacting S3.
    let refused = run(&["local-qualify", "--store", "local"])?;
    assert!(!refused.status.success());
    assert!(String::from_utf8(refused.stderr)?.contains("--key-file"));
    let backup = run(&["backup-manifest"])?;
    assert!(backup.status.success(), "{backup:?}");
    let manifest: serde_json::Value = serde_json::from_slice(&backup.stdout)?;
    assert_eq!(manifest["config_path"], serde_json::to_value(&config)?);

    answer_healthcheck(listener);
    let probe = run(&["healthcheck"])?;
    assert!(probe.status.success(), "{probe:?}");

    let path = dir.join("main.age");
    fs::write(&path, key.as_ref().expose())?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    let check = run(&[
        "local-qualify",
        "--store",
        "local",
        "--key-file",
        "main.age",
    ])?;
    assert!(check.status.success(), "{check:?}");
    let mut child = Command::new(env!("CARGO_BIN_EXE_myctx"))
        .env_clear()
        .env("MYCTX_CONFIG", &config)
        .args([
            "local-qualify",
            "--store",
            "local",
            "--key-file",
            "/dev/stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .context("pipe")?
        .write_all(key.as_ref().expose().as_bytes())?;
    let result = child.wait_with_output()?;
    assert!(result.status.success(), "{result:?}");
    let attempted = run(&[
        "upsert-connected-account",
        "--user",
        "alice",
        "--name",
        "Mail",
        "--host",
        "imap.example.com",
        "--username",
        "alice@example.com",
        "--password-stdin",
        "--key-file",
        "/dev/stdin",
    ])?;
    assert!(!attempted.status.success());
    assert!(String::from_utf8(attempted.stderr)?.contains("--password-stdin needs standard input"));
    let inside = root.join("sha256").join("main.key");
    let excluded = run(&[
        "backup-manifest",
        "--key-file",
        inside.to_str().context("path")?,
    ])?;
    assert!(!excluded.status.success());
    assert!(String::from_utf8(excluded.stderr)?.contains("refusing to back up path"));
    Ok(())
}
