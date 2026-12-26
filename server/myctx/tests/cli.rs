use std::fs;
use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::process::Command;

use anyhow::Result;
use myctx_blobs::test_helpers::TestTempDir;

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
fn malformed_dotenv_allows_help_but_blocks_execution() -> Result<()> {
    let dir = TestTempDir::new("cli-help")?;
    fs::write(dir.join(".env"), "INVALID=\"unterminated\n")?;
    [vec!["--help"], vec!["db", "migrate", "--help"]]
        .into_iter()
        .try_for_each(|args| {
            let help = Command::new(env!("CARGO_BIN_EXE_myctx"))
                .current_dir(dir.path())
                .args(args)
                .output()?;
            assert!(help.status.success(), "{help:?}");
            assert!(String::from_utf8(help.stdout)?.contains("Usage:"));
            anyhow::Ok(())
        })?;
    let doctor = Command::new(env!("CARGO_BIN_EXE_myctx"))
        .current_dir(dir.path())
        .arg("doctor")
        .output()?;
    assert!(!doctor.status.success());
    let stderr = String::from_utf8(doctor.stderr)?;
    assert!(stderr.contains("could not load .env file"));
    assert!(!stderr.contains("unterminated"));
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
    let output = Command::new(env!("CARGO_BIN_EXE_myctx"))
        .env_clear()
        .env("MYCTX_CONFIG", &config)
        .env("MYCTX_STORE_PROBE_ACCESS_KEY_ID", "test")
        .env("MYCTX_STORE_PROBE_SECRET_ACCESS_KEY", "test")
        .current_dir(dir.path())
        .args(["s3-qualify", "--store", "probe"])
        .output()?;
    let stderr = String::from_utf8(output.stderr)?;
    assert!(!output.status.success());
    assert!(
        stderr.contains("failed to delete probe objects"),
        "{stderr}"
    );
    assert!(output.stdout.is_empty());
    Ok(())
}

#[test]
fn healthcheck_ignores_the_proxy_environment() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?.to_string();
    // Not joined: if the command goes to the proxy, no connection ever arrives.
    std::thread::spawn(move || -> std::io::Result<()> {
        let (mut stream, _) = listener.accept()?;
        let _ = stream.read(&mut [0; 1024])?;
        stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
    });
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

#[test]
fn backup_manifest_needs_a_configuration_file() -> Result<()> {
    let dir = TestTempDir::new("cli-manifest")?;
    let output = Command::new(env!("CARGO_BIN_EXE_myctx"))
        .env_clear()
        .env("MYCTX_CONFIG_TOML", "[server]")
        .current_dir(dir.path())
        .arg("backup-manifest")
        .output()?;
    let stderr = String::from_utf8(output.stderr)?;
    assert!(!output.status.success());
    assert!(stderr.contains("--config"), "{stderr}");
    Ok(())
}
