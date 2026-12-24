use std::fs;
use std::process::Command;

use anyhow::Result;
use myctx_blobs::test_helpers::TestTempDir;

#[test]
fn malformed_dotenv_allows_help_but_blocks_execution() -> Result<()> {
    let dir = TestTempDir::new("cli-help")?;
    fs::write(dir.join(".env"), "INVALID=\"unterminated\n")?;
    for args in [vec!["--help"], vec!["db", "migrate", "--help"]] {
        let help = Command::new(env!("CARGO_BIN_EXE_myctx"))
            .current_dir(dir.path())
            .args(args)
            .output()?;
        assert!(help.status.success(), "{help:?}");
        assert!(String::from_utf8(help.stdout)?.contains("Usage:"));
    }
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
