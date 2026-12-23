use anyhow::{Error, Result, ensure};

#[test]
fn workspace_dependency_boundaries() -> Result<()> {
    let report = cargo_strata::run_with(None, None, true).map_err(Error::msg)?;
    ensure!(
        report.errors == 0 && report.violations == 0,
        "{}",
        report.lines.join("\n")
    );
    Ok(())
}
