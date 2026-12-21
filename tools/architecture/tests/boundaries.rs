use std::fs;

use anyhow::{Context, Error, Result, ensure};

#[test]
fn workspace_lint_inheritance() -> Result<()> {
    let metadata = cargo_strata::metadata::members(None).map_err(Error::msg)?;
    for package in metadata.workspace_packages() {
        let path = &package.manifest_path;
        let source = fs::read_to_string(path).with_context(|| format!("reading {path}"))?;
        let manifest: toml::Table = source.parse().with_context(|| format!("parsing {path}"))?;
        ensure!(
            manifest
                .get("lints")
                .and_then(|lints| lints.get("workspace"))
                .and_then(toml::Value::as_bool)
                == Some(true),
            "{path} must set `lints.workspace = true`"
        );
    }
    Ok(())
}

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
