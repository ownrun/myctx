use std::{fs, path::Path, process::Command};

use anyhow::{Context, Result, ensure};
use serde_json::{Map, Value};
use unicode_general_category::get_general_category;

const LOCKFILE: &str = "server/myctx-http/ui/package-lock.json";

fn allowed(ch: char) -> bool {
    matches!(ch, ' '..='~' | '\t' | '\r' | '\n')
        || get_general_category(ch).abbreviation().starts_with('L')
}

pub fn characters() -> Result<()> {
    let files = Command::new("git").args(["ls-files", "-z"]).output()?;
    ensure!(files.status.success(), "git ls-files failed");
    let mut errors = 0;
    for path in std::str::from_utf8(&files.stdout)?.split_terminator('\0') {
        if path == LOCKFILE
            || path.contains("/dist/")
            || !Path::new(path).exists()
            || [".png", ".ico", ".lock"]
                .iter()
                .any(|ext| path.ends_with(ext))
        {
            continue;
        }
        let text = fs::read_to_string(path).with_context(|| path.to_owned())?;
        for (row, line) in text.lines().enumerate() {
            for (col, ch) in line.chars().enumerate() {
                if !allowed(ch) {
                    eprintln!("{path}:{}:{}: U+{:04X}", row + 1, col + 1, ch as u32);
                    errors += 1;
                    ensure!(errors < 100, "Too many non-printable characters");
                }
            }
        }
    }
    ensure!(errors == 0, "{errors} disallowed characters");
    Ok(())
}

fn check_licenses(packages: &Map<String, Value>, licenses: &[toml::Value]) -> Result<()> {
    ensure!(
        packages.keys().any(|path| !path.is_empty()),
        "Empty npm lockfile"
    );
    // Lightning CSS and its platform binaries are the existing MPL-2.0 exception.
    const CSS: &str = "node_modules/lightningcss";
    let native = packages
        .get(CSS)
        .and_then(|css| css["optionalDependencies"].as_object());
    for (path, package) in packages {
        let license = package["license"].as_str().unwrap_or("UNLICENSED");
        let exception = path == CSS
            || path.strip_prefix("node_modules/").is_some_and(|name| {
                name.starts_with("lightningcss-")
                    && native.is_some_and(|deps| deps.contains_key(name))
            });
        ensure!(
            path.is_empty()
                || licenses.iter().any(|v| v.as_str() == Some(license))
                || (license == "MPL-2.0" && exception),
            "{path}: license needs review ({license})"
        );
    }
    Ok(())
}

pub fn npm() -> Result<()> {
    let policy: toml::Table = fs::read_to_string("deny.toml")?.parse()?;
    let licenses = policy["licenses"]["allow"]
        .as_array()
        .context("Missing license allowlist")?;
    let lock: Value = serde_json::from_slice(&fs::read(LOCKFILE)?)?;
    check_licenses(
        lock["packages"]
            .as_object()
            .context("Missing npm packages")?,
        licenses,
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn printable_characters() {
        assert!("abc 123\t\r\nÉ".chars().all(allowed));
        assert!(!allowed('\u{2014}'));
        assert!(!allowed('\u{0301}'));
    }

    #[test]
    fn checks_uninstalled_platform_packages() -> Result<()> {
        for license in [
            json!("MIT"),
            json!("GPL-3.0-only"),
            json!("MPL-2.0"),
            Value::Null,
        ] {
            let packages = json!({"node_modules/sample": {"os": ["win32"], "optional": true, "license": license}});
            let result = check_licenses(packages.as_object().context("packages")?, &["MIT".into()]);
            assert_eq!(result.is_ok(), license == "MIT");
        }
        Ok(())
    }
}
