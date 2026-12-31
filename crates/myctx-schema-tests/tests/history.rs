//! An installation may have run every migration that is on `main` or in a release. Add a new one instead.

use std::collections::BTreeMap;
use std::env;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};
use rstest::rstest;

/// This migration replaced all the ones before it.
const BASELINE: i64 = 20261227000001;
const FOLDER: &str = "crates/myctx-schema/sql/migrations/";

/// The hash of each migration by file name. The folder has moved, the names have not changed.
type Migrations = BTreeMap<String, String>;

fn git(args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
        .args(args)
        .output()
        .context("running git")?;
    anyhow::ensure!(
        output.status.success(),
        "git {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?)
}

fn version(name: &str) -> Result<i64> {
    name.split_once('_')
        .and_then(|(version, rest)| {
            let title = rest
                .strip_suffix(".up.sql")
                .or_else(|| rest.strip_suffix(".down.sql"))?;
            let valid = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_';
            (!title.is_empty() && title.chars().all(valid)).then(|| version.parse().ok())?
        })
        .with_context(|| {
            format!("{FOLDER}{name} is not named <version>_<name>.up.sql or .down.sql")
        })
}

fn committed(commit: &str) -> Result<Migrations> {
    let folders = [
        FOLDER,
        "database/sql/migrations/",
        "postgres/migrations/",
        "migrations/",
    ];
    git(&[&["ls-tree", "-r", commit, "--"], &folders[..]].concat())?
        .lines()
        .map(|line| {
            let (entry, path) = line.split_once('\t').context("git ls-tree output")?;
            let hash = entry.split(' ').nth(2).context("git ls-tree output")?;
            let name = path.rsplit('/').next().context("git ls-tree output")?;
            Ok((name.to_owned(), hash.to_owned()))
        })
        .collect()
}

fn on_disk() -> Result<Migrations> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../myctx-schema/sql/migrations");
    std::fs::read_dir(folder)?
        .map(|entry| {
            let name = entry?.file_name().into_string().ok().context("file name")?;
            let hash = git(&["hash-object", "--", &format!("{FOLDER}{name}")])?;
            Ok((name, hash.trim().to_owned()))
        })
        .collect()
}

/// Nobody runs an old `.down.sql` again after an upgrade, so only `.up.sql` files are fixed.
fn check(old: &Migrations, current: &Migrations) -> Result<()> {
    let versions = |files: &Migrations| {
        files
            .iter()
            .filter(|(name, _)| name.ends_with(".up.sql"))
            .map(|(name, hash)| Ok((version(name)?, (name.clone(), hash.clone()))))
            .collect::<Result<BTreeMap<_, _>>>()
    };
    current
        .keys()
        .try_for_each(|name| version(name).map(drop))?;
    let (mut old, current) = (versions(old)?, versions(current)?);
    let last = old.keys().next_back().copied();
    if current.contains_key(&BASELINE) {
        old = old.split_off(&BASELINE);
    }
    old.iter().try_for_each(|(version, migration)| {
        anyhow::ensure!(
            current.get(version) == Some(migration),
            "{} may have run already. Add a new migration instead of changing it",
            migration.0
        );
        Ok(())
    })?;
    current
        .iter()
        .filter(|(version, _)| !old.contains_key(version))
        .try_for_each(|(version, (name, _))| {
            anyhow::ensure!(
                Some(*version) > last,
                "{name} must have a higher version than the last migration"
            );
            Ok(())
        })
}

#[test]
fn applied_migrations_do_not_change() -> Result<()> {
    let current = on_disk()?;
    let release = git(&["tag", "--list", "v*", "--sort=-v:refname"])?
        .lines()
        .find(|tag| tag.chars().skip(1).all(|c| c.is_ascii_digit() || c == '.'))
        .context("no release tag. Run git fetch --tags")?
        .to_owned();
    check(&committed(&release)?, &current).with_context(|| format!("compared with {release}"))?;

    // CI sets the commit to compare with. It is empty for a manual run and zero for a new branch.
    let base = env::var("BASE_SHA").unwrap_or_else(|_| "origin/main".to_owned());
    if base.chars().all(|c| c == '0') {
        return Ok(());
    }
    check(&committed(&base)?, &current).with_context(|| format!("compared with {base}"))
}

#[rstest]
#[case::unchanged(&["2_a.up.sql=x"], &["2_a.up.sql=x"], true)]
#[case::added(&["2_a.up.sql=x"], &["2_a.up.sql=x", "3_b.up.sql=y"], true)]
#[case::changed_down(&["2_a.down.sql=x"], &["2_a.down.sql=y"], true)]
#[case::removed(&["2_a.up.sql=x"], &[], false)]
#[case::edited(&["2_a.up.sql=x"], &["2_a.up.sql=y"], false)]
#[case::renamed(&["2_a.up.sql=x"], &["2_b.up.sql=x"], false)]
#[case::too_old(&["2_a.up.sql=x"], &["2_a.up.sql=x", "1_b.up.sql=y"], false)]
#[case::bad_name(&[], &["3_b.sql=y"], false)]
#[case::baseline_replaces_older(&["2_a.up.sql=x"], &["20261227000001_b.up.sql=y"], true)]
#[case::baseline_edited(&["20261227000001_b.up.sql=y"], &["20261227000001_b.up.sql=z"], false)]
#[case::older_than_baseline(
    &["2_a.up.sql=x", "20261227000001_b.up.sql=y"],
    &["3_c.up.sql=z", "20261227000001_b.up.sql=y"],
    false
)]
fn history_rules(#[case] old: &[&str], #[case] current: &[&str], #[case] allowed: bool) {
    let files = |list: &[&str]| -> Migrations {
        list.iter()
            .filter_map(|file| file.split_once('='))
            .map(|(name, hash)| (name.to_owned(), hash.to_owned()))
            .collect()
    };
    assert_eq!(check(&files(old), &files(current)).is_ok(), allowed);
}
