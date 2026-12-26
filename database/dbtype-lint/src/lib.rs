//! Compare the rules of Rust types with those of the SQL types and columns that hold their values.
//! Reads only source files, both as syntax trees.

pub mod report;
pub mod rule;
pub mod rust;
pub mod sql;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context as _;
use report::{Finding, Kind};
use rule::differences;

#[derive(Debug)]
pub struct Report {
    /// Pairs of a Rust type and an SQL name with the same rule.
    pub matches: Vec<(String, String)>,
    pub findings: Vec<Finding>,
    pub shared_checks: usize,
    pub sources: BTreeMap<PathBuf, String>,
}

/// Read the files below each path that have the extension. Skip the SQL tests.
fn files(path: &Path, extension: &str) -> anyhow::Result<Vec<PathBuf>> {
    if path.is_file() {
        return Ok(vec![path.to_owned()]);
    }
    let entries = std::fs::read_dir(path).with_context(|| format!("reading {}", path.display()))?;
    let mut paths = entries
        .map(|entry| Ok(entry?.path()))
        .collect::<anyhow::Result<Vec<_>>>()?;
    paths.sort_unstable();
    let nested: Vec<Vec<PathBuf>> = paths
        .into_iter()
        .filter(|path| {
            let is_file = path.extension().is_some_and(|found| found == extension);
            is_file || (path.is_dir() && path.extension().is_none())
        })
        .map(|path| files(&path, extension))
        .collect::<anyhow::Result<_>>()?;
    Ok(nested.concat())
}

/// Compare the `CREATE DOMAIN` and `CREATE TABLE` statements below `sql` with the crate at `rust`.
pub fn check(sql: &[PathBuf], rust: &Path) -> anyhow::Result<Report> {
    let mut sources = BTreeMap::new();
    let mut load = |paths: Vec<PathBuf>| {
        paths
            .into_iter()
            .map(|path| {
                let text = std::fs::read_to_string(&path)
                    .with_context(|| format!("reading {}", path.display()))?;
                sources.insert(path.clone(), text.clone());
                Ok((Arc::from(path), text))
            })
            .collect::<anyhow::Result<Vec<(Arc<Path>, String)>>>()
    };
    let sql_paths: Vec<_> = sql
        .iter()
        .map(|path| files(path, "sql"))
        .collect::<anyhow::Result<_>>()?;
    let mut schema = sql::Schema::default();
    load(sql_paths.concat())?
        .iter()
        .for_each(|(path, text)| schema.read(path, text));

    let mut source = rust::Crate::default();
    load(files(&rust.join("src"), "rs")?)?
        .iter()
        .for_each(|(path, text)| source.read(path, text));
    source.expand_macros();

    let (matches, findings) = compare(&schema, &source);
    Ok(Report {
        matches,
        findings,
        shared_checks: schema.shared_checks,
        sources,
    })
}

fn compare(schema: &sql::Schema, source: &rust::Crate) -> (Vec<(String, String)>, Vec<Finding>) {
    let mut findings = [&schema.findings[..], &source.findings[..]].concat();
    let mut matches = Vec::new();
    source.types.iter().for_each(|ty| {
        let rust_rule = source.rule(ty);
        if let Err(err) = &rust_rule {
            findings.push(Finding {
                kind: Kind::NotChecked,
                title: format!("cannot read the Rust rule of {}", ty.name),
                places: vec![(err.place.clone(), err.what.clone())],
                notes: Vec::new(),
            });
        }
        ty.targets.iter().for_each(|(name, mark)| {
            let Some(item) = schema.items.get(name) else {
                findings.push(Finding {
                    kind: Kind::Missing,
                    title: format!("{} names {name}, which is not in the SQL files", ty.name),
                    places: vec![(mark.clone(), "no such SQL type or text column".into())],
                    notes: Vec::new(),
                });
                return;
            };
            let sql_rule = match schema.rule(name) {
                Ok(rule) => rule,
                Err(err) => {
                    findings.push(Finding {
                        kind: Kind::NotChecked,
                        title: format!("cannot read the SQL rule of {name} for {}", ty.name),
                        places: vec![(err.place, err.what)],
                        notes: Vec::new(),
                    });
                    return;
                }
            };
            let Ok(rust_rule) = rust_rule.clone() else {
                return;
            };
            let notes = differences(&sql_rule, &rust_rule);
            if notes.is_empty() {
                matches.push((ty.name.clone(), name.clone()));
                return;
            }
            let (sql_place, sql_label) = match &item.checks[..] {
                [(_, place), ..] => (place.clone(), "the SQL rule"),
                [] if item.base.is_some() => (item.place.clone(), "the SQL type"),
                [] => (item.place.clone(), "this column has no rule"),
            };
            findings.push(Finding {
                kind: Kind::Differ,
                title: format!("{} and {name} accept different values", ty.name),
                places: vec![
                    (ty.place.clone(), "the Rust type".to_owned()),
                    (sql_place, sql_label.to_owned()),
                ],
                notes,
            });
        });
    });

    let named: BTreeSet<_> = source
        .types
        .iter()
        .flat_map(|ty| ty.targets.iter().map(|(name, _)| name.as_str()))
        .collect();
    let has_rule = |item: &sql::Item| item.is_domain || !item.checks.is_empty();
    // Types that only serve as a base for others need no Rust type.
    let bases: BTreeSet<_> = schema
        .items
        .values()
        .filter(|item| item.is_domain)
        .filter_map(|item| item.base.as_deref())
        .collect();
    let unnamed = schema.items.iter().filter(|(name, item)| {
        has_rule(item)
            && !item.is_reference
            && !named.contains(name.as_str())
            && !bases.contains(name.as_str())
    });
    findings.extend(unnamed.map(|(name, item)| Finding {
        kind: Kind::Missing,
        title: format!("{name} has a rule but no Rust type"),
        places: vec![(
            item.place.clone(),
            format!("no Rust type has #[dbtype(\"{name}\")]"),
        )],
        notes: Vec::new(),
    }));
    findings.sort_by_key(|finding| finding.kind);
    (matches, findings)
}
