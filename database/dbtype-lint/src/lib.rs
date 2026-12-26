//! Compare SQL types with the Rust types of the same name: `space_name` and `SpaceName`.
//! Reads only source files, both as syntax trees.

pub mod report;
pub mod rule;
pub mod rust;
pub mod sql;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context as _;
use report::{Finding, Kind, Unreadable};
use rule::{Rule, differences};

#[derive(Debug)]
pub struct Report {
    /// Pairs of an SQL type and a Rust type with the same rule.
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

/// Compare the types and tables below `sql` with the crates, folders or files in `rust`.
pub fn check(sql: &[PathBuf], rust: &[PathBuf]) -> anyhow::Result<Report> {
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
    let rust_paths: Vec<_> = rust
        .iter()
        .map(|path| {
            let source = path.join("src");
            files(if source.is_dir() { &source } else { path }, "rs")
        })
        .collect::<anyhow::Result<_>>()?;
    load(rust_paths.concat())?
        .iter()
        .for_each(|(path, text)| source.read(path, text));
    source.expand_macros();

    let mut findings = [&schema.findings[..], &source.findings[..]].concat();
    let mut matches = Vec::new();
    schema
        .items
        .iter()
        .filter(|(_, item)| item.is_type)
        .for_each(|(name, item)| {
            let (pairs, found) = compare(&schema, &source, name, item);
            matches.extend(pairs);
            findings.extend(found);
        });
    findings.extend(unnamed(&schema));
    findings.sort_by_key(|finding| finding.kind);
    Ok(Report {
        matches,
        findings,
        shared_checks: schema.shared_checks,
        sources,
    })
}

/// The name without schema, separators and capitals. `context.space_name` and `SpaceName` are equal.
fn plain(name: &str) -> String {
    let last = name.rsplit('.').next().unwrap_or(name);
    last.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// The usual Rust name for an SQL type, for messages.
fn rust_name(name: &str) -> String {
    let last = name.rsplit('.').next().unwrap_or(name);
    last.split('_')
        .flat_map(|word| {
            let mut chars = word.chars();
            let first = chars.next().map(|c| c.to_ascii_uppercase());
            first.into_iter().chain(chars)
        })
        .collect()
}

fn not_checked(title: String, err: Unreadable) -> Finding {
    Finding {
        kind: Kind::NotChecked,
        title,
        places: vec![(err.place, err.what)],
        notes: Vec::new(),
    }
}

/// Compare one SQL type with all Rust types of the same name.
fn compare(
    schema: &sql::Schema,
    source: &rust::Crate,
    name: &str,
    item: &sql::Item,
) -> (Vec<(String, String)>, Vec<Finding>) {
    let partners: Vec<_> = source
        .types
        .iter()
        .filter(|ty| plain(&ty.name) == plain(name))
        .collect();
    if partners.is_empty() && !schema.is_text(item) {
        return Default::default();
    }
    let sql_rule = match schema.rule(item) {
        Ok(rule) => rule,
        Err(err) => {
            let finding = not_checked(format!("cannot read the rule of the SQL type {name}"), err);
            return (Vec::new(), vec![finding]);
        }
    };
    if partners.is_empty() {
        // A type without a rule is for free text. One that only others build on is not used itself.
        let is_free = differences(&sql_rule, &Rule::any()).is_empty();
        let is_base = schema
            .items
            .values()
            .any(|other| other.is_type && schema.base(other) == Some(name));
        if is_free || is_base {
            return Default::default();
        }
        let finding = Finding {
            kind: Kind::Missing,
            title: format!("the SQL type {name} has no Rust type"),
            places: vec![(
                item.place.clone(),
                format!("there is no Rust type {}", rust_name(name)),
            )],
            notes: Vec::new(),
        };
        return (Vec::new(), vec![finding]);
    }
    let mut matches = Vec::new();
    let mut findings = Vec::new();
    partners.into_iter().for_each(|ty| {
        let rust_rule = match source.rule(ty) {
            Ok(rule) => rule,
            Err(err) => {
                let title = format!("cannot read the rule of the Rust type {}", ty.name);
                findings.push(not_checked(title, err));
                return;
            }
        };
        let notes = differences(&sql_rule, &rust_rule);
        if notes.is_empty() {
            matches.push((name.to_owned(), ty.name.clone()));
            return;
        }
        findings.push(Finding {
            kind: Kind::Differ,
            title: format!("{name} and {} accept different values", ty.name),
            places: vec![
                (item.place.clone(), "the SQL type".to_owned()),
                (ty.place.clone(), "the Rust type".to_owned()),
            ],
            notes,
        });
    });
    (matches, findings)
}

/// Text columns that do not leave their rule to a type.
fn unnamed(schema: &sql::Schema) -> Vec<Finding> {
    schema
        .items
        .iter()
        .filter(|(_, item)| !item.is_type && !item.is_reference && schema.is_text(item))
        .filter_map(|(name, item)| {
            let label = match (schema.base(item), &item.checks[..]) {
                // For a list, the type is about its elements and the rule about their number.
                (Some(_), checks) if checks.is_empty() || item.is_array => return None,
                (Some(base), _) => format!("this column adds a rule to {base}"),
                (None, []) => "this column takes any text".to_owned(),
                (None, _) => "this column has a rule of its own".to_owned(),
            };
            Some(Finding {
                kind: Kind::Unnamed,
                title: format!("{name} needs a type of its own"),
                places: vec![(item.place.clone(), label)],
                notes: Vec::new(),
            })
        })
        .collect()
}
