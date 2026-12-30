//! Compares `crates.toml` with the crates and their SQL as they are, so that a change of the structure is visible
//! there.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::iter::successors;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result};
use myctx_types::PluginKind;
use rstest::rstest;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    crates: BTreeMap<String, PlannedCrate>,
    tests: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlannedCrate {
    layer: Layer,
    question: String,
    never_knows: String,
    uses: BTreeSet<String>,
    #[serde(default)]
    exceptions: BTreeMap<String, String>,
    #[serde(default)]
    owns: BTreeSet<String>,
    #[serde(default)]
    sql_exceptions: BTreeMap<String, String>,
    #[serde(default)]
    disallowed_methods: BTreeMap<String, String>,
}

/// From the lowest to the highest. The browser is apart from the others.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
enum Layer {
    Shared,
    Engine,
    Database,
    Service,
    Surface,
    Assembly,
    Program,
    Browser,
}

impl Layer {
    fn may_use(self, other: Self) -> bool {
        match (self, other) {
            (Self::Browser, _) => matches!(other, Self::Shared | Self::Browser),
            (_, Self::Browser) => false,
            _ => other <= self,
        }
    }
}

struct FoundCrate {
    name: String,
    /// Our crates that it uses, without the ones that only its tests use.
    uses: BTreeSet<String>,
    root: PathBuf,
    source: String,
    /// The tables that it changes and the functions it calls that change something, each with a file that does it.
    changes: BTreeMap<String, PathBuf>,
    /// Its public items that hand out the database, each with its file.
    gives_database: Vec<(String, PathBuf)>,
    /// Its files with an exception for `clippy::disallowed_methods`.
    disallowed_methods: BTreeSet<String>,
    /// Cargo features. An optional dependency makes one too.
    features: BTreeSet<String>,
    /// The file that its `clippy.toml` is or links to.
    clippy: Option<PathBuf>,
}

/// Whoever holds one of these can use the database or its keys, also without a dependency on `myctx-db`. The file
/// stores and their keys count too, because a store does not check who reads. All names that end with `BlobStore` belong
/// to them.
const DATABASE: [&str; 14] = [
    "DbPools",
    "EncryptedStore",
    "Executor",
    "Keys",
    "PgConnection",
    "PgExecutor",
    "PgPool",
    "Pool",
    "PoolConnection",
    "StoreKeyRuntime",
    "StoreRegistry",
    "SystemTx",
    "Transaction",
    "UserTx",
];

/// Runs with the rights of the owner of the database, and its commands work across topics.
const MAY_CHANGE_ALL: &str = "myctx-admin";

/// A crate for tests with these words in its question must not use any of our crates.
const USES_NONE: &str = "needs none of our crates";

/// These files define no topic, only what all of them need.
const NO_TOPIC: [&str; 2] = ["00_reset", "01_schemas"];

/// What the files in `database/sql/tables/` and `database/sql/rules/` define. The name of a file is a topic.
///
/// It finds changes by their words: `INSERT INTO`, `UPDATE`, `DELETE FROM` and so on before the full name of a table or
/// view, and the full name of a function that changes something. So it cannot see SQL that is put together at runtime,
/// names without their schema or in quotes, and what triggers change. It also does not see what a function changes in
/// other topics. Definitions must be written as in our files, in capitals and without `IF EXISTS`, and functions
/// end with `$$;`. The name of a function counts as a call, even in a comment behind code or in `to_regprocedure`, and
/// can keep an old exception.
#[derive(Clone, Default)]
struct Sql {
    topics: BTreeSet<String>,
    tables: BTreeMap<String, String>,
    /// Only the ones that change something, also through another function.
    functions: BTreeMap<String, String>,
}

impl Sql {
    /// `files` are topics and their SQL.
    fn new(files: &[(String, String)]) -> Self {
        let files: Vec<_> = files
            .iter()
            .map(|(topic, sql)| (topic, sql.replace("CREATE OR REPLACE ", "CREATE ")))
            .collect();
        let definitions = |start: &'static str| {
            files.iter().flat_map(move |(topic, sql)| {
                sql.split(start).skip(1).filter_map(move |definition| {
                    let name = definition.split([' ', '(', '\n']).next()?;
                    Some((name.to_owned(), (*topic).clone(), definition))
                })
            })
        };
        let tables = definitions("CREATE TABLE ")
            .chain(definitions("CREATE VIEW "))
            .map(|(name, topic, _)| (name, topic))
            .collect();
        let functions: Vec<_> = definitions("CREATE FUNCTION ")
            .map(|(name, topic, rest)| (name, topic, rest.split("$$;").next().unwrap_or(rest)))
            .collect();
        let start = Self {
            topics: files.iter().map(|(topic, _)| (*topic).clone()).collect(),
            tables,
            functions: BTreeMap::new(),
        };
        // Each round finds the functions that call one from the round before.
        successors(Some(start), |known| {
            let changing: BTreeMap<_, _> = functions
                .iter()
                .filter(|(.., body)| !known.changes_in(body).is_empty())
                .map(|(name, topic, _)| (name.clone(), topic.clone()))
                .collect();
            (changing.len() > known.functions.len()).then(|| Self {
                functions: changing,
                ..known.clone()
            })
        })
        .last()
        .unwrap_or_default()
    }

    fn changes_in(&self, code: &str) -> BTreeSet<String> {
        // A name is a call only with its parenthesis, which stays a word of its own.
        let code: String = code
            .lines()
            .filter(|line| {
                !line.trim_start().starts_with("//") && !line.trim_start().starts_with("--")
            })
            .flat_map(|line| [line, "\n"])
            .collect::<String>()
            .to_lowercase()
            .replace("\\n", " ")
            .replace('(', " ( ");
        let words: Vec<_> = code
            .split(|c: char| !c.is_alphanumeric() && !"_.(".contains(c))
            .filter(|word| !word.is_empty() && *word != "only")
            .collect();
        let before = |at: usize, steps| at.checked_sub(steps).map_or("", |at| words[at]);
        words
            .iter()
            .enumerate()
            .filter(|&(at, &word)| {
                let changes_table = matches!(
                    (before(at, 2), before(at, 1)),
                    ("insert" | "merge", "into")
                        | ("delete", "from")
                        | ("alter" | "truncate", "table")
                        | (_, "update" | "truncate" | "copy")
                );
                let is_call = words.get(at + 1) == Some(&"(");
                is_call && self.functions.contains_key(word)
                    || changes_table && self.tables.contains_key(word)
            })
            .map(|(_, &word)| word.to_owned())
            .collect()
    }

    fn topic(&self, change: &str) -> &str {
        self.tables
            .get(change)
            .or_else(|| self.functions.get(change))
            .map_or("", String::as_str)
    }
}

fn sql_files(database: &Path) -> Result<Vec<(String, String)>> {
    ["tables", "rules"]
        .into_iter()
        .map(|folder| files_in(&database.join(folder)))
        .collect::<Result<Vec<_>>>()?
        .concat()
        .iter()
        .filter_map(|path| Some((path, path.file_stem()?.to_str()?)))
        .filter(|(_, topic)| !NO_TOPIC.contains(topic))
        .map(|(path, topic)| Ok((topic.to_owned(), fs::read_to_string(path)?)))
        .collect()
}

/// All Rust and SQL files below a folder, without the ones for tests, such as `tests.rs` and `test_support.rs`.
fn files_in(folder: &Path) -> Result<Vec<PathBuf>> {
    let files: Vec<_> = fs::read_dir(folder)
        .with_context(|| format!("reading {}", folder.display()))?
        .map(|entry| {
            let path = entry?.path();
            let is_kind = |kind| path.extension().is_some_and(|found| found == kind);
            let name = path.file_stem().unwrap_or_default().to_string_lossy();
            if matches!(&*name, "tests" | "test_support")
                || name.ends_with("_tests")
                || is_kind("tests")
            {
                Ok(Vec::new())
            } else if path.is_dir() {
                files_in(&path)
            } else if is_kind("rs") || is_kind("sql") {
                Ok(vec![path])
            } else {
                Ok(Vec::new())
            }
        })
        .collect::<Result<_>>()?;
    let mut files = files.concat();
    files.sort();
    Ok(files)
}

/// Leaves out each item behind `#[cfg(test)]`. It ends at the first line that closes it at its own indentation, as
/// `rustfmt` writes it. A text over several lines can end it too early.
fn without_tests(source: &str) -> String {
    let mut test_item = None;
    source
        .lines()
        .filter(|line| {
            let code = line.trim_start();
            let indentation = line.len() - code.len();
            if let Some(start) = test_item {
                let code = code.split(" //").next().unwrap_or(code).trim_end();
                if !code.is_empty() && indentation <= start && code.ends_with(['}', ';', ',']) {
                    test_item = None;
                }
                return false;
            }
            let is_test = ["#[cfg(test", "#[cfg(all(test"]
                .iter()
                .any(|start| code.starts_with(start));
            test_item = is_test.then_some(indentation);
            !is_test
        })
        .flat_map(|line| [line, "\n"])
        .collect()
}

/// The public fields, types and functions that hand out the database, the file stores or their keys. To take them is fine, because routes
/// and tools have none to give. This finds mistakes, not code that hides them, for example in an enum or behind an
/// alias.
fn gives_database(code: &str) -> Vec<String> {
    let lines: Vec<_> = code.lines().map(str::trim).collect();
    lines
        .iter()
        .enumerate()
        .filter(|(_, line)| {
            let is_item = ["pub ", "type ", "impl ", "impl<"]
                .iter()
                .any(|start| line.starts_with(start));
            is_item && !line.starts_with("pub trait ")
        })
        .filter_map(|(start, line)| {
            let is_function = line.split('(').next()?.contains("fn ");
            let is_impl = line.starts_with("impl");
            let ends: &[char] = if is_function || is_impl {
                &['{', '}', ';']
            } else {
                &['{', ';', ',']
            };
            // A wrapped pattern of a parameter has a brace too.
            let mut open = 0_isize;
            let length = lines[start..].iter().position(|line| {
                if is_function {
                    open += line.matches('(').count() as isize;
                    open -= line.matches(')').count() as isize;
                }
                open == 0 && line.ends_with(ends)
            })?;
            let item = lines[start..=start + length].join(" ");
            let given = if is_function {
                // A closure among the parameters gets what it takes.
                let given = [item.find("->"), item.find("Fn")]
                    .into_iter()
                    .flatten()
                    .min()?;
                &item[given..]
            } else if is_impl {
                // `From` gives the type that has it. All other traits give what they name.
                let (gives, receiver) = item.split_once(" for ")?;
                if gives.contains("From<") {
                    receiver
                } else {
                    // Whoever implements a store hands out none.
                    gives.trim_end_matches("BlobStore")
                }
            } else if item.starts_with("pub use ")
                && ["myctx_blobs", "myctx_db", "sqlx"]
                    .iter()
                    .any(|all| item.contains(all))
            {
                return Some(item);
            } else if item.starts_with("pub struct ") {
                item[4..].split_once("pub ")?.1
            } else {
                &item[..]
            };
            given
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .any(|word| DATABASE.contains(&word) || word.ends_with("BlobStore"))
                .then_some(item)
        })
        .collect()
}

fn changes_of_crate(root: &Path, sql: &Sql) -> Result<BTreeMap<String, PathBuf>> {
    let folder = root.parent().context("a crate has a folder")?;
    let changes: Vec<_> = files_in(folder)?
        .into_iter()
        .map(|path| {
            let code = without_tests(&fs::read_to_string(&path)?);
            let changes = sql.changes_in(&code).into_iter();
            Ok(changes.map(|change| (change, path.clone())).collect())
        })
        .collect::<Result<Vec<Vec<_>>>>()?;
    Ok(changes.into_iter().flatten().collect())
}

/// Whether code outside tests has an exception for `clippy::disallowed_methods`. Clippy refuses such a method without
/// one, whatever name it has here. An exception for a whole file, a module or a group of lints is an error, because the
/// plan could not say what it covers.
fn has_exception(code: &str) -> Result<bool> {
    let code: Vec<_> = without_tests(code)
        .lines()
        .filter_map(|line| line.split("//").next().map(|line| line.trim().to_owned()))
        .collect();
    let code = code.join(" ");
    let exceptions: Vec<_> = code
        .split('#')
        .filter_map(|part| part.split_once(")]"))
        .filter(|(attribute, _)| {
            attribute.starts_with(['[', '!'])
                && ["expect(", "allow("]
                    .iter()
                    .any(|kind| attribute.contains(kind))
        })
        .collect();
    anyhow::ensure!(
        !exceptions.iter().any(|(attribute, _)| {
            ["clippy::style", "clippy::all", "(warnings"]
                .iter()
                .any(|group| attribute.contains(group))
        }),
        "an exception for a group of lints also covers clippy::disallowed_methods"
    );
    let ours: Vec<_> = exceptions
        .into_iter()
        .filter(|(attribute, _)| attribute.contains("disallowed_methods"))
        .collect();
    anyhow::ensure!(
        !ours.iter().any(|(attribute, item)| {
            let item = item.split(['{', ';']).next().unwrap_or(item);
            attribute.starts_with('!') || item.split_whitespace().any(|word| word == "mod")
        }),
        "an exception for clippy::disallowed_methods must be at one function or statement"
    );
    Ok(!ours.is_empty())
}

fn exceptions_of_crate(root: &Path) -> Result<BTreeSet<String>> {
    let folder = root.parent().context("a crate has a folder")?;
    let files: Vec<_> = files_in(folder)?
        .into_iter()
        .map(|path| {
            let found = has_exception(&fs::read_to_string(&path)?)
                .with_context(|| path.display().to_string())?;
            let name = path.strip_prefix(folder)?.to_string_lossy().into_owned();
            Ok(found.then_some(name))
        })
        .collect::<Result<_>>()?;
    Ok(files.into_iter().flatten().collect())
}

fn given_by_crate(root: &Path) -> Result<Vec<(String, PathBuf)>> {
    let folder = root.parent().context("a crate has a folder")?;
    let given: Vec<_> = files_in(folder)?
        .into_iter()
        .map(|path| {
            let code = without_tests(&fs::read_to_string(&path)?);
            let items = gives_database(&code).into_iter();
            Ok(items.map(|item| (item, path.clone())).collect())
        })
        .collect::<Result<Vec<Vec<_>>>>()?;
    Ok(given.concat())
}

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<Package>,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    manifest_path: PathBuf,
    dependencies: Vec<Dependency>,
    targets: Vec<Target>,
    features: BTreeMap<String, Vec<String>>,
}

#[derive(Deserialize)]
struct Dependency {
    name: String,
    kind: Option<String>,
}

#[derive(Deserialize)]
struct Target {
    kind: Vec<String>,
    src_path: PathBuf,
}

fn found_crates(metadata: Metadata, sql: &Sql) -> Result<Vec<FoundCrate>> {
    let ours: BTreeSet<_> = metadata.packages.iter().map(|p| p.name.clone()).collect();
    metadata
        .packages
        .into_iter()
        .map(|package| {
            let target = |kind: &str| {
                let is_kind = |target: &&Target| target.kind.iter().any(|k| k == kind);
                package.targets.iter().find(is_kind)
            };
            let root = target("lib")
                .or_else(|| target("bin"))
                .with_context(|| format!("{} has no library or program", package.name))?
                .src_path
                .clone();
            Ok(FoundCrate {
                source: fs::read_to_string(&root)
                    .with_context(|| format!("reading {}", root.display()))?,
                changes: changes_of_crate(&root, sql)?,
                gives_database: given_by_crate(&root)?,
                disallowed_methods: exceptions_of_crate(&root)?,
                root,
                uses: package
                    .dependencies
                    .into_iter()
                    .filter(|d| d.kind.as_deref() != Some("dev") && ours.contains(&d.name))
                    .map(|d| d.name)
                    .collect(),
                features: package.features.into_keys().collect(),
                clippy: package
                    .manifest_path
                    .with_file_name("clippy.toml")
                    .canonicalize()
                    .ok(),
                name: package.name,
            })
        })
        .collect()
}

fn problems(plan: &Plan, sql: &Sql, found: &[FoundCrate]) -> Vec<String> {
    let names: BTreeSet<_> = found.iter().map(|c| &c.name).collect();
    let twice = plan
        .crates
        .keys()
        .filter(|name| plan.tests.contains_key(*name))
        .map(|name| format!("{name} is in crates.toml twice. Keep it in `crates` or in `tests`."));
    let extra = plan
        .crates
        .keys()
        .chain(plan.tests.keys())
        .filter(|name| !names.contains(name))
        .map(|name| format!("{name} is in crates.toml but not in the workspace. Remove it there."));
    found
        .iter()
        .flat_map(|c| {
            if let Some(planned) = plan.crates.get(&c.name) {
                let start = format!(
                    "//! {}\n//!\n//! Never knows: {}.\n",
                    planned.question, planned.never_knows
                );
                let mut problems = dependency_problems(plan, planned, c);
                problems.extend(change_problems(plan, sql, planned, c));
                problems.extend(method_problems(planned, c));
                if planned.layer == Layer::Service {
                    problems.extend(c.gives_database.iter().map(|(item, file)| {
                        format!(
                            "{} gives the database or its keys to routes and tools in {}: {item}. Keep it private.",
                            c.name,
                            file.display()
                        )
                    }));
                }
                problems.extend(start_problem(c, &start));
                problems
            } else if let Some(question) = plan.tests.get(&c.name) {
                start_problem(c, &format!("//! {question}\n"))
                    .into_iter()
                    .chain(alone_problem(c, question))
                    .collect()
            } else {
                vec![format!(
                    "{} is not in crates.toml. Add it there with its layer, its question and the crates it uses.",
                    c.name
                )]
            }
        })
        .chain(found.iter().filter_map(feature_problem))
        .chain(found.iter().filter_map(plugin_problem))
        .chain(extra)
        .chain(twice)
        .chain(owner_problems(plan, sql))
        .collect()
}

fn owners<'a>(plan: &'a Plan, topic: &str) -> Vec<&'a str> {
    let owners = plan.crates.iter().filter(|(_, c)| c.owns.contains(topic));
    owners.map(|(name, _)| name.as_str()).collect()
}

fn owner_problems(plan: &Plan, sql: &Sql) -> Vec<String> {
    let not_one = sql.topics.iter().filter_map(|topic| match &owners(plan, topic)[..] {
        [_] => None,
        [] => Some(format!(
            "{topic}.sql has no owner. Add it in crates.toml to `owns` of the crate that may change it."
        )),
        several => Some(format!(
            "{topic}.sql has several owners in crates.toml: {}. Keep one.",
            several.join(", ")
        )),
    });
    let unknown = plan.crates.iter().flat_map(|(name, planned)| {
        planned.owns.difference(&sql.topics).map(move |topic| {
            format!("{name} owns {topic}, but database/sql/ has no such topic. Remove it from `owns` in crates.toml.")
        })
    });
    not_one.chain(unknown).collect()
}

fn change_problems(
    plan: &Plan,
    sql: &Sql,
    planned: &PlannedCrate,
    found: &FoundCrate,
) -> Vec<String> {
    let name = &found.name;
    let of_others: BTreeMap<_, _> = found
        .changes
        .iter()
        .filter(|(change, _)| name != MAY_CHANGE_ALL && !planned.owns.contains(sql.topic(change)))
        .collect();
    let unlisted = of_others
        .iter()
        .filter(|(change, _)| !planned.sql_exceptions.contains_key(**change))
        .filter_map(|(change, file)| {
            let topic = sql.topic(change);
            // Another problem already says that it has none or several.
            let [owner] = owners(plan, topic)[..] else {
                return None;
            };
            Some(format!(
                "{name} changes data with {change} in {}, but {topic}.sql belongs to {owner}. Move this code to {owner}.",
                file.display()
            ))
        });
    let exceptions = planned.sql_exceptions.iter().filter_map(|(change, reason)| {
        if !of_others.contains_key(change) {
            Some(format!(
                "{name} does not need the exception for {change}. Remove it from `sql_exceptions` of {name} in crates.toml."
            ))
        } else if reason.trim().is_empty() {
            Some(format!("The exception of {name} for {change} has no reason. Add one in `sql_exceptions` in crates.toml."))
        } else {
            None
        }
    });
    unlisted.chain(exceptions).collect()
}

fn method_problems(planned: &PlannedCrate, found: &FoundCrate) -> Vec<String> {
    let name = &found.name;
    let listed = &planned.disallowed_methods;
    let unlisted = found.disallowed_methods.iter().filter(|file| !listed.contains_key(*file)).map(|file| {
        format!(
            "{name} has an exception for clippy::disallowed_methods in {file}. Use what clippy.toml says instead, or add the file with a reason to `disallowed_methods` of {name} in crates.toml."
        )
    });
    let wrong = listed.iter().filter_map(|(file, reason)| {
        if !found.disallowed_methods.contains(file) {
            Some(format!(
                "{name} has no exception for clippy::disallowed_methods in {file}. Remove it from `disallowed_methods` of {name} in crates.toml."
            ))
        } else if reason.trim().is_empty() {
            Some(format!("The file {file} of {name} has no reason. Add one in `disallowed_methods` in crates.toml."))
        } else {
            None
        }
    });
    unlisted.chain(wrong).collect()
}

fn dependency_problems(plan: &Plan, planned: &PlannedCrate, found: &FoundCrate) -> Vec<String> {
    let name = &found.name;
    let listed: BTreeSet<_> = planned
        .uses
        .iter()
        .chain(planned.exceptions.keys())
        .cloned()
        .collect();
    let unlisted = found.uses.difference(&listed).map(|used| {
        format!(
            "{name} uses {used}, but crates.toml does not say so. Remove the dependency, or add it to `uses` of {name}."
        )
    });
    let unused = listed.difference(&found.uses).map(|unused| {
        format!("{name} does not use {unused}. Remove it from `uses` or `exceptions` of {name} in crates.toml.")
    });
    let forbidden = planned.uses.iter().filter_map(|used| {
        let layer = planned.layer;
        let place = match plan.crates.get(used) {
            Some(other) if layer.may_use(other.layer) => return None,
            Some(other) => format!("in the layer {:?}", other.layer),
            None if plan.tests.contains_key(used) => "only for tests".to_owned(),
            // Another problem already says that it is not in crates.toml or not used.
            None => return None,
        };
        Some(format!(
            "{name} is in the layer {layer:?} and must not use {used}, which is {place}. Move the code that needs it."
        ))
    });
    let bad_exceptions = planned.exceptions.iter().filter_map(|(used, reason)| {
        let problem = if planned.uses.contains(used) {
            "is also in `uses`. Remove one of them"
        } else if plan.tests.contains_key(used) {
            "is only for tests. Move the code that needs it"
        } else if reason.trim().is_empty() {
            "has no reason. Add one"
        } else {
            return None;
        };
        Some(format!("The exception of {name} for {used} {problem}."))
    });
    unlisted
        .chain(unused)
        .chain(forbidden)
        .chain(bad_exceptions)
        .collect()
}

fn feature_problem(found: &FoundCrate) -> Option<String> {
    let features: Vec<_> = found.features.iter().map(String::as_str).collect();
    (!features.is_empty()).then(|| {
        format!(
            "{} has Cargo features: {}. Remove them and make optional dependencies normal ones. Helpers for tests go to a crate in `tests` of crates.toml.",
            found.name,
            features.join(", ")
        )
    })
}

/// A plugin connects to servers that a person entered, so Clippy must refuse connections that nobody checked.
fn plugin_problem(found: &FoundCrate) -> Option<String> {
    let is_plugin = found
        .name
        .strip_prefix("myctx-plugin-")
        .is_some_and(|name| !matches!(name, "api" | "host"));
    let is_guarded = found
        .clippy
        .as_deref()
        .is_some_and(|file| file.ends_with("guarded-network.clippy.toml"));
    (is_plugin && !is_guarded).then(|| {
        format!(
            "{} could connect to our own network. Add a link `clippy.toml` to guarded-network.clippy.toml in its folder.",
            found.name
        )
    })
}

/// The tests inside a crate that it used would get a second, different copy of the types of that crate.
fn alone_problem(found: &FoundCrate, question: &str) -> Option<String> {
    let uses: Vec<_> = found.uses.iter().map(String::as_str).collect();
    (question.contains(USES_NONE) && !uses.is_empty()).then(|| {
        format!(
            "{} uses {}, but its question in crates.toml says that it {USES_NONE}. Move what uses them to another crate in `tests`.",
            found.name,
            uses.join(", ")
        )
    })
}

fn start_problem(found: &FoundCrate, start: &str) -> Option<String> {
    (!found.source.starts_with(start)).then(|| {
        format!(
            "{} must start with these lines from crates.toml:\n{start}",
            found.root.display()
        )
    })
}

#[test]
fn crates_match_the_plan() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let plan = toml::from_str(&fs::read_to_string(root.join("crates.toml"))?)?;
    let sql = Sql::new(&sql_files(&root.join("database/sql"))?);
    let output = Command::new(env!("CARGO"))
        .current_dir(root)
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .output()
        .context("running cargo metadata")?;
    anyhow::ensure!(
        output.status.success(),
        "cargo metadata: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let found = found_crates(serde_json::from_slice(&output.stdout)?, &sql)?;
    let problems = problems(&plan, &sql, &found);
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
    Ok(())
}

/// What all systems share must not know a single one of them. That belongs into the crate of the system.
#[test]
fn shared_plugin_code_names_no_system() -> Result<()> {
    let server = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../server");
    let sources = ["myctx-plugin-api", "myctx-plugin-host"]
        .map(|name| files_in(&server.join(name).join("src")))
        .into_iter()
        .collect::<Result<Vec<_>>>()?
        .concat();
    assert!(!sources.is_empty());
    let named = sources
        .iter()
        .map(|file| {
            let names = systems_in(&fs::read_to_string(file)?);
            Ok(names.map(|name| format!("{} names {name}", file.display())))
        })
        .collect::<Result<Vec<_>>>()?;
    let named: Vec<_> = named.into_iter().flatten().collect();
    assert!(named.is_empty(), "\n{}", named.join("\n"));
    Ok(())
}

/// The first system that the code names, except in comments and tests.
fn systems_in(source: &str) -> Option<&'static str> {
    let code: String = without_tests(source)
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(|line| [line, "\n"])
        .collect::<String>()
        .to_lowercase();
    PluginKind::VARIANTS
        .iter()
        .map(|kind| kind.as_str())
        // Mail, but without that name in it.
        .chain(["mailbox", "mailsettings", "maillogin", "senderrule"])
        .find(|name| code.contains(name))
}

#[rstest]
#[case::kind("if kind == PluginKind::Imap {}", Some("imap"))]
#[case::settings("fn a(settings: &PaperlessSettings) {}", Some("paperless"))]
#[case::login("use myctx_types::{MailLogin, SyncPart};", Some("maillogin"))]
#[case::text("\"The mailbox changed.\"", Some("mailbox"))]
#[case::comment("    // Such as Bitwarden\nfn a() {}", None)]
#[case::in_tests("#[cfg(test)]\nmod tests {\n    use a::MailboxImap;\n}", None)]
#[case::none("fn a(kind: PluginKind) {}", None)]
fn names_of_systems_are_found(#[case] code: &str, #[case] expected: Option<&str>) {
    assert_eq!(systems_in(code), expected);
}

const PLAN: &str = r#"
[crates.values]
layer = "shared"
question = "Which values?"
never_knows = "Services"
uses = []

[crates.files]
layer = "engine"
question = "Which bytes?"
never_knows = "People"
uses = ["values"]
exceptions.settings = "Old code"
owns = ["01_files"]
sql_exceptions."app.add_person" = "Old SQL"
disallowed_methods."links.rs" = "A link"

[crates.settings]
layer = "assembly"
question = "Which settings?"
never_knows = "Other systems"
uses = ["values"] # settings
owns = ["02_people"]

[crates.console]
layer = "browser"
question = "Which pages?"
never_knows = "Files"
uses = ["values"] # console

[tests]
fixtures = "Which fixtures?"
"#;

fn example_sql() -> Sql {
    Sql::new(
        &[
            ("01_files", "CREATE TABLE app.files (id uuid);"),
            (
                "02_people",
                "
CREATE TABLE app.people (id uuid);
CREATE VIEW app.names AS SELECT id FROM app.people;
CREATE FUNCTION app.person() RETURNS uuid AS $$
  -- app.invite() comes later
  SELECT id FROM app.people FOR UPDATE
$$;
CREATE OR REPLACE FUNCTION app.rename() RETURNS void AS $$ UPDATE app.people SET id = DEFAULT $$;
CREATE FUNCTION app.invite() RETURNS void AS $$ SELECT app.add_person() $$;
CREATE FUNCTION app.add_person() RETURNS void AS $$
  INSERT INTO app.people VALUES (DEFAULT)
$$;",
            ),
        ]
        .map(|(topic, sql)| (topic.to_owned(), sql.to_owned())),
    )
}

fn example_crates() -> Vec<FoundCrate> {
    [
        ("values", "Which values?", "Services", &[][..], &[][..]),
        (
            "files",
            "Which bytes?",
            "People",
            &["values", "settings"],
            &["app.files", "app.add_person"],
        ),
        (
            "settings",
            "Which settings?",
            "Other systems",
            &["values"],
            &["app.people"],
        ),
        ("console", "Which pages?", "Files", &["values"], &[]),
        (
            "fixtures",
            "Which fixtures?",
            "",
            &["files", "console"],
            &["app.files"],
        ),
    ]
    .map(|(name, question, never_knows, uses, changes)| FoundCrate {
        name: name.to_owned(),
        uses: uses.iter().map(|&used| used.to_owned()).collect(),
        root: format!("{name}.rs").into(),
        changes: changes
            .iter()
            .map(|&change| (change.to_owned(), format!("{name}/db.rs").into()))
            .collect(),
        gives_database: vec![("pub pools: DbPools,".to_owned(), "lib.rs".into())],
        disallowed_methods: (name == "files")
            .then(|| "links.rs".to_owned())
            .into_iter()
            .collect(),
        features: BTreeSet::new(),
        clippy: None,
        source: format!("//! {question}\n//!\n//! Never knows: {never_knows}.\n\nmod a;\n"),
    })
    .into()
}

#[test]
fn a_correct_plan_has_no_problems() -> Result<()> {
    assert_eq!(
        problems(&toml::from_str(PLAN)?, &example_sql(), &example_crates()),
        Vec::<String>::new()
    );
    Ok(())
}

#[rstest]
#[case::missing(
    r#"fixtures = "Which fixtures?""#,
    "",
    "fixtures is not in crates.toml"
)]
#[case::extra(
    "[tests]",
    "[tests]\nold = \"?\"",
    "old is in crates.toml but not in the workspace"
)]
#[case::unlisted(
    r#"["values"] # settings"#,
    "[]",
    "settings uses values, but crates.toml does not say so"
)]
#[case::unused(
    r#"["values"] # settings"#,
    r#"["values", "files"]"#,
    "settings does not use files"
)]
#[case::exception_not_needed(
    r#"exceptions.settings = "Old code""#,
    r#"exceptions = { settings = "Old code", console = "Old code" }"#,
    "files does not use console"
)]
#[case::higher_layer(
    "uses = [\"values\"]\nexceptions.settings = \"Old code\"",
    r#"uses = ["values", "settings"]"#,
    "files is in the layer Engine and must not use settings, which is in the layer Assembly"
)]
#[case::browser_uses_server(
    r#""shared""#,
    r#""engine""#,
    "console is in the layer Browser and must not use values, which is in the layer Engine"
)]
#[case::server_uses_browser(
    r#""shared""#,
    r#""browser""#,
    "settings is in the layer Assembly and must not use values, which is in the layer Browser"
)]
#[case::test_crate(
    r#"["values"] # settings"#,
    r#"["values", "fixtures"]"#,
    "settings is in the layer Assembly and must not use fixtures, which is only for tests"
)]
#[case::exception_and_use(
    "uses = [\"values\"]\nexceptions.settings",
    "uses = [\"values\", \"settings\"]\nexceptions.settings",
    "The exception of files for settings is also in `uses`"
)]
#[case::exception_for_a_test_crate(
    r#"exceptions.settings = "Old code""#,
    r#"exceptions = { settings = "Old code", fixtures = "Old code" }"#,
    "The exception of files for fixtures is only for tests"
)]
#[case::exception_without_a_reason(
    r#""Old code""#,
    r#"" ""#,
    "The exception of files for settings has no reason"
)]
#[case::twice(
    "[tests]",
    "[tests]\nfiles = \"Which bytes?\"",
    "files is in crates.toml twice"
)]
#[case::wrong_change(
    r#"sql_exceptions."app.add_person" = "Old SQL""#,
    "",
    "files changes data with app.add_person in files/db.rs, but 02_people.sql belongs to settings"
)]
#[case::change_not_needed(
    r#"sql_exceptions."app.add_person" = "Old SQL""#,
    r#"sql_exceptions = { "app.add_person" = "Old SQL", "app.people" = "Old SQL" }"#,
    "files does not need the exception for app.people"
)]
#[case::exception_for_its_own_table(
    r#"sql_exceptions."app.add_person" = "Old SQL""#,
    r#"sql_exceptions = { "app.add_person" = "Old SQL", "app.files" = "Old SQL" }"#,
    "files does not need the exception for app.files"
)]
#[case::change_without_a_reason(
    r#""Old SQL""#,
    r#"" ""#,
    "The exception of files for app.add_person has no reason"
)]
#[case::new_file_with_an_exception(
    r#"disallowed_methods."links.rs" = "A link""#,
    "",
    "files has an exception for clippy::disallowed_methods in links.rs"
)]
#[case::file_without_an_exception(
    r#"disallowed_methods."links.rs" = "A link""#,
    r#"disallowed_methods = { "links.rs" = "A link", "old.rs" = "Old code" }"#,
    "files has no exception for clippy::disallowed_methods in old.rs"
)]
#[case::file_without_a_reason(r#""A link""#, r#"" ""#, "The file links.rs of files has no reason")]
#[case::service_gives_database(
    r#""engine""#,
    r#""service""#,
    "files gives the database or its keys to routes and tools in lib.rs: pub pools: DbPools,"
)]
#[case::no_owner(r#"["01_files"]"#, "[]", "01_files.sql has no owner")]
#[case::two_owners(
    r#"["01_files"]"#,
    r#"["01_files", "02_people"]"#,
    "02_people.sql has several owners in crates.toml: files, settings"
)]
#[case::unknown_topic(
    r#"["01_files"]"#,
    r#"["01_files", "03_old"]"#,
    "files owns 03_old, but database/sql/ has no such topic"
)]
#[case::question("Which bytes?", "Whose bytes?", "files.rs must start with")]
#[case::never_knows(r#""People""#, r#""Places""#, "files.rs must start with")]
#[case::test_crate_that_needs_no_other(
    "Which fixtures?",
    "Which fixture needs none of our crates?",
    "fixtures uses console, files, but its question in crates.toml says that it needs none of our crates"
)]
#[case::question_of_tests("Which fixtures?", "What?", "fixtures.rs must start with")]
fn a_wrong_plan_is_reported(
    #[case] correct: &str,
    #[case] wrong: &str,
    #[case] expected: &str,
) -> Result<()> {
    assert_eq!(PLAN.matches(correct).count(), 1, "one place changes");
    let plan = toml::from_str(&PLAN.replace(correct, wrong))?;
    let problems = problems(&plan, &example_sql(), &example_crates());
    assert!(
        problems.iter().any(|p| p.starts_with(expected)),
        "{problems:#?}"
    );
    Ok(())
}

#[rstest]
#[case::normal_crate("files")]
#[case::crate_for_tests("fixtures")]
fn a_crate_with_a_feature_is_reported(#[case] name: &str) -> Result<()> {
    let mut crates = example_crates();
    let changed = crates.iter_mut().find(|c| c.name == name);
    changed.context("no such crate")?.features = ["test-util".to_owned()].into();
    let problems = problems(&toml::from_str(PLAN)?, &example_sql(), &crates);
    assert_eq!(problems.len(), 1, "{problems:#?}");
    assert!(problems[0].starts_with(&format!("{name} has Cargo features: test-util.")));
    Ok(())
}

#[rstest]
#[case::no_file("myctx-plugin-files", None, true)]
#[case::other_file("myctx-plugin-files", Some("/a/clippy.toml"), true)]
#[case::link("myctx-plugin-files", Some("/a/guarded-network.clippy.toml"), false)]
#[case::shared_code("myctx-plugin-api", None, false)]
#[case::no_plugin("files", None, false)]
fn a_plugin_that_could_connect_anywhere_is_reported(
    #[case] name: &str,
    #[case] clippy: Option<&str>,
    #[case] reported: bool,
) -> Result<()> {
    let found = FoundCrate {
        name: name.to_owned(),
        clippy: clippy.map(PathBuf::from),
        ..example_crates().pop().context("no example")?
    };
    assert_eq!(plugin_problem(&found).is_some(), reported);
    Ok(())
}

#[rstest]
#[case::insert(r#"query("INSERT INTO app.files (id) VALUES ($1)")"#, &["app.files"])]
#[case::update("WITH x AS (SELECT 1)\n  update app.people SET id = $1", &["app.people"])]
#[case::delete("DELETE FROM app.files f USING app.people p", &["app.files"])]
#[case::view("UPDATE app.names SET id = $1", &["app.names"])]
#[case::function("SELECT app.add_person()", &["app.add_person"])]
#[case::function_that_calls_another("SELECT app.invite()", &["app.invite"])]
#[case::reads("SELECT app.person() FROM app.files FOR UPDATE", &[])]
#[case::upsert("INSERT INTO app.files AS f (id) SELECT id FROM app.people ON CONFLICT (id) DO UPDATE SET id = $1", &["app.files"])]
#[case::written_line_break(r#""WITH x AS (SELECT 1)\nUPDATE app.files SET id = $1""#, &["app.files"])]
#[case::only("UPDATE ONLY app.files SET id = $1", &["app.files"])]
#[case::alter("ALTER TABLE app.files ADD size bigint", &["app.files"])]
#[case::replaced_function("SELECT app.rename()", &["app.rename"])]
#[case::named_in_a_message("\"app.invite failed\"", &[])]
#[case::comment("// Calls app.invite()", &[])]
#[case::test_module("#[cfg(test)]\nmod tests {\n    app.invite();\n}\nfn a() { app.add_person() }", &["app.add_person"])]
#[case::test_function("    #[cfg(test)]\n    fn a(\n    ) {\n        app.invite();\n    }\n    fn b() { app.add_person() }\n", &["app.add_person"])]
#[case::other_feature("#[cfg(any(test, feature = \"x\"))]\nfn a() { app.invite() }", &["app.invite"])]
#[case::test_import("#[cfg(test)]\nuse a::b;\nfn a() { app.invite() }", &["app.invite"])]
fn changes_are_found(#[case] code: &str, #[case] expected: &[&str]) {
    let found = example_sql().changes_in(&without_tests(code));
    assert_eq!(found.iter().collect::<Vec<_>>(), expected);
}

#[rstest]
#[case::one_line(
    "#[expect(clippy::disallowed_methods, reason = \"a link\")]\nfn a() {}",
    true
)]
#[case::several_lines(
    "#[expect(\n    clippy::disallowed_methods,\n    reason = \"a link\"\n)]\nfn a() {}",
    true
)]
#[case::in_tests(
    "#[cfg(test)]\nmod tests {\n    #[expect(clippy::disallowed_methods, reason = \"a test\")]\n    fn a() {}\n}",
    false
)]
#[case::after_tests_with_a_comment(
    "#[cfg(test)]\nmod tests; // unit tests\n#[expect(clippy::disallowed_methods, reason = \"a link\")]\nfn a() {}",
    true
)]
#[case::stricter("#[deny(clippy::disallowed_methods)]\nfn a() {}", false)]
#[case::other_group("#[expect(clippy::pedantic, reason = \"old\")]\nfn a() {}", false)]
#[case::comment("// clippy::disallowed_methods", false)]
#[case::none("fn a(caller: &Caller) {}", false)]
fn exceptions_for_methods_are_found(#[case] code: &str, #[case] expected: bool) -> Result<()> {
    assert_eq!(has_exception(code)?, expected);
    Ok(())
}

#[rstest]
#[case::file("#![expect(clippy::disallowed_methods, reason = \"links\")]")]
#[case::module("#[expect(clippy::disallowed_methods, reason = \"links\")]\npub(crate) mod links;")]
#[case::group("#[expect(clippy::style, reason = \"links\")]\nfn a() {}")]
#[case::all_of_clippy("#[expect(\n    clippy::all,\n    reason = \"links\"\n)]\nfn a() {}")]
#[case::all_warnings("#[expect(warnings, reason = \"links\")]\nfn a() {}")]
fn exceptions_that_cover_too_much_are_refused(#[case] code: &str) {
    assert!(has_exception(code).is_err());
}

#[rstest]
#[case::field("pub struct Files {\n    pub pools: DbPools,\n}", true)]
#[case::field_of_a_tuple("pub struct Files(pub Arc<DbPools>);", true)]
#[case::result("pub fn keys(&self) -> &myctx_db::Keys {", true)]
#[case::result_on_its_own_line(
    "pub async fn begin(\n    pools: &DbPools,\n) -> Result<UserTx, ServiceError> {",
    true
)]
#[case::closure(
    "pub async fn run<F>(files: &Files, f: F)\nwhere\n    F: FnOnce(&mut UserTx),\n{",
    true
)]
#[case::reference_to_the_field("type Target = DbPools;", true)]
#[case::other_name("pub use myctx_db::db::DbPools;", true)]
#[case::pattern_on_several_lines(
    "pub async fn begin(\n    FileTransfers {\n        pools,\n        ..\n    }: &FileTransfers,\n) -> Result<UserTx, ServiceError> {",
    true
)]
#[case::single_statements("pub fn system(&self) -> impl PgExecutor<'_> {", true)]
#[case::connection("pub async fn connection(&self) -> PoolConnection<Postgres> {", true)]
#[case::stores("pub fn registry(&self) -> Option<&Arc<StoreRegistry>> {", true)]
#[case::contents_of_all_files("pub blobs: Arc<dyn BlobStore>,", true)]
#[case::one_store("pub fn s3(&self) -> Option<Arc<S3EncryptedBlobStore>> {", true)]
#[case::all_of_the_stores("pub use myctx_blobs::*;", true)]
#[case::own_store("impl BlobStore for DatabaseContents {", false)]
#[case::as_ref_of_a_store("impl AsRef<dyn BlobStore> for Files {", true)]
#[case::keys_of_a_store("pub keys: Arc<StoreKeyRuntime>,", true)]
#[case::whole_crate("pub use sqlx;", true)]
#[case::glob("pub use myctx_db::*;", true)]
#[case::module("pub use myctx_db::db;", true)]
#[case::as_ref("impl AsRef<DbPools> for Records {", true)]
#[case::borrow(
    "impl<T> Borrow<DbPools>\n    for Files<T>\nwhere\n    T: Copy,\n{",
    true
)]
#[case::deref("impl Deref for Records {\n    type Target = DbPools;\n}", true)]
#[case::from_a_service("impl From<Records> for DbPools {", true)]
#[case::from_the_database("impl From<DbPools> for Records {", false)]
#[case::trait_of_a_transaction("impl UploadTx for UserTx {}", false)]
#[case::own_methods("impl Records {\n    fn pools(&self) -> &DbPools {", false)]
#[case::private_field(
    "pub struct Files {\n    pools: DbPools,\n    pub(crate) keys: Keys,\n}",
    false
)]
#[case::private_field_of_a_tuple("pub struct Files(DbPools);", false)]
#[case::parameter("pub fn new(pools: DbPools) -> Self {", false)]
#[case::pattern(
    "pub async fn list(\n    Files { pools }: &Files,\n    tx: &mut UserTx,\n) -> Result<(), ServiceError> {",
    false
)]
#[case::private_function("fn begin(&self) -> UserTx {", false)]
#[case::part_of_a_word("pub keys: KeysView,", false)]
#[case::bound("pub trait Tx: DerefMut<Target = PgConnection> {}", false)]
#[case::in_tests("#[cfg(test)]\npub fn pools() -> DbPools {\n}", false)]
fn items_that_give_the_database_are_found(#[case] code: &str, #[case] expected: bool) {
    let found = gives_database(&without_tests(code));
    assert_eq!(!found.is_empty(), expected, "{found:?}");
}
