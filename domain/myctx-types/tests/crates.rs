//! Compares `crates.toml` with the crates as they are, so that a change of the structure is visible there.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result};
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
}

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<Package>,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    dependencies: Vec<Dependency>,
    targets: Vec<Target>,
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

fn found_crates(metadata: Metadata) -> Result<Vec<FoundCrate>> {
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
                root,
                uses: package
                    .dependencies
                    .into_iter()
                    .filter(|d| d.kind.as_deref() != Some("dev") && ours.contains(&d.name))
                    .map(|d| d.name)
                    .collect(),
                name: package.name,
            })
        })
        .collect()
}

fn problems(plan: &Plan, found: &[FoundCrate]) -> Vec<String> {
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
                problems.extend(start_problem(c, &start));
                problems
            } else if let Some(question) = plan.tests.get(&c.name) {
                start_problem(c, &format!("//! {question}\n")).into_iter().collect()
            } else {
                vec![format!(
                    "{} is not in crates.toml. Add it there with its layer, its question and the crates it uses.",
                    c.name
                )]
            }
        })
        .chain(extra)
        .chain(twice)
        .collect()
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
    let found = found_crates(serde_json::from_slice(&output.stdout)?)?;
    let problems = problems(&plan, &found);
    assert!(problems.is_empty(), "\n{}", problems.join("\n"));
    Ok(())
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

[crates.settings]
layer = "assembly"
question = "Which settings?"
never_knows = "Other systems"
uses = ["values"] # settings

[crates.console]
layer = "browser"
question = "Which pages?"
never_knows = "Files"
uses = ["values"] # console

[tests]
fixtures = "Which fixtures?"
"#;

fn example_crates() -> Vec<FoundCrate> {
    [
        ("values", "Which values?", "Services", &[][..]),
        ("files", "Which bytes?", "People", &["values", "settings"]),
        ("settings", "Which settings?", "Other systems", &["values"]),
        ("console", "Which pages?", "Files", &["values"]),
        ("fixtures", "Which fixtures?", "", &["files", "console"]),
    ]
    .map(|(name, question, never_knows, uses)| FoundCrate {
        name: name.to_owned(),
        uses: uses.iter().map(|&used| used.to_owned()).collect(),
        root: format!("{name}.rs").into(),
        source: format!("//! {question}\n//!\n//! Never knows: {never_knows}.\n\nmod a;\n"),
    })
    .into()
}

#[test]
fn a_correct_plan_has_no_problems() -> Result<()> {
    assert_eq!(
        problems(&toml::from_str(PLAN)?, &example_crates()),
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
#[case::question("Which bytes?", "Whose bytes?", "files.rs must start with")]
#[case::never_knows(r#""People""#, r#""Places""#, "files.rs must start with")]
#[case::question_of_tests("Which fixtures?", "What?", "fixtures.rs must start with")]
fn a_wrong_plan_is_reported(
    #[case] correct: &str,
    #[case] wrong: &str,
    #[case] expected: &str,
) -> Result<()> {
    assert_eq!(PLAN.matches(correct).count(), 1, "one place changes");
    let plan = toml::from_str(&PLAN.replace(correct, wrong))?;
    let problems = problems(&plan, &example_crates());
    assert!(
        problems.iter().any(|p| p.starts_with(expected)),
        "{problems:#?}"
    );
    Ok(())
}
