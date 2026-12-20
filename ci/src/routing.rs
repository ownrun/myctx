use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;

const SINGLE: &[&str] = &[
    "format",
    "rust",
    "dependencies",
    "webapp",
    "console",
    "mcp",
    "package",
    "pdf",
];
const GROUPS: &[(&str, &[&str])] = &[
    ("postgres", &["sql", "e2e"]),
    ("demo", &["agent", "browser", "preview"]),
];

type Plan = BTreeMap<&'static str, bool>;

fn flags(selected: impl Fn(&str) -> bool) -> Plan {
    let mut run = Plan::new();
    for &job in SINGLE {
        run.insert(job, selected(job));
    }
    for &(job, members) in GROUPS {
        for &suite in members {
            // Packaging already renders the preview.
            run.insert(
                suite,
                selected(suite) && !(suite == "preview" && run["package"]),
            );
        }
        run.insert(job, members.iter().any(|suite| run[suite]));
    }
    run
}

fn suites() -> impl Iterator<Item = &'static str> {
    SINGLE.iter().copied().chain(
        GROUPS
            .iter()
            .flat_map(|(_, members)| members.iter().copied()),
    )
}

pub fn plan(mut matches: BTreeSet<&str>) -> (Plan, bool) {
    if !matches.contains("changed") || matches.contains("full") {
        return (flags(|_| true), true);
    }
    if matches.contains("server") {
        matches.extend(["rust", "sql", "e2e"]);
    }
    let selected = |suite: &str| matches.contains(suite);
    (flags(selected), suites().all(selected))
}

pub fn verify(needs: &Value) -> Result<bool> {
    let checks = &needs["checks"];
    ensure!(checks["result"] == "success", "CI planning failed");
    let outputs = &checks["outputs"];
    let run: BTreeMap<&str, bool> =
        serde_json::from_str(outputs["run"].as_str().context("Missing CI plan")?)?;
    ensure!(
        run == flags(|suite| run.get(suite) == Some(&true)),
        "Invalid CI plan"
    );
    let candidate = match outputs["candidate"].as_str() {
        Some("true") => true,
        Some("false") => false,
        _ => bail!("Invalid release eligibility"),
    };
    ensure!(
        !candidate || run == flags(|_| true),
        "Release bundles require all suites"
    );

    let jobs = SINGLE
        .iter()
        .copied()
        .chain(GROUPS.iter().map(|group| group.0));
    for job in jobs {
        let expected = if run[job] { "success" } else { "skipped" };
        let actual = &needs[job]["result"];
        ensure!(
            actual == expected,
            "{job}: expected {expected}, got {actual}"
        );
    }
    ensure!(
        needs.as_object().context("Missing job results")?.len() == SINGLE.len() + GROUPS.len() + 1,
        "Unexpected CI job"
    );
    Ok(candidate)
}

#[cfg(test)]
mod tests;
