use std::env;

use serde_json::json;

use super::*;

#[test]
#[ignore = "requires the paths-filter fixture step"]
fn paths() -> Result<()> {
    let cases: BTreeMap<String, Vec<String>> =
        serde_json::from_str(include_str!("../../tests/paths.json"))?;
    let outputs: BTreeMap<String, String> = serde_json::from_str(&env::var("FILTER_RESULTS")?)?;
    let mut by_path: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for (key, value) in &outputs {
        if let Some(group) = key.strip_suffix("_files") {
            for path in serde_json::from_str::<Vec<String>>(value)? {
                by_path.entry(path).or_default().insert(group);
            }
        }
    }
    for (path, expected) in cases {
        let matches = by_path.remove(&path).with_context(|| path.clone())?;
        assert!(matches.contains("changed"), "{path}");
        let (run, full) = plan(matches);
        assert_eq!(full, expected == ["*"], "{path}");
        assert_eq!(
            run,
            flags(|suite| full || expected.iter().any(|s| s == suite)),
            "{path}"
        );
    }
    Ok(())
}

#[test]
fn fallback_and_rename() {
    assert!(plan(BTreeSet::new()).1);
    assert!(plan(["changed", "full"].into()).1);
    assert_eq!(plan(["changed"].into()).0, flags(|_| false));
    assert_eq!(
        plan(["changed", "server", "format"].into()).0,
        flags(|s| matches!(s, "format" | "rust" | "sql" | "e2e"))
    );
}

#[test]
fn package_already_renders_preview() {
    let (run, _) = plan(["changed", "package", "preview"].into());
    assert!(!run["preview"] && !run["demo"]);
    assert!(plan(["changed", "package", "preview", "browser"].into()).0["demo"]);
    assert!(
        !plan(
            suites()
                .filter(|s| *s != "preview")
                .chain(["changed"])
                .collect()
        )
        .1
    );
}

fn results(run: &Plan, candidate: bool) -> Value {
    let mut needs = json!({"checks": {"result": "success", "outputs": {
        "run": json!(run).to_string(), "candidate": candidate.to_string()
    }}});
    for job in SINGLE.iter().copied().chain(["postgres", "demo"]) {
        needs[job] = json!({"result": if run[job] { "success" } else { "skipped" }});
    }
    needs
}

#[test]
fn gate_requires_every_selected_job() -> Result<()> {
    assert!(!verify(&results(&flags(|_| false), false))?);
    for suite in suites() {
        let run = flags(|s| s == suite);
        let job = match suite {
            "sql" | "e2e" => "postgres",
            "preview" | "agent" | "browser" => "demo",
            _ => suite,
        };
        assert!(run[job], "{suite}");
        let mut needs = results(&run, false);
        assert!(!verify(&needs)?);
        for status in ["skipped", "failure", "cancelled"] {
            needs[job]["result"] = json!(status);
            assert!(verify(&needs).is_err(), "{suite} {status}");
        }
    }
    Ok(())
}

#[test]
fn candidate_requires_a_complete_plan() -> Result<()> {
    let mut needs = results(&flags(|_| true), true);
    assert!(verify(&needs)?);
    for run in [
        json!(flags(|s| s != "sql")),
        json!({}),
        json!({"sql": "false"}),
    ] {
        needs["checks"]["outputs"]["run"] = json!(run.to_string());
        assert!(verify(&needs).is_err());
    }
    Ok(())
}
