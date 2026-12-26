use std::path::Path;
use std::process::Command;

fn run(fixture: &str) -> anyhow::Result<(bool, String)> {
    let folder = Path::new("tests/fixtures").join(fixture);
    let output = Command::new(env!("CARGO_BIN_EXE_dbtype-lint"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .arg("--sql")
        .arg(folder.join("types.sql"))
        .arg("--rust")
        .arg(&folder)
        .output()?;
    let text = String::from_utf8(output.stdout)?;
    Ok((output.status.success(), text))
}

#[test]
fn equal_rules_match_when_written_differently() -> anyhow::Result<()> {
    let (success, output) = run("match")?;
    assert!(success, "{output}");
    assert_eq!(
        output,
        "4 match, 0 differ, 0 missing, 0 not checked. 0 rules over several columns are left out.\n"
    );
    Ok(())
}

#[test]
fn every_kind_of_miss_is_shown_with_its_place() -> anyhow::Result<()> {
    let (success, output) = run("miss")?;
    assert!(!success);
    let expected = [
        "differ: Name and app.name accept different values",
        "3 | pub struct Name(String);\n  |            ^^^^ the Rust type",
        "= longest text: SQL allows 64, Rust allows 63",
        "= characters: only SQL allows `-` (1 character)",
        "= value: only SQL has `green`",
        "= value: only Rust has `blue`",
        "differ: Note and app.items.note accept different values",
        "= SQL allows every text",
        "missing: Name names app.nmae, which is not in the SQL files",
        "missing: app.items.code has a rule but no Rust type",
        "not checked: cannot read the Rust rule of Lower",
        "not checked: cannot read the SQL rule of app.lower for Lower",
        "0 match, 3 differ, 2 missing, 2 not checked.",
    ];
    expected
        .iter()
        .for_each(|text| assert!(output.contains(text), "{text}\n---\n{output}"));
    // A foreign key repeats a value that is checked elsewhere.
    assert!(!output.contains("app.items.owner"), "{output}");
    Ok(())
}
