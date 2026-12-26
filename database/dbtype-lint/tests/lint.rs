use std::path::Path;
use std::process::Command;

fn run(fixture: &str, sql: &str) -> anyhow::Result<(bool, String)> {
    let folder = Path::new("tests/fixtures").join(fixture);
    let output = Command::new(env!("CARGO_BIN_EXE_dbtype-lint"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .arg("--sql")
        .arg(folder.join(sql))
        .arg("--rust")
        .arg(&folder)
        .arg("--verbose")
        .output()?;
    let text = String::from_utf8(output.stdout)?;
    Ok((output.status.success(), text))
}

const MATCHES: &str = "\
match: app.mood and Mood
match: app.order_code and OrderCode
match: app.role and Role
match: app.store_name and StoreName
match: app.title and Title
5 match, 0 differ, 0 missing, 0 unnamed, 0 not checked. 0 rules over several columns are left out.
";

#[test]
fn types_with_the_same_name_and_rule_match() -> anyhow::Result<()> {
    assert_eq!(run("match", "types.sql")?, (true, MATCHES.to_owned()));
    Ok(())
}

#[test]
fn the_output_of_pg_dump_can_be_read() -> anyhow::Result<()> {
    assert_eq!(run("match", "dump.sql")?, (true, MATCHES.to_owned()));
    Ok(())
}

#[test]
fn every_kind_of_miss_is_shown_with_its_place() -> anyhow::Result<()> {
    let (success, output) = run("miss", "types.sql")?;
    assert!(!success);
    let expected = [
        "differ: app.name and Name accept different values",
        "2 | pub struct Name(String);\n  |            ^^^^ the Rust type",
        "= longest text: SQL allows 64, Rust allows 63",
        "= characters: only SQL allows `-` (1 character)",
        "differ: app.color and Color accept different values",
        "= value: only SQL has `green`",
        "= value: only Rust has `blue`",
        "missing: the SQL type app.nickname has no Rust type",
        "^^^^^^^^^^^^ there is no Rust type Nickname",
        "unnamed: app.items.name needs a type of its own",
        "this column adds a rule to app.name",
        "unnamed: app.items.note needs a type of its own",
        "this column takes any text",
        "unnamed: app.items.code needs a type of its own",
        "this column has a rule of its own",
        "not checked: cannot read the rule of the SQL type app.lower",
        "not checked: cannot read the rule of the Rust type Changing",
        "cannot tell if this changes the text",
        "not checked: cannot read the rule of the Rust type Reader",
        "not checked: cannot read a change of a table",
        "0 match, 2 differ, 1 missing, 3 unnamed, 4 not checked.",
    ];
    expected
        .iter()
        .for_each(|text| assert!(output.contains(text), "{text}\n---\n{output}"));
    // A foreign key repeats a value that is checked elsewhere.
    assert!(!output.contains("app.items.owner"), "{output}");
    Ok(())
}
