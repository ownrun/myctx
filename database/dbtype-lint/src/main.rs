use std::io::IsTerminal as _;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use dbtype_lint::check;
use dbtype_lint::report::{Kind, Printer};

/// Check that SQL types and the Rust types of the same name accept the same values.
#[derive(Debug, Parser)]
#[command(version)]
struct Arguments {
    /// SQL files or folders with the tables and types as they are now, not with migrations.
    /// The output of `pg_dump --schema-only` works too.
    #[arg(long, required = true, num_args = 1..)]
    sql: Vec<PathBuf>,

    /// Rust crates, folders or files.
    #[arg(long, required = true, num_args = 1..)]
    rust: Vec<PathBuf>,

    /// Also print the pairs that match.
    #[arg(long)]
    verbose: bool,
}

fn main() -> anyhow::Result<ExitCode> {
    let arguments = Arguments::parse();
    let report = check(&arguments.sql, &arguments.rust)?;
    let printer = Printer::new(report.sources, std::io::stdout().is_terminal());
    if arguments.verbose {
        report
            .matches
            .iter()
            .for_each(|(name, ty)| println!("match: {name} and {ty}"));
    }
    report
        .findings
        .iter()
        .for_each(|finding| println!("{}", printer.print(finding)));
    let count = |kind: Kind| report.findings.iter().filter(|f| f.kind == kind).count();
    println!(
        "{} match, {} differ, {} missing, {} unnamed, {} not checked. {} rules over several columns are left out.",
        report.matches.len(),
        count(Kind::Differ),
        count(Kind::Missing),
        count(Kind::Unnamed),
        count(Kind::NotChecked),
        report.shared_checks,
    );
    Ok(if report.findings.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
