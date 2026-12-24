mod report;
mod runtime;
mod scenarios;

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use clap::Parser;
use sha2::{Digest, Sha256};

use crate::report::Samples;
use crate::runtime::{Cluster, WORKLOAD, output};
use crate::scenarios::{cases::MODES, corpus::BLOCK};

#[derive(Parser)]
struct Options {
    /// Git revision to run alongside this checkout.
    #[arg(long, conflicts_with = "history")]
    base: Option<String>,
    /// Previous scheduled run's history.json.
    #[arg(long)]
    history: Option<PathBuf>,
    /// Size of the generated corpus.
    #[arg(long, default_value = "representative", value_parser = ["representative", "growth", "stress"])]
    workload: String,
    /// Smoke test with two measured samples.
    #[arg(long)]
    quick: bool,
    #[arg(long, value_parser = ["docker", "podman"])]
    engine: Option<String>,
    #[arg(long, hide = true)]
    bench: bool,
}

fn main() -> Result<()> {
    if env::args().nth(1).as_deref() == Some("--worker") {
        return scenarios::main();
    }
    // Cargo also executes harness-free binaries under test --all-targets.
    if !env::args().any(|a| a == "--bench") {
        return Ok(());
    }
    let options = Options::parse();
    env::set_current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))?;
    let head = revision("HEAD")?;
    let base = options.base.as_deref().map(revision).transpose()?;
    let exe = env::current_exe()?;
    let profile = match exe
        .ancestors()
        .find(|p| p.ends_with("deps") || p.ends_with("build"))
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .and_then(|p| p.to_str())
    {
        Some("release") => "bench",
        Some("debug") => "dev",
        _ => anyhow::bail!("use the standard bench or dev profile"),
    };
    let export = tempfile::tempdir()?;
    let engine = options.engine.unwrap_or_else(|| {
        if Command::new("docker").arg("--version").output().is_ok() {
            "docker".into()
        } else {
            "podman".into()
        }
    });
    let image = include_str!("../../../../examples/compose.postgres.yaml")
        .lines()
        .find_map(|line| line.trim().strip_prefix("image: "))
        .context("missing PostgreSQL image")?;
    let image = format!("docker.io/{image}");
    let size = BLOCK
        * match options.workload.as_str() {
            "growth" => 10,
            "stress" => 50,
            _ => 1,
        };
    let key = fingerprint(profile, &image, options.quick, size)?;
    let mut samples = vec![Samples::new(); 1 + usize::from(base.is_some())];
    let mut revisions = Vec::new();
    report::each(&mut samples, 0, |side, _| {
        let bin = if side == 0 {
            exe.clone()
        } else {
            let rev = base.as_deref().context("missing base")?;
            runtime::build_base(export.path(), rev, profile).context("building comparison")?
        };
        revisions.push((
            Cluster::start(&engine, &image).context("starting database")?,
            bin,
        ));
        Ok(())
    })?;
    let stats = measure(&mut samples, &revisions, options.quick, size)?;
    let alerts = report::write(
        Path::new("target/search-results"),
        options.history.as_deref(),
        report::Metadata {
            fingerprint: &key,
            workload: &options.workload,
            stats,
            head: &head,
            base: base.as_deref(),
            profile,
            image: &image,
        },
        samples,
    )?;
    for message in alerts {
        println!("::warning::{message}");
    }
    Ok(())
}

fn revision(rev: &str) -> Result<String> {
    let mut git = Command::new("git");
    git.args(["rev-parse", "--verify", "--end-of-options"]);
    output(git.arg(format!("{rev}^{{commit}}")))
}

fn measure(
    results: &mut Vec<Samples>,
    revisions: &[(Cluster, PathBuf)],
    quick: bool,
    size: i32,
) -> Result<serde_json::Value> {
    let mut stats = serde_json::json!({});
    let (warmups, count) = if quick { (1, 2) } else { (3, 20) };
    for &(mode, cases) in MODES {
        let mut workers = Vec::new();
        report::each(results, 0, |side, _| {
            let (db, exe) = &revisions[side];
            let mut worker = db.worker(exe, mode, size).context("starting worker")?;
            let counts = worker
                .read::<serde_json::Value>()
                .with_context(|| format!("seeding {mode}"))?;
            if side == 0 {
                stats[mode] = counts;
            }
            workers.push(worker);
            Ok(())
        })?;
        for (index, command) in cases.iter().enumerate() {
            let client = format!("{:?}", command.0).to_ascii_lowercase();
            let case = format!("{size} / {client} {} / {mode}", command.1);
            println!("Measuring {case}");
            report::sample(results, &case, warmups, count, |side| {
                workers[side].request(index)
            })?;
        }
        let mut workers = workers.into_iter();
        report::each(results, 0, |_, _| {
            workers.next().context("missing worker")?.finish()
        })?;
    }
    Ok(stats)
}

fn fingerprint(profile: &str, image: &str, quick: bool, size: i32) -> Result<String> {
    let mut key = Sha256::new();
    for (_, source) in WORKLOAD {
        key.update(source);
    }
    for source in [
        include_str!("main.rs"),
        include_str!("runtime.rs"),
        include_str!("report.rs"),
        include_str!("../../../../.github/workflows/search-benchmarks.yml"),
        profile,
        image,
    ] {
        key.update(source);
    }
    key.update([u8::from(quick)]);
    key.update(size.to_le_bytes());
    key.update(output(Command::new("rustc").arg("-Vv"))?);
    let helpers = output(Command::new("git").args([
        "ls-files",
        "postgres/src",
        "server/myctx-test-support/src",
        "server/myctx-api-tests/src",
    ]))?;
    for path in helpers.lines() {
        key.update(std::fs::read(path)?);
    }
    Ok(STANDARD.encode(key.finalize()))
}
