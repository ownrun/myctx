mod report;
mod runtime;
mod scenarios;

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use clap::Parser;
use sha2::{Digest, Sha256};

use crate::report::Samples;
use crate::runtime::{Cluster, WORKLOAD, output};
use crate::scenarios::corpus::BLOCK;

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
    let head = output(Command::new("git").args(["rev-parse", "HEAD"]))?;
    let base = options
        .base
        .map(|rev| {
            output(Command::new("git").args([
                "rev-parse",
                "--verify",
                "--end-of-options",
                &format!("{rev}^{{commit}}"),
            ]))
        })
        .transpose()?;
    let exe = env::current_exe()?;
    let profile = profile(&exe)?;
    let export = tempfile::tempdir()?;
    let mut binaries = vec![exe];
    if let Some(rev) = &base {
        if let Some(executable) = runtime::build_base(export.path(), rev, profile)? {
            binaries.push(executable);
        } else {
            println!(
                "::warning::Base build failed with the current benchmark. Reporting head only."
            );
        }
    }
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
    let (samples, stats) = measure(&binaries, &engine, &image, options.quick, size)?;
    let alerts = report::write(
        Path::new("target/search-results"),
        options.history.as_deref(),
        report::Metadata {
            fingerprint: &key,
            workload: &options.workload,
            stats: &stats,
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

// Only compare standard Cargo profiles. Never infer optimization from debug assertions.
fn profile(exe: &Path) -> Result<&'static str> {
    let dir = exe
        .ancestors()
        .find(|p| p.ends_with("deps") || p.ends_with("build"))
        .and_then(Path::parent)
        .context("unknown Cargo output layout")?;
    if dir.ends_with("release") {
        Ok("bench")
    } else if dir.ends_with("debug") {
        Ok("dev")
    } else {
        bail!("use the standard bench or dev profile")
    }
}

fn measure(
    binaries: &[PathBuf],
    engine: &str,
    image: &str,
    quick: bool,
    size: i32,
) -> Result<(Vec<Samples>, serde_json::Value)> {
    let mut stats = serde_json::json!({});
    let clusters = binaries
        .iter()
        .map(|_| Cluster::start(engine, image))
        .collect::<Result<Vec<_>>>()?;
    let mut results = vec![Samples::new(); binaries.len()];
    let (warmups, count) = if quick { (1, 2) } else { (3, 20) };
    let modes: &[(&str, &[&str])] = &[
        (
            "off",
            &[
                "console repo review",
                "mcp repo review",
                "selected repo review",
                "console project",
                "mcp cobaltfinch",
                "selected cobaltfinch",
                "shared cobaltfinch",
                "console lunarledger",
                "shared lunarledger",
                "mcp moonquartz",
                "shared moonquartz",
                "console xylophonicvoid",
            ],
        ),
        (
            "fallback",
            &[
                "console nebula",
                "mcp nebula",
                "selected nebula",
                "mcp repo review",
                "mcp quasar",
            ],
        ),
        (
            "hybrid",
            &[
                "console repo review",
                "mcp repo review",
                "selected repo review",
                "shared repo review",
                "text repo review",
            ],
        ),
    ];
    for &(mode, cases) in modes {
        let mut workers = clusters
            .iter()
            .zip(binaries)
            .map(|(db, exe)| db.worker(exe, mode))
            .collect::<Result<Vec<_>>>()?;
        for worker in &mut workers {
            let counts = worker.request(&format!("seed {size}"))?;
            ensure!(counts["active"] == size, "fixture not loaded");
            ensure!(
                stats[mode].is_null() || stats[mode] == counts,
                "base and head fixture counts differ"
            );
            stats[mode] = counts;
        }
        println!("Loaded {mode} {}", stats[mode]);
        for &command in cases {
            let case = format!("{size} / {command} / {mode}");
            println!("Measuring {case}");
            report::sample(&mut results, &case, warmups, count, |side| {
                Ok(serde_json::from_value(workers[side].request(command)?)?)
            })?;
        }
        for worker in workers {
            worker.finish()?;
        }
    }
    Ok((results, stats))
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
