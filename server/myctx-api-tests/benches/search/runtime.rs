//! Keep each revision's migrations and cluster-wide roles isolated.
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use uuid::Uuid;

pub fn output(cmd: &mut Command) -> Result<String> {
    let out = cmd.stderr(Stdio::inherit()).output()?;
    ensure!(
        out.status.success(),
        "{:?} failed: {}",
        cmd.get_program(),
        out.status
    );
    Ok(String::from_utf8(out.stdout)?.trim().to_owned())
}

// Only copy the measured code. The baseline needs no dependencies on this
// revision's CLI, reporting code or lockfile.
pub const WORKLOAD: &[(&str, &str)] = &[
    ("scenarios.rs", include_str!("scenarios.rs")),
    ("corpus.rs", include_str!("corpus.rs")),
    ("fixture.sql", include_str!("fixture.sql")),
    ("stats.sql", include_str!("stats.sql")),
    ("vectors.sql", include_str!("vectors.sql")),
];

pub fn build_base(tree: &Path, revision: &str, profile: &str) -> Result<Option<PathBuf>> {
    let archive = tree.join("base.tar");
    output(
        Command::new("git")
            .args(["archive", revision, "-o"])
            .arg(&archive),
    )?;
    output(
        Command::new("tar")
            .args(["-xm", "-C"])
            .arg(tree)
            .arg("-f")
            .arg(&archive),
    )?;
    let package = tree.join("server/myctx-api-tests");
    let driver = package.join("comparison");
    fs::create_dir_all(&driver)?;
    for (name, source) in WORKLOAD {
        fs::write(driver.join(name), source)?;
    }
    let manifest = package.join("Cargo.toml");
    if !manifest.exists() {
        return Ok(None);
    }
    fs::OpenOptions::new().append(true).open(manifest)?.write_all(
        b"\n[[bench]]\nname = \"comparison\"\npath = \"comparison/scenarios.rs\"\nharness = false\n"
    )?;
    let build = Command::new(env!("CARGO"))
        .current_dir(tree)
        .args(["bench", "--locked", "--no-run", "--profile", profile])
        .args(["-p", "myctx-api-tests", "--bench", "comparison"])
        .args(["--message-format=json-render-diagnostics", "--target-dir"])
        .arg(std::env::current_dir()?.join("target/search-base"))
        .stderr(Stdio::inherit())
        .output()?;
    if !build.status.success() {
        return Ok(None);
    }
    for line in build.stdout.as_slice().lines() {
        let artifact: Value = serde_json::from_str(&line?)?;
        if artifact["target"]["name"] == "comparison"
            && let Some(path) = artifact["executable"].as_str()
        {
            return Ok(Some(path.into()));
        }
    }
    bail!("Cargo produced no baseline executable")
}

pub struct Cluster {
    engine: String,
    id: String,
    url: String,
}

impl Cluster {
    pub fn start(engine: &str, image: &str) -> Result<Self> {
        let password = Uuid::now_v7().simple().to_string();
        let id = output(
            Command::new(engine)
                .args([
                    "run",
                    "-d",
                    "--rm",
                    "-p",
                    "127.0.0.1::5432",
                    "-e",
                    "POSTGRES_PASSWORD",
                ])
                .args([
                    image,
                    "postgres",
                    "-c",
                    "shared_preload_libraries=pg_stat_statements",
                ])
                .env("POSTGRES_PASSWORD", &password),
        )?;
        let mut db = Self {
            engine: engine.to_owned(),
            id,
            url: String::new(),
        };
        let binding = output(Command::new(engine).args(["port", &db.id, "5432/tcp"]))?;
        let port: u16 = binding
            .rsplit_once(':')
            .context("missing port")?
            .1
            .parse()?;
        db.url = format!("postgresql://postgres:{password}@127.0.0.1:{port}/postgres");
        for _ in 0..60 {
            if Command::new(engine)
                .args([
                    "exec",
                    &db.id,
                    "pg_isready",
                    "-q",
                    "-h",
                    "127.0.0.1",
                    "-U",
                    "postgres",
                ])
                .status()?
                .success()
            {
                return Ok(db);
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        bail!("benchmark database failed to start")
    }

    pub fn worker(&self, executable: &Path, mode: &str) -> Result<Worker> {
        let mut child = Command::new(executable)
            .args(["--worker", mode])
            .env("MYCTX_TEST_ADMIN_URL", &self.url)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let reader = BufReader::new(child.stdout.take().context("worker stdout")?);
        Ok(Worker { child, reader })
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        if output(Command::new(&self.engine).args(["rm", "-f", "-v", &self.id])).is_err() {
            eprintln!("Failed to remove benchmark container {}", self.id);
        }
    }
}

pub struct Worker {
    child: Child,
    reader: BufReader<ChildStdout>,
}

impl Worker {
    pub fn request(&mut self, command: &str) -> Result<Value> {
        writeln!(
            self.child.stdin.as_mut().context("worker stdin")?,
            "{command}"
        )?;
        let mut reply = String::new();
        ensure!(
            self.reader.read_line(&mut reply)? > 0,
            "worker exited during {command}"
        );
        Ok(serde_json::from_str(&reply)?)
    }

    pub fn finish(mut self) -> Result<()> {
        self.child.stdin.take();
        ensure!(self.child.wait()?.success(), "worker cleanup failed");
        Ok(())
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if self.child.stdin.take().is_some() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
