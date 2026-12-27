//! The containers in `compose.yaml`.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result};

/// Where the server tells agents how to sign in. It fails until the server has reached Rauthy.
const SIGN_IN_DETAILS: &str = "http://localhost:18090/.well-known/oauth-protected-resource/mcp";

/// How many tests use the services now. The first starts them and the last removes them.
static USERS: Mutex<usize> = Mutex::new(0);

/// Values for the variables of `compose.yaml`.
pub type Settings = BTreeMap<&'static str, String>;

pub struct Stack(());

impl Stack {
    pub async fn start() -> Result<Self> {
        let stack = Self::join(|| up(&Settings::new()))?;
        wait_until_agents_can_sign_in().await?;
        Ok(stack)
    }

    /// Nothing runs yet, and there is no data.
    pub fn empty() -> Result<Self> {
        Self::join(|| Ok(()))
    }

    /// Start everything that does not run yet. No other test may use the services.
    pub async fn start_all(&self, settings: &Settings) -> Result<()> {
        up(settings)?;
        wait_until_agents_can_sign_in().await
    }

    /// Replace all containers and keep the data. No other test may use the services meanwhile.
    pub async fn restart(&self) -> Result<()> {
        compose(&Settings::new(), &["down"], b"")?;
        self.start_all(&Settings::new()).await
    }

    /// Remove the containers and all data, as if the server were gone.
    pub fn lose(&self) -> Result<()> {
        remove()
    }

    fn join(start: impl FnOnce() -> Result<()>) -> Result<Self> {
        let mut users = USERS.lock().unwrap_or_else(PoisonError::into_inner);
        if *users == 0 {
            // An interrupted run can leave its data behind.
            remove()?;
            let started = start();
            if started.is_err() {
                remove()?;
            }
            started?;
        }
        *users += 1;
        Ok(Self(()))
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        let mut users = USERS.lock().unwrap_or_else(PoisonError::into_inner);
        *users -= 1;
        if *users == 0
            && let Err(error) = remove()
        {
            // Docker has already printed the reason.
            tracing::error!(%error, "cannot remove the test containers");
        }
    }
}

async fn wait_until_agents_can_sign_in() -> Result<()> {
    let ready = async {
        while !reqwest::get(SIGN_IN_DETAILS)
            .await
            .is_ok_and(|response| response.status().is_success())
        {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(90), ready)
        .await
        .context("agents cannot sign in")
}

fn up(settings: &Settings) -> Result<()> {
    let args = ["up", "-d", "--wait", "--wait-timeout", "120"];
    let started = compose(settings, &args, b"");
    if started.is_err() {
        let logs = compose(settings, &["logs", "--tail", "30"], b"")?;
        std::io::stderr().write_all(&logs)?;
    }
    started.map(drop)
}

fn remove() -> Result<()> {
    let args = ["down", "--volumes", "--remove-orphans"];
    compose(&Settings::new(), &args, b"").map(drop)
}

/// Run `docker compose` with this input. Returns its output.
pub fn compose(settings: &Settings, args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
    let args: Vec<_> = ["compose", "-f", "compose.yaml"]
        .iter()
        .chain(args)
        .copied()
        .collect();
    run(Command::new("docker").args(args).envs(settings), input)
}

/// Run a command in this directory with this input. Returns its output.
pub fn run(command: &mut Command, input: &[u8]) -> Result<Vec<u8>> {
    let mut child = command
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("cannot run docker")?;
    let mut stdin = child.stdin.take().context("no input")?;
    let output = std::thread::scope(|scope| {
        // A program that fails early closes its input. Its status says more than that error.
        scope.spawn(move || stdin.write_all(input).ok());
        child.wait_with_output()
    })?;
    let args: Vec<_> = command.get_args().collect();
    anyhow::ensure!(
        output.status.success(),
        "docker {args:?}: {}",
        output.status
    );
    Ok(output.stdout)
}
