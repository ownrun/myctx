//! The containers in `compose.yaml`.

use std::process::Command;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result};

/// Where the server tells agents how to sign in. It fails until the server has reached Rauthy.
const SIGN_IN_DETAILS: &str = "http://localhost:18090/.well-known/oauth-protected-resource/mcp";

/// How many tests use the services now. The first starts them and the last removes them.
static USERS: Mutex<usize> = Mutex::new(0);

pub struct Stack(());

impl Stack {
    pub async fn start() -> Result<Self> {
        let stack = Self::join()?;
        wait_until_agents_can_sign_in().await?;
        Ok(stack)
    }

    /// Replace all containers and keep the data. No other test may use the services meanwhile.
    pub async fn restart(&self) -> Result<()> {
        compose(&["down"])?;
        up()?;
        wait_until_agents_can_sign_in().await
    }

    fn join() -> Result<Self> {
        let mut users = USERS.lock().unwrap_or_else(PoisonError::into_inner);
        if *users == 0 {
            // An interrupted run can leave its data behind.
            remove()?;
            let started = up();
            if started.is_err() {
                compose(&["logs", "--tail", "30"])?;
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

fn up() -> Result<()> {
    compose(&["up", "-d", "--wait", "--wait-timeout", "120"])
}

fn remove() -> Result<()> {
    compose(&["down", "--volumes", "--remove-orphans"])
}

fn compose(args: &[&str]) -> Result<()> {
    let status = Command::new("docker")
        .args(["compose", "-f", "compose.yaml"])
        .args(args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .status()
        .context("cannot run docker")?;
    anyhow::ensure!(status.success(), "docker compose {args:?} failed: {status}");
    Ok(())
}
