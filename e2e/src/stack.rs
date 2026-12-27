//! PostgreSQL, the sign-in service and the image to test, started with Docker Compose.

use std::process::Command;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result};

const PROJECT: &str = "myctx-e2e";
const SIGN_IN_SERVICE: &str = "http://localhost:8085/auth/v1/.well-known/openid-configuration";

/// How many tests use the services now. The first starts them and the last removes them.
static USERS: Mutex<usize> = Mutex::new(0);

pub struct Stack(());

impl Stack {
    pub async fn start() -> Result<Self> {
        let stack = Self::join()?;
        let ready = async {
            while !reqwest::get(SIGN_IN_SERVICE)
                .await
                .is_ok_and(|response| response.status().is_success())
            {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(60), ready)
            .await
            .context("the sign-in service did not start")?;
        Ok(stack)
    }

    fn join() -> Result<Self> {
        let mut users = USERS.lock().unwrap_or_else(PoisonError::into_inner);
        if *users == 0 {
            // An interrupted run can leave its data behind.
            remove()?;
            let up = ["up", "-d", "--build", "--wait", "--wait-timeout", "120"];
            let started = compose(&up);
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

fn remove() -> Result<()> {
    compose(&["down", "--volumes", "--remove-orphans"])
}

fn compose(args: &[&str]) -> Result<()> {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let status = Command::new("docker")
        .args(["compose", "--project-name", PROJECT])
        .args([
            "-f",
            "examples/integrations/rauthy-external-as/docker-compose.yml",
        ])
        .args(["-f", "e2e/compose.yaml"])
        .args(args)
        .current_dir(root)
        .status()
        .context("cannot run docker")?;
    anyhow::ensure!(status.success(), "docker compose {args:?} failed: {status}");
    Ok(())
}
