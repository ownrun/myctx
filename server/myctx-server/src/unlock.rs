//! Start in two steps: first wait for the key with the open part of the settings, then start as usual.

use std::io::Read as _;
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_config::{Config, Delivered, KeyUser, KeyWait};
use myctx_secret::SecretText;
use tokio::time::sleep;
use zeroize::Zeroizing;

const MAX_KEY_BYTES: usize = 64 * 1024;
const BETWEEN_LOOKS: Duration = Duration::from_secs(1);
const TO_TAKE_IT: Duration = Duration::from_secs(10);

/// The settings with all secrets. If they wait for a key, this returns when somebody has brought the right one.
pub(crate) async fn load_settings(user: KeyUser) -> Result<Config> {
    let Some(wait) = Config::key_wait()? else {
        return Config::load_from_env();
    };
    tracing::warn!(%user, "waiting for the key. `myctx unlock` brings it");
    let key = async {
        loop {
            match wait.take(user)? {
                Delivered::Key(key) => return anyhow::Ok(key),
                Delivered::Refused(error) => {
                    tracing::error!(error = format!("{error:#}"), "refused a key and deleted it");
                }
                Delivered::Nothing => {}
            }
            sleep(BETWEEN_LOOKS).await;
        }
    };
    let key = match user {
        KeyUser::Worker => key.await?,
        KeyUser::Server => {
            let listener = tokio::net::TcpListener::bind(wait.bind_addr)
                .await
                .with_context(|| format!("failed to bind TCP listener on {}", wait.bind_addr))?;
            tokio::select! {
                key = key => key?,
                served = axum::serve(listener, myctx_web_server::waiting_router()) => {
                    served?;
                    anyhow::bail!("the server stopped while it waited for the key");
                }
            }
        }
    };
    tracing::info!(%user, "took the key and deleted it");
    Config::load_with_key(key)
}

/// Bring the key from stdin to the program that waits for it, and say whether it took it.
pub async fn unlock(for_worker: bool) -> Result<()> {
    let user = if for_worker {
        KeyUser::Worker
    } else {
        KeyUser::Server
    };
    let mut key = Zeroizing::new(String::with_capacity(MAX_KEY_BYTES));
    std::io::stdin()
        .take(MAX_KEY_BYTES as u64)
        .read_to_string(&mut key)
        .context("cannot read the key")?;
    let key = SecretText::from(key.as_str());
    let wait = Config::key_wait()?
        .context("nothing waits for a key, because [secrets] in config.toml has no wait_for_key_in")?;
    wait.bring(user, &key)?;
    drop(key);
    if tokio::time::timeout(TO_TAKE_IT, until_taken(&wait, user))
        .await
        .is_ok_and(|taken| taken.is_ok())
        || !wait.withdraw(user)?
    {
        return Ok(());
    }
    anyhow::bail!("the {user} did not take the key, so it was deleted again. Does the {user} run, and does it wait?")
}

async fn until_taken(wait: &KeyWait, user: KeyUser) -> Result<()> {
    while wait.is_waiting_to_be_taken(user)? {
        sleep(Duration::from_millis(100)).await;
    }
    Ok(())
}
