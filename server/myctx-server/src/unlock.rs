//! Start in two steps: first wait for the key with the open part of the settings, then start as usual.

use std::io::Read as _;
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_config::{Config, KeyFolder, KeyUser};
use myctx_secret::SecretText;
use tokio::time::sleep;
use zeroize::Zeroizing;

const MAX_KEY_BYTES: usize = 64 * 1024;
const BETWEEN_LOOKS: Duration = Duration::from_secs(1);
const TO_ANSWER: Duration = Duration::from_secs(10);

/// The settings with all secrets. If they wait for a key, this returns when somebody has brought the right one.
pub(crate) async fn load_settings(user: KeyUser) -> Result<Config> {
    let Some(folder) = Config::key_folder()? else {
        return Config::load_from_env();
    };
    let config = match user {
        KeyUser::Worker => wait_for_key(&folder, user).await?,
        KeyUser::Server => {
            let bind_addr = Config::configured_bind_addr()?;
            let listener = tokio::net::TcpListener::bind(bind_addr)
                .await
                .with_context(|| format!("failed to bind TCP listener on {bind_addr}"))?;
            tokio::select! {
                config = wait_for_key(&folder, user) => config?,
                served = axum::serve(listener, myctx_web_server::waiting_router()) => {
                    served?;
                    anyhow::bail!("the server stopped while it waited for the key");
                }
            }
        }
    };
    tracing::info!(%user, "accepted the key and deleted it");
    Ok(config)
}

async fn wait_for_key(folder: &KeyFolder, user: KeyUser) -> Result<Config> {
    let _waiting = folder.start_waiting(user)?;
    tracing::warn!(%user, "waiting for the key. `myctx unlock` brings it");
    loop {
        // Reads the settings again, because somebody may have changed them in the meantime.
        match folder.take(user, Config::load_with_key)? {
            Some(Ok(config)) => return Ok(config),
            Some(Err(error)) => {
                tracing::error!(error = format!("{error:#}"), "refused a key and deleted it");
            }
            None => {}
        }
        sleep(BETWEEN_LOOKS).await;
    }
}

/// Bring the key from stdin to the server and the worker, if they wait for it, and say whether they accepted it. Without
/// a key, only say whether one of them waits. So a login over SSH needs no other command.
pub async fn unlock() -> Result<()> {
    let mut key = Zeroizing::new(String::with_capacity(MAX_KEY_BYTES));
    std::io::stdin()
        .take(MAX_KEY_BYTES as u64)
        .read_to_string(&mut key)
        .context("cannot read the key")?;
    let folder = Config::key_folder()?.context(
        "nothing waits for a key, because [secrets] in config.toml has no wait_for_key_in",
    )?;
    let mut waiting = Vec::new();
    for user in KeyUser::ALL {
        if folder.is_waiting(user)? {
            waiting.push(user);
        }
    }
    if key.trim().is_empty() {
        println!(
            "{}",
            if waiting.is_empty() {
                "not waiting"
            } else {
                "waiting"
            }
        );
        return Ok(());
    }
    anyhow::ensure!(!waiting.is_empty(), "nobody waits for a key");
    let key = SecretText::from(key.as_str());
    for user in waiting {
        folder.bring(user, &key)?;
        let answer = tokio::time::timeout(TO_ANSWER, answer(&folder, user)).await;
        // Also after an error, so that the key does not stay there.
        let untouched = folder.withdraw(user)?;
        answer
            .ok()
            .filter(|_| !untouched)
            .with_context(|| {
                format!("the {user} did not look at the key, so it was deleted again")
            })?
            .with_context(|| format!("the {user} refused the key"))?;
        println!("the {user} accepted the key");
    }
    Ok(())
}

async fn answer(folder: &KeyFolder, user: KeyUser) -> Result<()> {
    loop {
        if let Some(answer) = folder.answer(user)? {
            return answer;
        }
        sleep(Duration::from_millis(100)).await;
    }
}
