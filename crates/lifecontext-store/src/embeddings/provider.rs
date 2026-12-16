use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use lifecontext_core::config::{EmbeddingsConfig, check_owner_only_file_mode};
use reqwest::Client;
use serde::Deserialize;

const MODEL: &str = "@cf/baai/bge-m3";
pub(super) const DIMENSIONS: usize = 1024;
pub(super) const BATCH_SIZE: usize = 8;

#[derive(Deserialize)]
struct Reply {
    success: bool,
    result: Vectors,
}

#[derive(Deserialize)]
struct Vectors {
    data: Vec<Vec<f32>>,
}

fn decode(bytes: &[u8], expected: usize) -> Result<Vec<Vec<f32>>> {
    let reply: Reply = serde_json::from_slice(bytes)?;
    let data = reply.result.data;
    ensure!(
        reply.success && data.len() == expected,
        "incomplete embedding response"
    );
    for vector in &data {
        ensure!(
            vector.len() == DIMENSIONS
                && vector.iter().all(|v| v.is_finite())
                && vector.iter().any(|v| *v != 0.0),
            "invalid embedding"
        );
    }
    Ok(data)
}

/// Only use direct, stateless inference. Never log inputs, responses, or credentials.
pub(super) async fn encode(
    cfg: &EmbeddingsConfig,
    texts: &[&str],
    deadline: Duration,
) -> Result<Vec<Vec<f32>>> {
    static HTTP: OnceLock<Client> = OnceLock::new();
    ensure!(
        !texts.is_empty() && texts.len() <= BATCH_SIZE,
        "invalid batch size"
    );
    let client = match HTTP.get() {
        Some(client) => client.clone(),
        None => {
            let client = Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()?;
            HTTP.get_or_init(|| client).clone()
        }
    };
    let token_path = cfg.token_file.clone();
    let token = tokio::task::spawn_blocking(move || -> Result<String> {
        check_owner_only_file_mode(&token_path, "Workers AI token")?;
        let metadata = std::fs::metadata(&token_path)?;
        ensure!(
            metadata.is_file() && metadata.len() <= 16384,
            "invalid token file"
        );
        Ok(std::fs::read_to_string(token_path)?)
    })
    .await??;
    ensure!(!token.trim().is_empty(), "empty Workers AI token");
    let url = format!(
        "https://api.cloudflare.com/client/v4/accounts/{}/ai/run/{MODEL}",
        cfg.account_id
    );
    let mut response = client
        .post(url)
        .bearer_auth(token.trim())
        .timeout(deadline)
        .json(&serde_json::json!({"text":texts}))
        .send()
        .await?
        .error_for_status()?;
    let mut bytes = Vec::new();
    while let Some(part) = response.chunk().await? {
        ensure!(
            bytes.len() + part.len() <= 64 * 1024 * texts.len(),
            "oversized embedding response"
        );
        bytes.extend_from_slice(&part);
    }
    decode(&bytes, texts.len()).context("invalid Workers AI response")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_batch_shape_and_values() -> Result<()> {
        for (vector, valid) in [
            (vec![1.0; DIMENSIONS], true),
            (vec![0.0; DIMENSIONS], false),
            (vec![1.0; 12], false),
        ] {
            let bytes = serde_json::to_vec(
                &serde_json::json!({"success":true, "result":{"data":[vector]}}),
            )?;
            assert_eq!(decode(&bytes, 1).is_ok(), valid);
            assert!(decode(&bytes, 2).is_err());
        }
        assert!(decode(br#"{"success":false}"#, 1).is_err());
        Ok(())
    }
}
