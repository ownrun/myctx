use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use myctx_core::config::{EmbeddingBackend, check_owner_only_file_mode};
use reqwest::Client;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use super::vector::Embedding;

const DIMENSIONS: usize = 1024;
const MODEL: &str = "@cf/baai/bge-m3";
pub(super) const BATCH_SIZE: usize = 8;

#[derive(Deserialize)]
struct Reply {
    success: bool,
    result: Vectors,
}

#[derive(Deserialize)]
struct Vectors {
    data: Vec<Embedding>,
}

fn decode(bytes: &[u8], expected: usize) -> Result<Vec<Embedding>> {
    let reply: Reply = serde_json::from_slice(bytes)?;
    let data = reply.result.data;
    ensure!(
        reply.success && data.len() == expected,
        "incomplete embedding response"
    );
    ensure!(
        data.iter().all(|v| v.as_slice().len() == DIMENSIONS),
        "wrong Cloudflare vector size"
    );
    Ok(data)
}

#[derive(Deserialize)]
struct IndexedReply {
    data: Vec<IndexedEmbedding>,
}

#[derive(Deserialize)]
struct IndexedEmbedding {
    index: usize,
    embedding: Embedding,
}

fn decode_compatible(bytes: &[u8], expected: usize, dimensions: usize) -> Result<Vec<Embedding>> {
    let mut reply: IndexedReply =
        serde_json::from_slice(bytes).context("invalid embedding response")?;
    ensure!(
        reply.data.len() == expected,
        "incomplete embedding response"
    );
    reply.data.sort_unstable_by_key(|row| row.index);
    reply
        .data
        .into_iter()
        .enumerate()
        .map(|(n, row)| {
            ensure!(
                n == row.index && row.embedding.as_slice().len() == dimensions,
                "invalid embedding index or dimensions"
            );
            Ok(row.embedding)
        })
        .collect()
}

/// Stable vector identity and shape shared by registration and inference.
pub fn model_identity(provider: &EmbeddingBackend) -> (String, i32) {
    let dimensions = match provider {
        EmbeddingBackend::Cloudflare { .. } => DIMENSIONS,
        EmbeddingBackend::OpenAiCompatible { dimensions, .. } => *dimensions,
    };
    (provider.model_key(), dimensions as i32)
}

/// Only use direct, stateless inference. Never log inputs, responses, or credentials.
pub(super) trait EmbeddingProvider: Sync {
    fn model_key(&self) -> String;
    async fn encode(&self, texts: &[&str], deadline: Duration) -> Result<Vec<Embedding>>;
}

impl EmbeddingProvider for EmbeddingBackend {
    fn model_key(&self) -> String {
        // Includes the passage layout version. Bump when the input changes.
        match self {
            Self::Cloudflare { .. } => "cloudflare/bge-m3/v1".into(),
            Self::OpenAiCompatible {
                endpoint,
                model,
                dimensions,
                ..
            } => {
                let mut digest = Sha256::new();
                digest.update(endpoint.as_str());
                digest.update([0]);
                digest.update(model);
                format!(
                    "compatible/v1/{dimensions}/{}",
                    hex::encode(digest.finalize())
                )
            }
        }
    }

    async fn encode(&self, texts: &[&str], deadline: Duration) -> Result<Vec<Embedding>> {
        static REMOTE: OnceLock<Client> = OnceLock::new();
        static LOCAL: OnceLock<Client> = OnceLock::new();
        let http = if self.is_loopback() { &LOCAL } else { &REMOTE };
        ensure!(
            !texts.is_empty() && texts.len() <= BATCH_SIZE,
            "invalid batch size"
        );
        let client = match http.get() {
            Some(client) => client.clone(),
            None => {
                let builder = Client::builder().redirect(reqwest::redirect::Policy::none());
                let client = if self.is_loopback() {
                    builder.no_proxy()
                } else {
                    builder
                }
                .build()?;
                http.get_or_init(|| client).clone()
            }
        };
        let mut request = match self {
            Self::Cloudflare { account_id, .. } => client
                .post(format!(
                    "https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/run/{MODEL}"
                ))
                .json(&serde_json::json!({"text":texts})),
            Self::OpenAiCompatible {
                endpoint, model, ..
            } => client
                .post(endpoint.clone())
                .json(&serde_json::json!({"model":model,"input":texts,"encoding_format":"float"})),
        };
        if let Some(path) = self.token_file() {
            let path = path.to_owned();
            let token = tokio::task::spawn_blocking(move || -> Result<String> {
                check_owner_only_file_mode(&path, "embedding token")?;
                let metadata = std::fs::metadata(&path)?;
                ensure!(
                    metadata.is_file() && metadata.len() <= 16384,
                    "invalid token file"
                );
                Ok(std::fs::read_to_string(path)?)
            })
            .await??;
            ensure!(!token.trim().is_empty(), "empty embedding token");
            request = request.bearer_auth(token.trim());
        }
        // The URL can hold an account ID, and this error is logged.
        let mut response = request
            .timeout(deadline)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(reqwest::Error::without_url)?;
        ensure!(response.status().is_success(), "embedding request failed");
        let mut bytes = Vec::new();
        while let Some(part) = response.chunk().await? {
            ensure!(
                bytes.len() + part.len() <= 128 * 1024 * texts.len(),
                "oversized embedding response"
            );
            bytes.extend_from_slice(&part);
        }
        match self {
            Self::Cloudflare { .. } => {
                decode(&bytes, texts.len()).context("invalid Workers AI response")
            }
            Self::OpenAiCompatible { dimensions, .. } => {
                decode_compatible(&bytes, texts.len(), *dimensions)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compatible_batch_preserves_input_order_and_rejects_bad_indices() -> Result<()> {
        let data = br#"{"data":[{"index":1,"embedding":[1,2]},{"index":0,"embedding":[3,4]}]}"#;
        let batch = decode_compatible(data, 2, 2)?;
        assert_eq!(batch[0].as_slice(), &[3.0, 4.0]);
        assert!(decode_compatible(data, 1, 2).is_err());
        assert!(decode_compatible(data, 2, 3).is_err());
        let repeated = br#"{"data":[{"index":0,"embedding":[1,2]},{"index":0,"embedding":[3,4]}]}"#;
        assert!(decode_compatible(repeated, 2, 2).is_err());
        Ok(())
    }

    #[test]
    fn checks_batch_shape_and_values() -> Result<()> {
        [
            (vec![1.0; DIMENSIONS], true),
            (vec![0.0; DIMENSIONS], false),
            (vec![1.0; 12], false),
        ]
        .into_iter()
        .try_for_each(|(vector, valid)| {
            let bytes = serde_json::to_vec(
                &serde_json::json!({"success":true, "result":{"data":[vector]}}),
            )?;
            assert_eq!(decode(&bytes, 1).is_ok(), valid);
            assert!(decode(&bytes, 2).is_err());
            anyhow::Ok(())
        })?;
        assert!(decode(br#"{"success":false}"#, 1).is_err());
        Ok(())
    }
}
