use std::sync::OnceLock;
use std::time::{Duration, Instant};

use anyhow::Result;
use myctx_types::{EmbeddingModelKey, EmbeddingModelKeyError};
use reqwest::Client;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};

use crate::embeddings::vector::Embedding;
use crate::options::{BgeM3Host, EmbeddingBackend};

const DIMENSIONS: usize = 1024;
const MODEL: &str = "@cf/baai/bge-m3";
pub(super) const BATCH_SIZE: usize = 8;

/// Serde can quote the response, which may repeat the input. Keep the position only.
fn parse<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|e| {
        anyhow::anyhow!(
            "invalid embedding response ({:?} error at line {} column {})",
            e.classify(),
            e.line(),
            e.column()
        )
    })
}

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
    let reply: Reply = parse(bytes)?;
    let data = reply.result.data;
    anyhow::ensure!(
        reply.success && data.len() == expected,
        "incomplete embedding response"
    );
    anyhow::ensure!(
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
    let mut reply: IndexedReply = parse(bytes)?;
    anyhow::ensure!(
        reply.data.len() == expected,
        "incomplete embedding response"
    );
    reply.data.sort_unstable_by_key(|row| row.index);
    reply
        .data
        .into_iter()
        .enumerate()
        .map(|(n, row)| {
            anyhow::ensure!(
                n == row.index && row.embedding.as_slice().len() == dimensions,
                "invalid embedding index or dimensions"
            );
            Ok(row.embedding)
        })
        .collect()
}

/// Stable vector identity and shape shared by registration and inference.
pub fn model_identity(
    provider: &EmbeddingBackend,
) -> Result<(EmbeddingModelKey, i32), EmbeddingModelKeyError> {
    let dimensions = match provider {
        EmbeddingBackend::Cloudflare { .. } | EmbeddingBackend::BgeM3 { .. } => DIMENSIONS,
        EmbeddingBackend::OpenAiCompatible { dimensions, .. } => *dimensions,
    };
    Ok((provider.model_key()?, dimensions as i32))
}

/// Provider and model names for logs and command output.
pub(super) fn describe(backend: &EmbeddingBackend) -> (&'static str, &str) {
    match backend {
        EmbeddingBackend::Cloudflare { .. } => ("cloudflare", MODEL),
        EmbeddingBackend::BgeM3 { host, .. } => (host.name(), host.endpoint().1),
        EmbeddingBackend::OpenAiCompatible { model, .. } => ("compatible", model),
    }
}

pub struct ProviderCheck {
    pub provider: &'static str,
    pub model: String,
    pub query_duration: Duration,
    /// Whether the vectors match BGE-M3. None for any other model.
    pub same_model: Option<bool>,
}

/// Distances between the fixed texts below, measured with the published
/// BGE-M3 weights. The last one changes a lot if a host shortens long input.
const BGE_M3_DISTANCES: [f64; 3] = [0.1448, 0.6210, 0.2381];

fn matches_bge_m3(query: &Embedding, passages: &[Embedding]) -> bool {
    passages.len() == BGE_M3_DISTANCES.len()
        && passages
            .iter()
            .zip(BGE_M3_DISTANCES)
            .all(|(p, expected)| (query.distance(p) - expected).abs() < 0.01)
}

/// Encode fixed texts. Sends nothing from the database.
pub async fn check_provider(backend: &EmbeddingBackend) -> Result<ProviderCheck> {
    let answer = "Renewing a passport takes about six weeks.";
    let long = "7#4 ".repeat(350) + answer;
    let deadline = Duration::from_secs(15);
    let started = Instant::now();
    let query = backend
        .encode(&["How long does a passport renewal take?"], deadline)
        .await?;
    let query_duration = started.elapsed();
    let texts = [answer, "Oil the bicycle chain once a month.", &long];
    let passages = backend.encode(&texts, deadline).await?;
    let (provider, model) = describe(backend);
    let same_model = match backend {
        EmbeddingBackend::OpenAiCompatible { .. } => None,
        EmbeddingBackend::Cloudflare { .. } | EmbeddingBackend::BgeM3 { .. } => {
            Some(query.iter().all(|q| matches_bge_m3(q, &passages)))
        }
    };
    Ok(ProviderCheck {
        provider,
        model: model.into(),
        query_duration,
        same_model,
    })
}

/// Only use direct, stateless inference. Never log inputs, responses, or credentials.
pub(super) trait EmbeddingProvider: Sync {
    fn model_key(&self) -> Result<EmbeddingModelKey, EmbeddingModelKeyError>;
    async fn encode(&self, texts: &[&str], deadline: Duration) -> Result<Vec<Embedding>>;
}

impl EmbeddingProvider for EmbeddingBackend {
    fn model_key(&self) -> Result<EmbeddingModelKey, EmbeddingModelKeyError> {
        // Includes the passage layout version. Bump when the input changes.
        match self {
            // Hosts of the same model share its vectors.
            Self::Cloudflare { .. } | Self::BgeM3 { .. } => {
                EmbeddingModelKey::try_new("cloudflare/bge-m3/v1")
            }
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
                EmbeddingModelKey::try_new(format!(
                    "compatible/v1/{dimensions}/{}",
                    hex::encode(digest.finalize())
                ))
            }
        }
    }

    async fn encode(&self, texts: &[&str], deadline: Duration) -> Result<Vec<Embedding>> {
        let started = Instant::now();
        let result = send(self, texts, deadline).await;
        let (provider, model) = describe(self);
        tracing::debug!(
            target: "myctx::embeddings",
            provider,
            model,
            texts = texts.len(),
            bytes = texts.iter().map(|t| t.len()).sum::<usize>(),
            success = result.is_ok(),
            elapsed_us = started.elapsed().as_micros() as u64,
            "embedding request"
        );
        result
    }
}

fn compatible_body(model: &str, texts: &[&str]) -> serde_json::Value {
    serde_json::json!({"model":model,"input":texts,"encoding_format":"float"})
}

fn host_body(host: BgeM3Host, texts: &[&str]) -> serde_json::Value {
    let mut body = compatible_body(host.endpoint().1, texts);
    if host == BgeM3Host::OpenRouter {
        // By default it may pick a host that stores the text.
        body["provider"] = serde_json::json!({"data_collection":"deny"});
    }
    body
}

async fn send(
    backend: &EmbeddingBackend,
    texts: &[&str],
    deadline: Duration,
) -> Result<Vec<Embedding>> {
    static REMOTE: OnceLock<Client> = OnceLock::new();
    static LOCAL: OnceLock<Client> = OnceLock::new();
    let http = if backend.is_loopback() {
        &LOCAL
    } else {
        &REMOTE
    };
    anyhow::ensure!(
        !texts.is_empty() && texts.len() <= BATCH_SIZE,
        "invalid batch size"
    );
    let client = match http.get() {
        Some(client) => client.clone(),
        None => {
            let builder = Client::builder().redirect(reqwest::redirect::Policy::none());
            let client = if backend.is_loopback() {
                builder.no_proxy()
            } else {
                builder
            }
            .build()?;
            http.get_or_init(|| client).clone()
        }
    };
    let mut request = match backend {
        EmbeddingBackend::Cloudflare { account_id, .. } => client
            .post(format!(
                "https://api.cloudflare.com/client/v4/accounts/{}/ai/run/{MODEL}",
                account_id.as_ref().expose()
            ))
            .json(&serde_json::json!({"text":texts})),
        EmbeddingBackend::BgeM3 { host, .. } => client
            .post(host.endpoint().0)
            .json(&host_body(*host, texts)),
        EmbeddingBackend::OpenAiCompatible {
            endpoint, model, ..
        } => client
            .post(endpoint.clone())
            .json(&compatible_body(model, texts)),
    };
    if let Some(file) = backend.token_file().cloned() {
        let token = tokio::task::spawn_blocking(move || (file.read)(&file.path)).await??;
        request = request.bearer_auth(token.as_ref().expose());
    }
    // The URL can hold an account ID, and this error is logged.
    let mut response = request
        .timeout(deadline)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(reqwest::Error::without_url)?;
    anyhow::ensure!(response.status().is_success(), "embedding request failed");
    let mut bytes = Vec::new();
    while let Some(part) = response.chunk().await? {
        anyhow::ensure!(
            bytes.len() + part.len() <= 128 * 1024 * texts.len(),
            "oversized embedding response"
        );
        bytes.extend_from_slice(&part);
    }
    match backend {
        EmbeddingBackend::Cloudflare { .. } => decode(&bytes, texts.len()),
        EmbeddingBackend::BgeM3 { .. } => decode_compatible(&bytes, texts.len(), DIMENSIONS),
        EmbeddingBackend::OpenAiCompatible { dimensions, .. } => {
            decode_compatible(&bytes, texts.len(), *dimensions)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::options::{CloudflareAccountId, EmbeddingToken, EncoderPlace, TokenFile};

    static READS: AtomicUsize = AtomicUsize::new(0);

    fn token_file() -> TokenFile {
        fn read(path: &Path) -> Result<EmbeddingToken> {
            assert_eq!(path, Path::new("/token"));
            READS.fetch_add(1, Ordering::Relaxed);
            Ok(EmbeddingToken::new("DEMO-token".into()))
        }
        TokenFile {
            path: "/token".into(),
            read,
        }
    }

    #[tokio::test]
    async fn the_token_is_read_again_for_each_request() -> Result<()> {
        // Nothing listens there any more, so each request fails after it has read the token.
        let free = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
        let backend = EmbeddingBackend::OpenAiCompatible {
            endpoint: format!("http://{free}/v1").parse()?,
            place: EncoderPlace::Local,
            model: "green".into(),
            dimensions: 384,
            token_file: Some(token_file()),
        };
        for reads in 1..=2 {
            let sent = send(&backend, &["a"], Duration::from_secs(5)).await;
            assert!(sent.is_err());
            assert_eq!(READS.load(Ordering::Relaxed), reads);
        }
        Ok(())
    }

    const HOSTS: [BgeM3Host; 5] = [
        BgeM3Host::DeepInfra,
        BgeM3Host::Novita,
        BgeM3Host::OpenRouter,
        BgeM3Host::OvhCloud,
        BgeM3Host::SiliconFlow,
    ];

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
    fn hosts_of_one_model_share_its_stored_vectors() -> Result<()> {
        let cloudflare = EmbeddingBackend::Cloudflare {
            account_id: CloudflareAccountId::try_new("0".repeat(32).into())?,
            token_file: token_file(),
        };
        HOSTS.into_iter().for_each(|host| {
            let backend = EmbeddingBackend::BgeM3 {
                host,
                token_file: token_file(),
            };
            assert_eq!(model_identity(&backend), model_identity(&cloudflare));
        });
        Ok(())
    }

    #[test]
    fn openrouter_must_avoid_hosts_that_store_text() {
        HOSTS.into_iter().for_each(|host| {
            let body = host_body(host, &["a"]);
            assert_eq!(body["input"], serde_json::json!(["a"]));
            assert_eq!(
                body["provider"]["data_collection"] == "deny",
                host == BgeM3Host::OpenRouter
            );
        });
    }

    #[test]
    fn check_rejects_other_models_and_shortened_input() -> Result<()> {
        let at = |distance: f64| {
            let cos = 1.0 - distance;
            Embedding::try_from(vec![cos as f32, (1.0 - cos * cos).sqrt() as f32])
        };
        let query = at(0.0)?;
        [
            ([0.145, 0.62, 0.24], true),
            // The long passage cut at 512 tokens.
            ([0.145, 0.62, 0.628], false),
            // Averaged words instead of the first one.
            ([0.084, 0.422, 0.24], false),
        ]
        .into_iter()
        .try_for_each(|(distances, expected)| {
            let passages = distances
                .into_iter()
                .map(at)
                .collect::<Result<Vec<_>, _>>()?;
            assert_eq!(matches_bge_m3(&query, &passages), expected);
            assert!(!matches_bge_m3(&query, &passages[..2]));
            anyhow::Ok(())
        })
    }

    #[test]
    fn decoding_errors_do_not_repeat_the_response() {
        let error = decode_compatible(br#"{"data":"private words"}"#, 1, 2)
            .err()
            .map(|e| format!("{e:#}"));
        assert!(error.is_some_and(|e| e.contains("Data error") && !e.contains("private")));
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
