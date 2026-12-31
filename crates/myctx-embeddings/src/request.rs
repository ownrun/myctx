//! How we ask a provider.

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use reqwest::redirect::Policy;
use reqwest::{Client, RequestBuilder};
use serde_json::{Value, json};

use crate::answer::{decode_cloudflare, decode_openai};
use crate::embedding::Embedding;
use crate::error::EmbeddingError;
use crate::provider::{BGE_M3_AT_CLOUDFLARE, BgeM3Provider, EmbeddingProvider};

/// The most texts of one request.
pub const BATCH_SIZE: usize = 8;

/// One client for all local providers and one for all others, so that connections are used again.
fn client(is_local: bool) -> Result<Client, reqwest::Error> {
    static REMOTE: OnceLock<Client> = OnceLock::new();
    static LOCAL: OnceLock<Client> = OnceLock::new();
    let (saved, builder) = if is_local {
        (&LOCAL, Client::builder().no_proxy())
    } else {
        (&REMOTE, Client::builder())
    };
    match saved.get() {
        Some(client) => Ok(client.clone()),
        None => {
            let client = builder.redirect(Policy::none()).build()?;
            Ok(saved.get_or_init(|| client).clone())
        }
    }
}

fn openai_body(model: &str, texts: &[&str]) -> Value {
    json!({"model": model, "input": texts, "encoding_format": "float"})
}

fn bge_m3_body(provider: BgeM3Provider, texts: &[&str]) -> Value {
    let mut body = openai_body(provider.endpoint().1, texts);
    if provider == BgeM3Provider::OpenRouter {
        // By default it may pass the text on to a company that stores it.
        body["provider"] = json!({"data_collection": "deny"});
    }
    body
}

impl EmbeddingProvider {
    /// One vector for each text, in the same order. A request takes at most [`BATCH_SIZE`] texts.
    pub async fn embed(
        &self,
        texts: &[&str],
        deadline: Duration,
    ) -> Result<Vec<Embedding>, EmbeddingError> {
        let started = Instant::now();
        let result = self.send(texts, deadline).await;
        tracing::debug!(
            target: "myctx::embeddings",
            provider = self.name(),
            model = self.model(),
            texts = texts.len(),
            bytes = texts.iter().map(|t| t.len()).sum::<usize>(),
            success = result.is_ok(),
            elapsed_us = started.elapsed().as_micros() as u64,
            "embedding request"
        );
        result
    }

    /// Still without the token.
    fn request(&self, client: &Client, texts: &[&str]) -> RequestBuilder {
        match self {
            Self::Cloudflare { account_id, .. } => client
                .post(format!(
                    "https://api.cloudflare.com/client/v4/accounts/{}/ai/run/{BGE_M3_AT_CLOUDFLARE}",
                    account_id.as_ref().expose()
                ))
                .json(&json!({"text": texts})),
            Self::BgeM3 { provider, .. } => client
                .post(provider.endpoint().0)
                .json(&bge_m3_body(*provider, texts)),
            Self::OpenAiCompatible {
                endpoint, model, ..
            } => client
                .post(endpoint.clone())
                .json(&openai_body(model, texts)),
        }
    }

    async fn send(
        &self,
        texts: &[&str],
        deadline: Duration,
    ) -> Result<Vec<Embedding>, EmbeddingError> {
        if !(1..=BATCH_SIZE).contains(&texts.len()) {
            return Err(EmbeddingError::BatchSize(texts.len()));
        }
        let mut request = self.request(&client(self.is_local())?, texts);
        if let Some(file) = self.token_file().cloned() {
            let token = tokio::task::spawn_blocking(move || (file.read)(&file.path))
                .await
                .map_err(anyhow::Error::from)
                .flatten()
                .map_err(EmbeddingError::Token)?;
            request = request.bearer_auth(token.as_ref().expose());
        }
        let failed = |error: reqwest::Error| {
            if error.is_timeout() {
                EmbeddingError::Timeout(deadline)
            } else {
                error.into()
            }
        };
        let mut response = request.timeout(deadline).send().await.map_err(failed)?;
        if !response.status().is_success() {
            return Err(EmbeddingError::Status(response.status()));
        }
        let mut bytes = Vec::new();
        while let Some(part) = response.chunk().await.map_err(failed)? {
            // 32 bytes for each number of the longest vector.
            if bytes.len() + part.len() > 128 * 1024 * texts.len() {
                return Err(EmbeddingError::Oversized);
            }
            bytes.extend_from_slice(&part);
        }
        match self {
            Self::Cloudflare { .. } => decode_cloudflare(&bytes, texts.len(), self.dimensions()),
            Self::BgeM3 { .. } | Self::OpenAiCompatible { .. } => {
                decode_openai(&bytes, texts.len(), self.dimensions())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use anyhow::Result;
    use rstest::rstest;

    use super::*;
    use crate::credentials::{CloudflareAccountId, EmbeddingToken, TokenFile};
    use crate::provider::ProviderPlace;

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
        let provider = EmbeddingProvider::OpenAiCompatible {
            endpoint: format!("http://{free}/v1").parse()?,
            place: ProviderPlace::Local,
            model: "green".into(),
            dimensions: 384,
            token_file: Some(token_file()),
        };
        for reads in 1..=2 {
            let sent = provider.embed(&["a"], Duration::from_secs(5)).await;
            assert!(sent.is_err());
            assert_eq!(READS.load(Ordering::Relaxed), reads);
        }
        Ok(())
    }

    /// The address and the body of a request that nobody sends.
    fn request(provider: &EmbeddingProvider) -> Result<(String, Value)> {
        let request = provider.request(&Client::new(), &["a", "b"]).build()?;
        let body = request.body().and_then(reqwest::Body::as_bytes);
        Ok((
            request.url().to_string(),
            serde_json::from_slice(body.unwrap_or_default())?,
        ))
    }

    // The saved vectors belong to exactly these requests. If one changes, the key of the model has to change too.
    #[test]
    fn a_provider_of_ones_own_gets_only_the_model_and_the_texts() -> Result<()> {
        let provider = EmbeddingProvider::OpenAiCompatible {
            endpoint: "https://embeddings.example.com/v1/embeddings".parse()?,
            place: ProviderPlace::Remote,
            model: "green".into(),
            dimensions: 384,
            token_file: None,
        };
        let (url, body) = request(&provider)?;
        assert_eq!(url, "https://embeddings.example.com/v1/embeddings");
        assert_eq!(
            body,
            json!({"model": "green", "input": ["a", "b"], "encoding_format": "float"})
        );
        Ok(())
    }

    #[test]
    fn cloudflare_gets_only_the_texts() -> Result<()> {
        let provider = EmbeddingProvider::Cloudflare {
            account_id: CloudflareAccountId::try_new("0".repeat(32).into())?,
            token_file: token_file(),
        };
        let (url, body) = request(&provider)?;
        assert_eq!(
            url,
            "https://api.cloudflare.com/client/v4/accounts/00000000000000000000000000000000/ai/run/@cf/baai/bge-m3"
        );
        assert_eq!(body, json!({"text": ["a", "b"]}));
        Ok(())
    }

    #[rstest]
    #[case(
        BgeM3Provider::DeepInfra,
        "https://api.deepinfra.com/v1/openai/embeddings",
        "BAAI/bge-m3"
    )]
    #[case(
        BgeM3Provider::Novita,
        "https://api.novita.ai/openai/v1/embeddings",
        "baai/bge-m3"
    )]
    #[case(
        BgeM3Provider::OpenRouter,
        "https://openrouter.ai/api/v1/embeddings",
        "baai/bge-m3"
    )]
    #[case(
        BgeM3Provider::OvhCloud,
        "https://oai.endpoints.kepler.ai.cloud.ovh.net/v1/embeddings",
        "bge-m3"
    )]
    #[case(
        BgeM3Provider::SiliconFlow,
        "https://api.siliconflow.com/v1/embeddings",
        "BAAI/bge-m3"
    )]
    fn each_provider_of_bge_m3_gets_its_own_request(
        #[case] provider: BgeM3Provider,
        #[case] endpoint: &str,
        #[case] model: &str,
    ) -> Result<()> {
        let (url, body) = request(&EmbeddingProvider::BgeM3 {
            provider,
            token_file: token_file(),
        })?;
        assert_eq!(url, endpoint);
        let mut expected = json!({"model": model, "input": ["a", "b"], "encoding_format": "float"});
        if provider == BgeM3Provider::OpenRouter {
            expected["provider"] = json!({"data_collection": "deny"});
        }
        assert_eq!(body, expected);
        Ok(())
    }
}
