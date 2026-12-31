//! How we ask a provider.

use std::sync::OnceLock;
use std::time::Duration;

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

    /// One vector for each text, in the same order. The caller cuts the texts, because a request takes at most
    /// [`BATCH_SIZE`] of them.
    pub async fn embed(
        &self,
        texts: &[&str],
        deadline: Duration,
    ) -> Result<Vec<Embedding>, EmbeddingError> {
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
    use std::sync::{Arc, Mutex, PoisonError};

    use anyhow::{Context as _, Result};
    use axum::Router;
    use axum::http::header::{AUTHORIZATION, LOCATION};
    use axum::http::{HeaderMap, StatusCode, Uri};
    use axum::response::{IntoResponse, Response};
    use rstest::rstest;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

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

    /// Long enough for a busy machine.
    const DEADLINE: Duration = Duration::from_secs(20);

    struct Request {
        path: String,
        authorization: Option<String>,
    }

    struct Fake {
        endpoint: String,
        requests: Arc<Mutex<Vec<Request>>>,
    }

    impl Fake {
        /// Answers each request with what `answer` makes of its body.
        async fn start(answer: fn(&Value) -> Response) -> Result<Self> {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let endpoint = format!("http://{}/embeddings", listener.local_addr()?);
            let requests = Arc::new(Mutex::new(Vec::new()));
            let seen = requests.clone();
            let app = Router::new().fallback(move |uri: Uri, headers: HeaderMap, body: String| {
                let body = serde_json::from_str(&body).unwrap_or_default();
                let answer = answer(&body);
                seen.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(Request {
                        path: uri.path().to_owned(),
                        authorization: headers
                            .get(AUTHORIZATION)
                            .and_then(|value| value.to_str().ok())
                            .map(str::to_owned),
                    });
                std::future::ready(answer)
            });
            tokio::spawn(axum::serve(listener, app).into_future());
            Ok(Self { endpoint, requests })
        }

        fn requests(&self) -> Vec<Request> {
            std::mem::take(&mut *self.requests.lock().unwrap_or_else(PoisonError::into_inner))
        }
    }

    fn provider(endpoint: &str) -> Result<EmbeddingProvider> {
        Ok(EmbeddingProvider::OpenAiCompatible {
            endpoint: endpoint.parse()?,
            place: ProviderPlace::Local,
            model: "green".into(),
            dimensions: 2,
            token_file: None,
        })
    }

    /// The first number of each vector is the place of its text. They come in the wrong order.
    fn vectors(body: &Value) -> Value {
        let texts = body["input"].as_array().map_or(0, Vec::len);
        let data: Vec<_> = (0..texts)
            .rev()
            .map(|index| json!({"index": index, "embedding": [index, 1]}))
            .collect();
        json!({ "data": data })
    }

    fn good_answer(body: &Value) -> Response {
        vectors(body).to_string().into_response()
    }

    #[tokio::test]
    async fn each_text_gets_its_vector() -> Result<()> {
        let fake = Fake::start(good_answer).await?;
        let vectors = provider(&fake.endpoint)?
            .embed(&["first", "second"], DEADLINE)
            .await?;
        let vectors: Vec<_> = vectors.iter().map(Embedding::as_slice).collect();
        assert_eq!(vectors, [[0.0, 1.0], [1.0, 1.0]]);
        let requests = fake.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].path, "/embeddings");
        assert_eq!(requests[0].authorization, None);
        Ok(())
    }

    #[tokio::test]
    async fn nobody_follows_a_redirect() -> Result<()> {
        // With 307 a client sends the texts again, to the new address.
        let fake = Fake::start(|body| match body["model"].as_str() {
            Some("green") => {
                (StatusCode::TEMPORARY_REDIRECT, [(LOCATION, "/other")]).into_response()
            }
            _ => good_answer(body),
        })
        .await?;
        let result = provider(&fake.endpoint)?.embed(&["text"], DEADLINE).await;
        assert!(matches!(
            result,
            Err(EmbeddingError::Status(StatusCode::TEMPORARY_REDIRECT))
        ));
        let paths: Vec<_> = fake.requests().into_iter().map(|r| r.path).collect();
        assert_eq!(paths, ["/embeddings"]);
        Ok(())
    }

    /// The model of the request says how many bytes the answer has.
    #[rstest]
    #[case::one_text(1, 131_072, true)]
    #[case::one_byte_more(1, 131_073, false)]
    #[case::two_texts(2, 262_144, true)]
    #[case::two_texts_and_one_byte(2, 262_145, false)]
    #[tokio::test]
    async fn an_answer_has_a_limit_for_each_text(
        #[case] texts: usize,
        #[case] bytes: usize,
        #[case] fits: bool,
    ) -> Result<()> {
        let fake = Fake::start(|body| {
            let bytes = body["model"].as_str().and_then(|model| model.parse().ok());
            let mut answer = vectors(body).to_string().into_bytes();
            answer.resize(bytes.unwrap_or(0), b' ');
            answer.into_response()
        })
        .await?;
        let mut provider = provider(&fake.endpoint)?;
        if let EmbeddingProvider::OpenAiCompatible { model, .. } = &mut provider {
            *model = bytes.to_string();
        }
        match provider.embed(&vec!["text"; texts], DEADLINE).await {
            Ok(vectors) => assert!(fits && vectors.len() == texts),
            Err(EmbeddingError::Oversized) => assert!(!fits),
            Err(other) => return Err(other.into()),
        }
        Ok(())
    }

    fn read_token(path: &Path) -> Result<EmbeddingToken> {
        let token = std::fs::read_to_string(path).context("no token")?;
        Ok(EmbeddingToken::new(token.into()))
    }

    #[tokio::test]
    async fn a_new_token_works_without_a_restart() -> Result<()> {
        let fake = Fake::start(good_answer).await?;
        let file = tempfile::NamedTempFile::new()?;
        let mut provider = provider(&fake.endpoint)?;
        if let EmbeddingProvider::OpenAiCompatible { token_file, .. } = &mut provider {
            *token_file = Some(TokenFile {
                path: file.path().to_owned(),
                read: read_token,
            });
        }
        for token in ["DEMO-old", "DEMO-new"] {
            std::fs::write(file.path(), token)?;
            provider.embed(&["text"], DEADLINE).await?;
            let sent = fake.requests().pop().and_then(|r| r.authorization);
            assert_eq!(sent, Some(format!("Bearer {token}")));
        }
        // Without a token nothing is sent.
        std::fs::remove_file(file.path())?;
        let result = provider.embed(&["text"], DEADLINE).await;
        assert!(matches!(result, Err(EmbeddingError::Token(_))));
        assert!(fake.requests().is_empty());
        Ok(())
    }

    /// Takes one connection, reads the request and writes these bytes. Then it closes the connection, or keeps it open and
    /// says nothing more.
    async fn raw(answer: &'static str, closes: bool) -> Result<String> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}/secret-path", listener.local_addr()?);
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            // The request ends with the only `}` of its body.
            while stream.read_u8().await? != b'}' {}
            stream.write_all(answer.as_bytes()).await?;
            if !closes {
                std::future::pending::<()>().await;
            }
            anyhow::Ok(())
        });
        Ok(endpoint)
    }

    #[rstest]
    #[case::nothing("")]
    #[case::half_an_answer("HTTP/1.1 200 OK\r\ncontent-length: 99\r\n\r\n{")]
    #[tokio::test]
    async fn an_answer_can_be_too_late(#[case] start: &'static str) -> Result<()> {
        let limit = Duration::from_millis(200);
        let provider = provider(&raw(start, false).await?)?;
        let result = tokio::time::timeout(DEADLINE, provider.embed(&["text"], limit)).await?;
        assert!(matches!(result, Err(EmbeddingError::Timeout(after)) if after == limit));
        Ok(())
    }

    /// The answers repeat the text. Each case has the start of the error, as a log shows it.
    #[rstest]
    #[case::status(
        "HTTP/1.1 401 private words\r\ncontent-length: 13\r\n\r\nprivate words",
        "the embedding provider answered with HTTP status 401 Unauthorized"
    )]
    #[case::json(
        "HTTP/1.1 200 OK\r\ncontent-length: 24\r\n\r\n{\"data\":\"private words\"}",
        "invalid embedding response (Data error at line 1 column "
    )]
    #[case::cut_off(
        "HTTP/1.1 200 OK\r\ncontent-length: 99\r\n\r\nprivate words",
        "error decoding response body: "
    )]
    #[case::no_http("private words\r\n\r\n", "error sending request: ")]
    #[case::no_answer("", "error sending request: ")]
    #[tokio::test]
    async fn errors_keep_what_is_private(
        #[case] answer: &'static str,
        #[case] error: &str,
    ) -> Result<()> {
        let mut provider = provider(&raw(answer, true).await?)?;
        if let EmbeddingProvider::OpenAiCompatible { token_file, .. } = &mut provider {
            *token_file = Some(TokenFile {
                path: "/token".into(),
                read: |_| Ok(EmbeddingToken::new("DEMO-token".into())),
            });
        }
        let failed = provider.embed(&["private words"], DEADLINE).await.err();
        let debug = format!("{failed:?}");
        let shown = failed.map(|failed| format!("{:#}", anyhow::Error::from(failed)));
        let shown = shown.context("no error")?;
        assert!(shown.starts_with(error), "{shown}");
        let all = [debug, shown].join("\n");
        ["private", "words", "DEMO", "secret-path"]
            .into_iter()
            .for_each(|secret| assert!(!all.contains(secret), "{all}"));
        Ok(())
    }

    /// The proxy comes from the environment, so each case runs this test again in a process of its own.
    #[tokio::test]
    async fn only_a_local_provider_is_asked_without_the_proxy() -> Result<()> {
        const ENDPOINT: &str = "MYCTX_TEST_ENDPOINT";
        const IS_LOCAL: &str = "MYCTX_TEST_IS_LOCAL";
        if let Ok(endpoint) = std::env::var(ENDPOINT) {
            let mut provider = provider(&endpoint)?;
            if let EmbeddingProvider::OpenAiCompatible { place, .. } = &mut provider
                && std::env::var_os(IS_LOCAL).is_none()
            {
                *place = ProviderPlace::Remote;
            }
            provider.embed(&["text"], DEADLINE).await?;
            return Ok(());
        }
        for is_local in [true, false] {
            let fake = Fake::start(good_answer).await?;
            let proxy = Fake::start(good_answer).await?;
            let mut again = tokio::process::Command::new(std::env::current_exe()?);
            again
                .args([
                    "--exact",
                    "request::tests::only_a_local_provider_is_asked_without_the_proxy",
                ])
                .env(ENDPOINT, &fake.endpoint)
                .env("http_proxy", &proxy.endpoint)
                .env("HTTP_PROXY", &proxy.endpoint)
                .env_remove("no_proxy")
                .env_remove("NO_PROXY");
            if is_local {
                again.env(IS_LOCAL, "1");
            }
            let output = again.output().await?;
            assert!(output.status.success(), "{output:?}");
            assert_eq!(
                (fake.requests().len(), proxy.requests().len()),
                if is_local { (1, 0) } else { (0, 1) }
            );
        }
        Ok(())
    }
}
