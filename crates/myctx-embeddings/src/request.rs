//! How we ask a provider.

use std::sync::OnceLock;
use std::time::Duration;

use myctx_types::is_loopback_url;
use reqwest::redirect::Policy;
use reqwest::{Client, RequestBuilder, StatusCode};
use serde_json::{Value, json};

use crate::credentials::EmbeddingToken;
use crate::embedding::Embedding;
use crate::error::EmbeddingError;
use crate::provider::{BGE_M3_AT_CLOUDFLARE, BgeM3Provider, EmbeddingProvider, MAX_DIMENSIONS};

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

impl EmbeddingProvider {
    fn is_local(&self) -> bool {
        matches!(self, Self::OpenAiCompatible { endpoint, .. } if is_loopback_url(endpoint.url()))
    }

    fn token(&self) -> Option<&EmbeddingToken> {
        match self {
            Self::Cloudflare { token, .. } | Self::BgeM3 { token, .. } => Some(token),
            Self::OpenAiCompatible { token, .. } => token.as_ref(),
        }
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
            Self::BgeM3 { provider, .. } => {
                let (address, model) = provider.address_and_model();
                let mut body = openai_body(model, texts);
                if *provider == BgeM3Provider::OpenRouter {
                    // By default it may pass the text on to a company that stores it.
                    body["provider"] = json!({"data_collection": "deny"});
                }
                client.post(address).json(&body)
            }
            Self::OpenAiCompatible {
                endpoint, model, ..
            } => client
                .post(endpoint.url().clone())
                .json(&openai_body(model.as_ref(), texts)),
        }
    }

    /// One vector for each text, in the same order. A request takes at most [`BATCH_SIZE`] texts. The caller cuts them,
    /// and nothing here checks it.
    pub async fn embed(
        &self,
        texts: &[&str],
        deadline: Duration,
    ) -> Result<Vec<Embedding>, EmbeddingError> {
        let mut request = self.request(&client(self.is_local())?, texts);
        if let Some(token) = self.token() {
            request = request.bearer_auth(token.as_ref().expose());
        }
        let mut response = request.timeout(deadline).send().await?;
        let status = response.status();
        if matches!(
            status,
            StatusCode::BAD_REQUEST
                | StatusCode::PAYLOAD_TOO_LARGE
                | StatusCode::UNPROCESSABLE_ENTITY
        ) {
            return Err(EmbeddingError::Refused(status));
        }
        if !status.is_success() {
            return Err(EmbeddingError::Failed(anyhow::anyhow!(
                "the embedding provider answered with HTTP status {status}"
            )));
        }
        let mut answer = Vec::new();
        while let Some(part) = response.chunk().await? {
            // 32 bytes for each number of the longest vector.
            if answer.len() + part.len() > 32 * MAX_DIMENSIONS * texts.len() {
                return Err(EmbeddingError::Failed(anyhow::anyhow!(
                    "oversized embedding response"
                )));
            }
            answer.extend_from_slice(&part);
        }
        self.read_answer(&answer, texts.len())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex, PoisonError};

    use anyhow::Result;
    use axum::Router;
    use axum::http::header::{AUTHORIZATION, LOCATION};
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::{IntoResponse, Response};
    use rstest::rstest;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;
    use crate::ModelName;
    use crate::provider::tests::{cloudflare, demo_token, own, own_with_token};

    /// Long enough for a busy machine.
    const DEADLINE: Duration = Duration::from_secs(20);

    /// The address and the body of a request that nobody sends.
    fn request(provider: &EmbeddingProvider) -> Result<(String, Value)> {
        let request = provider.request(&Client::new(), &["a", "b"]).build()?;
        let body = request.body().and_then(reqwest::Body::as_bytes);
        Ok((
            request.url().to_string(),
            serde_json::from_slice(body.unwrap_or_default())?,
        ))
    }

    // If the model gets other texts, or gives other vectors for them, its key has to change too. A new address or name of
    // the same model needs no new key.
    #[test]
    fn cloudflare_and_ones_own_provider_get_only_the_model_and_the_texts() -> Result<()> {
        assert_eq!(
            request(&cloudflare()?)?,
            (
                "https://api.cloudflare.com/client/v4/accounts/00000000000000000000000000000000/ai/run/@cf/baai/bge-m3".into(),
                json!({"text": ["a", "b"]})
            )
        );
        assert_eq!(
            request(&own("https://embeddings.example.com/v1")?)?,
            (
                "https://embeddings.example.com/v1".into(),
                json!({"model": "green", "input": ["a", "b"], "encoding_format": "float"})
            )
        );
        Ok(())
    }

    /// People write the names in their settings.
    #[rstest]
    #[case(
        "deepinfra",
        "https://api.deepinfra.com/v1/openai/embeddings",
        "BAAI/bge-m3"
    )]
    #[case("novita", "https://api.novita.ai/openai/v1/embeddings", "baai/bge-m3")]
    #[case("openrouter", "https://openrouter.ai/api/v1/embeddings", "baai/bge-m3")]
    #[case(
        "ovhcloud",
        "https://oai.endpoints.kepler.ai.cloud.ovh.net/v1/embeddings",
        "bge-m3"
    )]
    #[case(
        "siliconflow",
        "https://api.siliconflow.com/v1/embeddings",
        "BAAI/bge-m3"
    )]
    fn each_provider_of_bge_m3_gets_its_own_request(
        #[case] name: &str,
        #[case] url: &str,
        #[case] model: &str,
    ) -> Result<()> {
        let provider = EmbeddingProvider::BgeM3 {
            provider: name.parse()?,
            token: demo_token()?,
        };
        assert_eq!((provider.name(), provider.model()), (name, model));
        // The saved vectors stay valid if somebody changes to another provider.
        assert_eq!(provider.model_key(), cloudflare()?.model_key());
        assert_eq!(provider.dimensions(), cloudflare()?.dimensions());
        assert!(!provider.is_trusted_local());
        let mut body = json!({"model": model, "input": ["a", "b"], "encoding_format": "float"});
        if name == "openrouter" {
            body["provider"] = json!({"data_collection": "deny"});
        }
        assert_eq!(request(&provider)?, (url.into(), body));
        Ok(())
    }

    /// Runs in the test, so no text leaves the machine.
    struct Fake {
        url: String,
        /// The `Authorization` of each request.
        seen: Arc<Mutex<Vec<Option<String>>>>,
    }

    impl Fake {
        async fn start(answer: fn(&Value) -> Response) -> Result<Self> {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let url = format!("http://{}/v1", listener.local_addr()?);
            let seen = Arc::new(Mutex::new(Vec::new()));
            let requests = seen.clone();
            let app = Router::new().fallback(move |headers: HeaderMap, body: String| {
                let token = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok());
                requests
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(token.map(str::to_owned));
                std::future::ready(answer(&serde_json::from_str(&body).unwrap_or_default()))
            });
            tokio::spawn(axum::serve(listener, app).into_future());
            Ok(Self { url, seen })
        }

        fn seen(&self) -> Vec<Option<String>> {
            std::mem::take(&mut *self.seen.lock().unwrap_or_else(PoisonError::into_inner))
        }
    }

    fn vectors(body: &Value) -> Value {
        let texts = body["input"].as_array().map_or(0, Vec::len);
        let vectors = (0..texts).map(|index| json!({"index": index, "embedding": [1, 1]}));
        json!({"data": vectors.collect::<Vec<_>>()})
    }

    fn good_answer(body: &Value) -> Response {
        vectors(body).to_string().into_response()
    }

    #[tokio::test]
    async fn nobody_follows_a_redirect() -> Result<()> {
        // With 307 a client sends the texts again, to the new address.
        let fake = Fake::start(|_| {
            (StatusCode::TEMPORARY_REDIRECT, [(LOCATION, "/other")]).into_response()
        })
        .await?;
        assert!(own(&fake.url)?.embed(&["text"], DEADLINE).await.is_err());
        assert_eq!(fake.seen().len(), 1);
        Ok(())
    }

    #[rstest]
    #[case(1, 131_072, true)]
    #[case(1, 131_073, false)]
    #[case(2, 262_144, true)]
    #[tokio::test]
    async fn an_answer_has_a_limit_for_each_text(
        #[case] texts: usize,
        #[case] bytes: usize,
        #[case] fits: bool,
    ) -> Result<()> {
        // The name of the model says how many bytes the answer has.
        let fake = Fake::start(|body| {
            let bytes = body["model"].as_str().and_then(|model| model.parse().ok());
            let mut answer = vectors(body).to_string().into_bytes();
            answer.resize(bytes.unwrap_or(0), b' ');
            answer.into_response()
        })
        .await?;
        let mut provider = own(&fake.url)?;
        if let EmbeddingProvider::OpenAiCompatible { model, .. } = &mut provider {
            *model = ModelName::try_new(bytes.to_string())?;
        }
        let answer = provider.embed(&vec!["text"; texts], DEADLINE).await;
        let error = answer.err().map(|error| error.to_string());
        let expected = (!fits).then(|| "oversized embedding response".to_owned());
        assert_eq!(error, expected);
        Ok(())
    }

    #[tokio::test]
    async fn only_a_provider_with_a_token_gets_one() -> Result<()> {
        let fake = Fake::start(good_answer).await?;
        let provider = own(&fake.url)?;
        provider.embed(&["text"], DEADLINE).await?;
        assert_eq!(fake.seen(), [None]);
        let provider = own_with_token(&fake.url)?;
        provider.embed(&["text"], DEADLINE).await?;
        assert_eq!(fake.seen(), [Some("Bearer DEMO-token".to_owned())]);
        Ok(())
    }

    /// Another text has a chance only if this one was the reason.
    #[rstest]
    #[case(StatusCode::BAD_REQUEST, true)]
    #[case(StatusCode::PAYLOAD_TOO_LARGE, true)]
    #[case(StatusCode::UNPROCESSABLE_ENTITY, true)]
    #[case(StatusCode::UNAUTHORIZED, false)]
    #[case(StatusCode::NOT_FOUND, false)]
    #[case(StatusCode::TOO_MANY_REQUESTS, false)]
    #[case(StatusCode::INTERNAL_SERVER_ERROR, false)]
    #[tokio::test]
    async fn some_statuses_refuse_the_texts(
        #[case] status: StatusCode,
        #[case] refuses: bool,
    ) -> Result<()> {
        // The name of the model says which status the answer has.
        let fake = Fake::start(|body| {
            let status = body["model"].as_str().and_then(|model| model.parse().ok());
            status.unwrap_or(StatusCode::OK).into_response()
        })
        .await?;
        let mut provider = own(&fake.url)?;
        if let EmbeddingProvider::OpenAiCompatible { model, .. } = &mut provider {
            *model = ModelName::try_new(status.as_str())?;
        }
        let error = provider.embed(&["text"], DEADLINE).await.err();
        assert!(error.is_some());
        assert_eq!(matches!(error, Some(EmbeddingError::Refused(_))), refuses);
        Ok(())
    }

    /// Each case has the start of the error. After an answer that is not whole, the provider closes the connection, or
    /// keeps it open and says nothing more.
    #[rstest]
    #[case::status(
        "HTTP/1.1 401 boat 7341\r\ncontent-length: 9\r\n\r\nboat 7341",
        true,
        "the embedding provider answered with HTTP status 401 Unauthorized"
    )]
    #[case::refused(
        "HTTP/1.1 400 boat 7341\r\ncontent-length: 9\r\n\r\nboat 7341",
        true,
        "the embedding provider refused the texts with HTTP status 400 Bad Request"
    )]
    #[case::json(
        "HTTP/1.1 200 OK\r\ncontent-length: 20\r\n\r\n{\"data\":\"boat 7341\"}",
        true,
        "invalid embedding response (Data error at line 1 column "
    )]
    #[case::incomplete(
        "HTTP/1.1 200 OK\r\ncontent-length: 27\r\n\r\n{\"data\":[],\"x\":\"boat 7341\"}",
        true,
        "incomplete embedding response"
    )]
    #[case::cut_off(
        "HTTP/1.1 200 OK\r\ncontent-length: 99\r\n\r\nboat 7341",
        true,
        "error decoding response body: "
    )]
    #[case::no_http("boat 7341\r\n\r\n", true, "error sending request: ")]
    #[case::no_answer("", true, "error sending request: ")]
    #[case::late("", false, "the embedding provider did not answer in time")]
    #[case::late_end(
        "HTTP/1.1 200 OK\r\ncontent-length: 99\r\n\r\nboat 7341",
        false,
        "the embedding provider did not answer in time"
    )]
    #[tokio::test]
    async fn an_error_has_nothing_private(
        #[case] answer: &'static str,
        #[case] closes: bool,
        #[case] expected: &str,
    ) -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let provider = own_with_token(&format!("http://{}/secret-path", listener.local_addr()?))?;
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
        let deadline = if closes {
            DEADLINE
        } else {
            Duration::from_millis(200)
        };
        let error = provider.embed(&["boat 7341"], deadline).await.err();
        assert_eq!(matches!(error, Some(EmbeddingError::Timeout)), !closes);
        // It can have a backtrace with names of code, so the texts above must not look like one.
        let debug = format!("{error:?}");
        let shown = error.map_or_else(String::new, |e| format!("{:#}", anyhow::Error::from(e)));
        assert!(shown.starts_with(expected), "{shown}");
        ["boat", "DEMO", "secret-path"]
            .into_iter()
            .for_each(|secret| {
                assert!(!shown.contains(secret), "{shown}");
                assert!(!debug.contains(secret), "{debug}");
            });
        Ok(())
    }

    /// The proxy comes from the environment, so each case runs this test again in a process of its own.
    #[tokio::test]
    async fn only_a_local_provider_is_asked_without_the_proxy() -> Result<()> {
        const URL: &str = "MYCTX_TEST_URL";
        if let Ok(url) = std::env::var(URL) {
            let answer = own(&url)?.embed(&["text"], DEADLINE).await;
            assert_eq!(answer.is_ok(), url.starts_with("http:"));
            return Ok(());
        }
        let fake = Fake::start(good_answer).await?;
        let proxy = Fake::start(good_answer).await?;
        // This name never has an address.
        for url in [&*fake.url, "https://embeddings.invalid/v1"] {
            let output = tokio::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "request::tests::only_a_local_provider_is_asked_without_the_proxy",
                ])
                .env(URL, url)
                .envs(["http_proxy", "https_proxy", "HTTPS_PROXY"].map(|name| (name, &proxy.url)))
                .env_remove("no_proxy")
                .env_remove("NO_PROXY")
                .output()
                .await?;
            assert!(output.status.success(), "{output:?}");
            let is_local = url == fake.url;
            assert_eq!(fake.seen().len(), usize::from(is_local));
            assert_eq!(proxy.seen().is_empty(), is_local);
        }
        Ok(())
    }
}
