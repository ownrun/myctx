//! What a provider gets and what comes back. The provider runs in the test, so no text leaves the machine.

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context as _, Result};
use axum::Router;
use axum::http::header::{AUTHORIZATION, LOCATION};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use myctx_embeddings::{
    BATCH_SIZE, Embedding, EmbeddingError, EmbeddingProvider, EmbeddingToken, ProviderPlace,
    TokenFile,
};
use rstest::rstest;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

/// Long enough for a busy machine.
const DEADLINE: Duration = Duration::from_secs(20);

struct Request {
    path: String,
    authorization: Option<String>,
    body: Value,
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
                    body,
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

#[rstest]
#[case(0, false)]
#[case(1, true)]
#[case(8, true)]
#[case(9, false)]
#[tokio::test]
async fn a_request_has_1_to_8_texts(#[case] texts: usize, #[case] sent: bool) -> Result<()> {
    assert_eq!(BATCH_SIZE, 8);
    let fake = Fake::start(good_answer).await?;
    let result = provider(&fake.endpoint)?
        .embed(&vec!["text"; texts], DEADLINE)
        .await;
    assert_eq!(fake.requests().len(), usize::from(sent));
    match result {
        Ok(vectors) => assert!(sent && vectors.len() == texts),
        Err(EmbeddingError::BatchSize(refused)) => assert!(!sent && refused == texts),
        Err(other) => return Err(other.into()),
    }
    Ok(())
}

#[tokio::test]
async fn nobody_follows_a_redirect() -> Result<()> {
    // With 307 a client sends the texts again, to the new address.
    let fake = Fake::start(|body| match body["model"].as_str() {
        Some("green") => (StatusCode::TEMPORARY_REDIRECT, [(LOCATION, "/other")]).into_response(),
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

/// The answers repeat the text. Each case has the start of the error, as it is in the log.
#[rstest]
#[case::good(
    "HTTP/1.1 200 OK\r\n\r\n{\"data\":[{\"index\":0,\"embedding\":[7,1]}],\"x\":\"private words\"}",
    None
)]
#[case::status(
    "HTTP/1.1 401 private words\r\ncontent-length: 13\r\n\r\nprivate words",
    Some("the embedding provider answered with HTTP status 401 Unauthorized")
)]
#[case::json(
    "HTTP/1.1 200 OK\r\ncontent-length: 24\r\n\r\n{\"data\":\"private words\"}",
    Some("invalid embedding response (Data error at line 1 column ")
)]
#[case::cut_off(
    "HTTP/1.1 200 OK\r\ncontent-length: 99\r\n\r\nprivate words",
    Some("error decoding response body: ")
)]
#[case::no_http("private words\r\n\r\n", Some("error sending request: "))]
#[case::no_answer("", Some("error sending request: "))]
#[tokio::test]
async fn errors_and_logs_keep_what_is_private(
    #[case] answer: &'static str,
    #[case] error: Option<&str>,
) -> Result<()> {
    let mut provider = provider(&raw(answer, true).await?)?;
    if let EmbeddingProvider::OpenAiCompatible { token_file, .. } = &mut provider {
        *token_file = Some(TokenFile {
            path: "/token".into(),
            read: |_| Ok(EmbeddingToken::new("DEMO-token".into())),
        });
    }
    let log = tempfile::NamedTempFile::new()?;
    let guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(log.reopen()?)
            .finish(),
    );
    let failed = provider.embed(&["private words"], DEADLINE).await.err();
    drop(guard);
    let debug = format!("{failed:?}");
    let shown = failed.map(|failed| format!("{:#}", anyhow::Error::from(failed)));
    match (&shown, error) {
        (None, None) => {}
        (Some(shown), Some(error)) => assert!(shown.starts_with(error), "{shown}"),
        _ => anyhow::bail!("{shown:?} instead of {error:?}"),
    }
    let log = std::fs::read_to_string(log.path())?;
    let line = log
        .lines()
        .find(|line| line.contains("myctx::embeddings"))
        .context("no line for the request")?;
    ["compatible", "green", "texts=1", "bytes=13", "elapsed_us="]
        .into_iter()
        .for_each(|part| assert!(line.contains(part), "{line}"));
    let all = [debug, shown.unwrap_or_default(), log].join("\n");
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
                "only_a_local_provider_is_asked_without_the_proxy",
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

#[tokio::test]
async fn a_check_sends_only_its_own_texts() -> Result<()> {
    let fake = Fake::start(good_answer).await?;
    let check = provider(&fake.endpoint)?.check().await?;
    // Nobody knows the right vectors of another model.
    assert_eq!(check.same_model, None);
    let bodies: Vec<_> = fake.requests().into_iter().map(|r| r.body).collect();
    let texts: Vec<_> = bodies.iter().map(|body| &body["input"]).collect();
    let answer = "Renewing a passport takes about six weeks.";
    assert_eq!(
        texts,
        [
            &json!(["How long does a passport renewal take?"]),
            &json!([
                answer,
                "Oil the bicycle chain once a month.",
                format!("{}{answer}", "7#4 ".repeat(350))
            ])
        ]
    );
    Ok(())
}
