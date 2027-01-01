use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use jiff::Timestamp;
use jsonwebtoken::jwk::PublicKeyUse;
use jsonwebtoken::{Header, encode};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::time::timeout;

use super::*;
use crate::options::{IntrospectionOptions, IntrospectionSecret};
use crate::request::MAX_RESPONSE_BYTES;
use crate::test_support::{es256_jwk, es256_key, options};

/// A status, perhaps with more headers, and a body.
type Answer = (&'static str, String);

fn not_found() -> Answer {
    ("404 Not Found", String::new())
}

/// Answers each request by its method and path, such as `GET /certs`.
fn serve<F>(listener: TcpListener, answer: impl Fn(String) -> F + Send + Sync + 'static)
where
    F: Future<Output = Answer> + Send + 'static,
{
    let answer = Arc::new(answer);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let answer = answer.clone();
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                let mut request = String::new();
                stream.read_line(&mut request).await?;
                // The headers end with an empty line.
                let mut headers = String::new();
                while stream.read_line(&mut headers).await? > 2 {}
                let request = request.trim_end().trim_end_matches(" HTTP/1.1");
                let (head, body) = answer(request.to_owned()).await;
                let length = body.len();
                let response = format!(
                    "HTTP/1.1 {head}\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n{body}"
                );
                stream.write_all(response.as_bytes()).await?;
                stream.flush().await
            });
        }
    });
}

fn discovery(issuer: &str) -> String {
    serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oidc/authorize"),
        "token_endpoint": format!("{issuer}/oidc/token"),
        "jwks_uri": format!("{issuer}/oidc/certs"),
    })
    .to_string()
}

fn signed(kid: &str, claims: &serde_json::Value) -> Result<String> {
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(kid.to_owned());
    Ok(encode(&header, claims, &es256_key()?)?)
}

/// As if the provider had been asked this much earlier.
async fn age_refreshes(provider: &Provider, by: StdDuration) {
    let earlier = |at: Option<Instant>| at.and_then(|at| at.checked_sub(by));
    let mut discovery = provider.discovery.write().await;
    discovery.last_refresh_attempt = earlier(discovery.last_refresh_attempt);
    let mut jwks = provider.jwks.write().await;
    jwks.last_refresh_attempt = earlier(jwks.last_refresh_attempt);
}

#[tokio::test]
async fn discovery_follows_no_redirect_and_reads_no_big_answer() -> Result<()> {
    // The command `doctor` and the running server have a client each.
    let errors = async |head: &'static str, body: String| {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let issuer = format!("http://{}", listener.local_addr()?);
        serve(listener, move |request| {
            let body = body.clone();
            async move {
                match request.as_str() {
                    "GET /.well-known/openid-configuration" => (head, body),
                    _ => not_found(),
                }
            }
        });
        let probe = probe(&options(&issuer)?).await;
        let running = Provider::new(options(&issuer)?)?.discover().await;
        anyhow::Ok([
            probe.err().context("the probe accepted it")?.to_string(),
            running.err().context("the server accepted it")?.to_string(),
        ])
    };
    let redirect = "307 Temporary Redirect\r\nlocation: http://169.254.169.254/latest/meta-data";
    let refused = errors(redirect, String::new()).await?;
    assert!(
        refused.iter().all(|err| err.contains("redirect")),
        "{refused:?}"
    );
    let refused = errors("200 OK", " ".repeat(MAX_RESPONSE_BYTES + 1)).await?;
    assert!(
        refused.iter().all(|err| err.contains("byte limit")),
        "{refused:?}"
    );
    Ok(())
}

#[tokio::test]
async fn slow_refresh_for_an_unknown_key_does_not_block_known_keys() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let issuer = format!("http://{}/auth/v1", listener.local_addr()?);
    let cached = es256_jwk("cached", PublicKeyUse::Signature)?;
    let added = es256_jwk("added", PublicKeyUse::Signature)?;
    let first = serde_json::json!({ "keys": [cached] }).to_string();
    let refreshed = serde_json::json!({ "keys": [cached, added] }).to_string();
    let calls = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    serve(listener, {
        let issuer = issuer.clone();
        let (calls, started, release) = (calls.clone(), started.clone(), release.clone());
        move |request| {
            let discovery = discovery(&issuer);
            let (first, refreshed) = (first.clone(), refreshed.clone());
            let (calls, started, release) = (calls.clone(), started.clone(), release.clone());
            async move {
                match request.as_str() {
                    "GET /auth/v1/.well-known/openid-configuration" => ("200 OK", discovery),
                    "GET /auth/v1/oidc/certs" => {
                        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                            return ("200 OK", first);
                        }
                        started.notify_one();
                        release.notified().await;
                        ("200 OK", refreshed)
                    }
                    _ => not_found(),
                }
            }
        }
    });
    let provider = Provider::new(options(&issuer)?)?;
    let now = Timestamp::now().as_second();
    let claims = serde_json::json!({
        "iss": issuer, "sub": "sub-alice", "aud": "http://localhost:8090/mcp",
        "exp": now + 300, "iat": now
    });
    let verify = async |kid: &str| {
        let token = signed(kid, &claims)?;
        match provider
            .verify_access_token(&token, "http://localhost:8090/mcp")
            .await
        {
            Ok(_) => Ok(true),
            Err(VerifyError::Invalid(_)) => Ok(false),
            Err(err) => Err(anyhow::Error::from(err)),
        }
    };

    assert!(verify("cached").await?);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // A minute later, an unknown key makes the server ask again.
    age_refreshes(&provider, StdDuration::from_secs(60)).await;

    let mut unknown = std::pin::pin!(verify("unknown"));
    let read_known = async {
        timeout(StdDuration::from_secs(5), started.notified())
            .await
            .context("the refresh did not start")?;
        for _ in 0..5 {
            let found = timeout(StdDuration::from_millis(500), verify("cached"))
                .await
                .context("a known key waited for the refresh")??;
            assert!(found);
        }
        anyhow::Ok(())
    };
    tokio::select! {
        _ = &mut unknown => anyhow::bail!("the refresh did not wait for the provider"),
        known = read_known => known?,
    }

    release.notify_one();
    let found = timeout(StdDuration::from_secs(5), unknown)
        .await
        .context("the refresh did not end")??;
    assert!(!found);
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // The new keys are in use, and another unknown key has to wait.
    assert!(verify("added").await?);
    assert!(!verify("unknown").await?);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    Ok(())
}

#[tokio::test]
async fn sign_in_works_soon_after_a_late_start_of_the_provider() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let issuer = format!("http://{}/auth/v1", listener.local_addr()?);
    let calls = Arc::new(AtomicUsize::new(0));
    serve(listener, {
        let (issuer, calls) = (issuer.clone(), calls.clone());
        move |request| {
            let (discovery, calls) = (discovery(&issuer), calls.clone());
            async move {
                if request != "GET /auth/v1/.well-known/openid-configuration" {
                    return not_found();
                }
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    return ("502 Bad Gateway", String::new());
                }
                ("200 OK", discovery)
            }
        }
    });
    let provider = Provider::new(options(&issuer)?)?;

    assert!(provider.discover().await.is_err());
    // Requests that anyone can send must not reach the provider each time.
    assert!(provider.discover().await.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    age_refreshes(&provider, StdDuration::from_secs(5)).await;
    assert_eq!(provider.discover().await?.issuer, issuer);
    Ok(())
}

#[tokio::test]
async fn a_provider_without_an_answer_makes_no_token_wrong() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let issuer = format!("http://{}", listener.local_addr()?);
    let token = signed("key", &serde_json::json!({}))?;
    let provider = Provider::new(options(&issuer)?)?;
    serve(listener, {
        let issuer = issuer.clone();
        move |request| {
            let discovery = discovery(&issuer);
            async move {
                match request.as_str() {
                    "GET /.well-known/openid-configuration" => ("200 OK", discovery),
                    _ => ("502 Bad Gateway", String::new()),
                }
            }
        }
    });
    assert!(matches!(
        provider.verify_access_token(&token, "any").await,
        Err(VerifyError::Unavailable(_))
    ));

    let nobody = Provider::new(options("http://127.0.0.1:1")?)?;
    assert!(matches!(
        nobody.verify_access_token(&token, "any").await,
        Err(VerifyError::Unavailable(_))
    ));
    assert!(matches!(
        nobody.verify_access_token("no token", "any").await,
        Err(VerifyError::Invalid(_))
    ));
    Ok(())
}

#[tokio::test]
async fn an_unknown_key_is_not_wrong_while_the_provider_gives_no_keys() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let issuer = format!("http://{}", listener.local_addr()?);
    let keys = serde_json::json!({ "keys": [es256_jwk("old", PublicKeyUse::Signature)?] });
    let calls = Arc::new(AtomicUsize::new(0));
    serve(listener, {
        let (issuer, calls) = (issuer.clone(), calls.clone());
        move |request| {
            let (discovery, keys, calls) = (discovery(&issuer), keys.to_string(), calls.clone());
            async move {
                match request.as_str() {
                    "GET /.well-known/openid-configuration" => ("200 OK", discovery),
                    "GET /oidc/certs" if calls.fetch_add(1, Ordering::SeqCst) == 0 => {
                        ("200 OK", keys)
                    }
                    _ => ("502 Bad Gateway", String::new()),
                }
            }
        }
    });
    let provider = Provider::new(options(&issuer)?)?;
    let token = signed("new", &serde_json::json!({}))?;
    let verify = async || provider.verify_access_token(&token, "any").await;

    // The provider has just said that it has no such key.
    assert!(matches!(verify().await, Err(VerifyError::Invalid(_))));
    assert!(matches!(verify().await, Err(VerifyError::Invalid(_))));
    age_refreshes(&provider, JWKS_REFRESH_COOLDOWN).await;
    // Now it may have one, but does not answer. The second time nobody asks it again.
    assert!(matches!(verify().await, Err(VerifyError::Unavailable(_))));
    assert!(matches!(verify().await, Err(VerifyError::Unavailable(_))));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    Ok(())
}

#[tokio::test]
async fn no_token_counts_while_introspection_fails() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let issuer = format!("http://{}", listener.local_addr()?);
    let keys = serde_json::json!({ "keys": [es256_jwk("key", PublicKeyUse::Signature)?] });
    serve(listener, {
        let issuer = issuer.clone();
        move |request| {
            let (discovery, keys) = (discovery(&issuer), keys.to_string());
            async move {
                match request.as_str() {
                    "GET /.well-known/openid-configuration" => ("200 OK", discovery),
                    "GET /oidc/certs" => ("200 OK", keys),
                    _ => ("502 Bad Gateway", String::new()),
                }
            }
        }
    });
    let now = Timestamp::now().as_second();
    let claims = serde_json::json!({
        "iss": issuer, "sub": "alice", "aud": "any", "exp": now + 300, "iat": now
    });
    let token = signed("key", &claims)?;
    let verify = async |introspection| {
        let options = ClientOptions {
            introspection,
            ..options(&issuer)?
        };
        anyhow::Ok(
            Provider::new(options)?
                .verify_access_token(&token, "any")
                .await,
        )
    };
    assert!(verify(None).await?.is_ok());
    let complete = IntrospectionOptions {
        url: Some(format!("{issuer}/introspect").parse()?),
        client_id: Some("server".into()),
        client_secret: Some(IntrospectionSecret::new("test".into())),
    };
    let without_address = IntrospectionOptions {
        url: None,
        ..complete.clone()
    };
    let without_login = IntrospectionOptions {
        client_id: None,
        ..complete.clone()
    };
    for introspection in [complete, without_address, without_login] {
        assert!(matches!(
            verify(Some(introspection)).await?,
            Err(VerifyError::Unavailable(_))
        ));
    }
    Ok(())
}
