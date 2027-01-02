//! The private address for starting a server or worker. Only the caller can open the ciphertext.

use std::time::Duration;

use axum::Router;
use axum::extract::{DefaultBodyLimit, FromRequest as _, Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use axum::routing::{get, post};
use myctx_secret::SecretText;
use tokio::sync::{mpsc, oneshot};

use crate::headers::add_no_store_headers;
use crate::health::from_proxy;
use crate::http::limited;

/// The only texts the caller can ask us to send back.
#[derive(Debug)]
pub enum Answer {
    Accepted,
    InvalidArmor,
    WrongTransport,
    WrongKey,
    InvalidList,
    MissingEntry,
    ExtraEntry,
    InvalidSettings,
    TooLarge,
}

#[derive(Debug)]
pub struct Attempt {
    pub ciphertext: SecretText,
    pub reply: oneshot::Sender<Answer>,
}

/// Drop the receiver after accepting one request. This keeps the same port for status alone.
pub fn router(attempts: mpsc::Sender<Attempt>, max_bytes: usize) -> Router {
    let unlock = Router::new()
        .route("/unlock", post(unlock))
        .layer(DefaultBodyLimit::max(max_bytes));
    limited(unlock, 4, Duration::from_secs(30))
        .route("/status", get(status))
        .with_state(attempts)
}

async fn status(State(attempts): State<mpsc::Sender<Attempt>>) -> Response {
    let state = if attempts.is_closed() {
        "running"
    } else {
        "waiting"
    };
    let mut response = state.into_response();
    add_no_store_headers(&mut response);
    response
}

/// No input, parser errors or setting names from the decrypted list may reach either destination.
fn refused(reason: &'static str) -> (StatusCode, &'static str) {
    tracing::warn!(reason, "unlock refused");
    (StatusCode::BAD_REQUEST, reason)
}

async fn unlock(
    State(attempts): State<mpsc::Sender<Attempt>>,
    request: Request,
) -> (StatusCode, &'static str) {
    let headers = request.headers();
    if headers.contains_key(header::ORIGIN)
        || headers.contains_key(header::REFERER)
        || headers
            .keys()
            .any(|name| name.as_str().starts_with("sec-fetch-"))
        || from_proxy(headers)
    {
        return (StatusCode::FORBIDDEN, "send directly without a browser");
    }
    let running = (StatusCode::CONFLICT, "already running");
    if attempts.is_closed() {
        return running;
    }
    let too_large = (StatusCode::PAYLOAD_TOO_LARGE, "key too large");
    let invalid_armor = "send the main key as armored age text encrypted for this transport key";
    let ciphertext = match String::from_request(request, &()).await {
        Ok(text) => text.into(),
        Err(error) if error.status() == StatusCode::PAYLOAD_TOO_LARGE => return too_large,
        Err(_) => return refused(invalid_armor),
    };
    let (reply, answer) = oneshot::channel();
    if attempts.send(Attempt { ciphertext, reply }).await.is_err() {
        return running;
    }
    match answer.await {
        Ok(Answer::Accepted) => {
            // A status request after this reply must already see "running".
            attempts.closed().await;
            (StatusCode::OK, "accepted")
        }
        Ok(Answer::InvalidArmor) => refused(invalid_armor),
        Ok(Answer::WrongTransport) => {
            refused("cannot open this message. Check the public key with myctx transport-key")
        }
        Ok(Answer::WrongKey) => refused(
            "the main key cannot open secrets.encrypted. Check the main key and restart myctx after any change to config.toml",
        ),
        Ok(Answer::InvalidList) => refused(
            "secrets.encrypted must contain a TOML list of settings with text values. Fix config.toml and restart myctx",
        ),
        Ok(Answer::MissingEntry) => refused(
            "a marked setting is missing from secrets.encrypted. Fix config.toml and restart myctx",
        ),
        Ok(Answer::ExtraEntry) => refused(
            "secrets.encrypted has an entry without a matching mark. Fix config.toml and restart myctx",
        ),
        Ok(Answer::InvalidSettings) => refused(
            "the settings could not be loaded. Check settings and key files with myctx doctor --key-file and restart myctx after editing config.toml",
        ),
        Ok(Answer::TooLarge) => too_large,
        // A simultaneous request opened the settings first.
        Err(_) => running,
    }
}

#[cfg(test)]
mod tests {
    use anyhow::{Context as _, Result};
    use axum::body::Body;
    use axum::http::Request;
    use rstest::rstest;
    use tower::ServiceExt as _;

    use super::*;

    #[rstest]
    #[case("origin", "null")]
    #[case("referer", "https://ctx.example.com")]
    #[case("sec-fetch-site", "same-origin")]
    #[case("sec-fetch-mode", "no-cors")]
    #[case("forwarded", "for=127.0.0.1")]
    #[tokio::test]
    async fn browsers_and_proxies_cannot_submit(
        #[case] name: &str,
        #[case] value: &str,
    ) -> Result<()> {
        let (send, mut attempts) = mpsc::channel(1);
        let request = Request::post("/unlock")
            .header(name, value)
            .body(Body::from("too long"))?;
        let response = router(send, 1).oneshot(request).await?;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(attempts.try_recv().is_err());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn the_limit_includes_the_reply_time() -> Result<()> {
        let (send, mut attempts) = mpsc::channel(1);
        let app = router(send, 4);
        let request = Request::post("/unlock").body(Body::from("12345"))?;
        let response = app.clone().oneshot(request).await?;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(attempts.try_recv().is_err());

        let request = Request::post("/unlock").body(Body::from("1234"))?;
        let response = app.oneshot(request).await?;
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
        assert!(attempts.try_recv()?.reply.is_closed());
        Ok(())
    }

    #[tokio::test]
    async fn only_the_private_address_has_status_and_unlock() -> Result<()> {
        let app = crate::startup_probes(|| true);
        let get = Request::get("/status").body(Body::empty())?;
        let post = Request::post("/unlock").body(Body::empty())?;
        let wrong_method = Request::post("/healthz").body(Body::empty())?;
        for request in [get, post, wrong_method] {
            let response = app.clone().oneshot(request).await?;
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
        let proxied = Request::get("/readyz")
            .header("x-forwarded-proto", "https")
            .body(Body::empty())?;
        assert_eq!(app.oneshot(proxied).await?.status(), StatusCode::NOT_FOUND);

        let get = Request::get("/status").body(Body::empty())?;
        let (send, _attempts) = mpsc::channel(1);
        let status = router(send, 4).oneshot(get).await?;
        assert_eq!(
            status
                .headers()
                .get(header::CACHE_CONTROL)
                .context("cache")?,
            "no-store"
        );
        Ok(())
    }
}
