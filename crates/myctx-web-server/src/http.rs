use std::sync::Arc;
use std::time::Duration;

use axum::extract::Query;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::handler::Handler;
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodFilter, on};
use axum::{Json, Router};
use myctx_connector_host::ConnectedAccountError;
use myctx_console_api::auth::ConsoleFlashError;
use myctx_console_api::endpoint::{Endpoint, Method};
use myctx_console_api::{ApiErrorBody, ApiErrorEnvelope};
use myctx_database::{ErrorCode, ServiceError};
use myctx_transfers::TransferError;
use myctx_types::RecordUuid;
use serde::Serialize;
use tower::limit::GlobalConcurrencyLimitLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;

use crate::ConsoleState;
use crate::error::{HttpError as _, of_connected_account, of_transfer};
use crate::headers::{add_no_store_headers, apply_json_security_headers};

pub type ConsoleRouter = Router<Arc<ConsoleState>>;

/// Serve an endpoint of [`myctx_console_api::endpoints`] at its method and path.
///
/// The compiler does not compare the types of the endpoint with the handler: handlers read some requests
/// with types of their own, for better messages, and answer with a finished [`Response`].
pub trait EndpointRouter: Sized {
    fn on<Path, Query, Body, Answer, T: 'static>(
        self,
        endpoint: Endpoint<Path, Query, Body, Answer>,
        handler: impl Handler<T, Arc<ConsoleState>>,
    ) -> Self;
}

impl EndpointRouter for ConsoleRouter {
    fn on<Path, Query, Body, Answer, T: 'static>(
        self,
        endpoint: Endpoint<Path, Query, Body, Answer>,
        handler: impl Handler<T, Arc<ConsoleState>>,
    ) -> Self {
        let address = endpoint.address();
        let method = match address.method {
            Method::Get => MethodFilter::GET,
            Method::Post => MethodFilter::POST,
            Method::Put => MethodFilter::PUT,
            Method::Patch => MethodFilter::PATCH,
            Method::Delete => MethodFilter::DELETE,
        };
        self.route(address.path, on(method, handler))
    }
}

// Axum clones each layer per route. Share one semaphore across the whole group.
pub fn limited<S: Clone + Send + Sync + 'static>(
    routes: Router<S>,
    slots: usize,
    timeout: Duration,
) -> Router<S> {
    routes
        .layer(GlobalConcurrencyLimitLayer::new(slots))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            timeout,
        ))
}

pub fn browser_headers(routes: ConsoleRouter) -> ConsoleRouter {
    routes
        .route_layer(SetResponseHeaderLayer::if_not_present(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .route_layer(SetResponseHeaderLayer::if_not_present(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
}

pub fn same_origin() -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::if_not_present(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    )
}

/// Unified error type for Console JSON handlers allowing clean `?` propagation.
#[derive(thiserror::Error)]
#[error("HTTP {}", .0.status())]
pub struct ApiErr(Response);

// Avoid formatting the response headers or body in diagnostic reports.
impl std::fmt::Debug for ApiErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl From<Response> for ApiErr {
    fn from(resp: Response) -> Self {
        Self(resp)
    }
}

impl From<ServiceError> for ApiErr {
    fn from(err: ServiceError) -> Self {
        Self(app_error_response(err))
    }
}

impl From<ConnectedAccountError> for ApiErr {
    fn from(err: ConnectedAccountError) -> Self {
        Self::from(of_connected_account(err))
    }
}

impl From<TransferError> for ApiErr {
    fn from(err: TransferError) -> Self {
        let status = err.status_code();
        let mut resp = app_error_response(of_transfer(err));
        *resp.status_mut() = status;
        Self(resp)
    }
}

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        self.0
    }
}

pub type ApiResult = Result<Response, ApiErr>;

pub fn parse_json<T>(payload: Result<Json<T>, JsonRejection>) -> Result<T, ApiErr> {
    parse_json_or(payload, || {
        "The request is larger than the server accepts at this address.".into()
    })
}

/// Like [`parse_json`], with a text of its own for a request that is too large.
pub fn parse_json_or<T>(
    payload: Result<Json<T>, JsonRejection>,
    too_large: impl FnOnce() -> String,
) -> Result<T, ApiErr> {
    payload.map(|Json(v)| v).map_err(|err| {
        if err.status() == StatusCode::PAYLOAD_TOO_LARGE {
            api_error_with_code(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                too_large(),
            )
            .into()
        } else {
            bad_request(format!("Invalid JSON request body: {}", err.body_text()))
        }
    })
}

pub fn parse_query<T>(query: Result<Query<T>, QueryRejection>) -> Result<T, ApiErr> {
    query
        .map(|Query(q)| q)
        .map_err(|_invalid| bad_request("Invalid query parameters."))
}

pub fn parse_document_id(raw: &str) -> Result<RecordUuid, ApiErr> {
    parse_uuid(raw, "document")
}

pub fn bad_request(msg: impl std::fmt::Display) -> ApiErr {
    ApiErr::from(ServiceError::Invalid(msg.to_string()))
}

pub fn parse_uuid<T: std::str::FromStr>(raw: &str, label: &str) -> Result<T, ApiErr> {
    raw.parse::<T>()
        .map_err(|_not_a_uuid| bad_request(format!("Invalid {label} ID.")))
}

pub fn no_cache_json<T: Serialize>(body: &T) -> Response {
    let mut resp = api_json(StatusCode::OK, body);
    resp.headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

/// Strict HTML entity escaper for all DB-sourced and dynamic strings interpolated into HTML.
pub fn escape_html(input: &str) -> String {
    html_escape::encode_quoted_attribute(input).into_owned()
}

pub fn api_json<T: Serialize>(status: StatusCode, body: &T) -> Response {
    let mut resp = (status, Json(body)).into_response();
    apply_json_security_headers(resp.headers_mut());
    resp
}

pub fn api_error(status: StatusCode, message: impl Into<String>) -> Response {
    api_json(
        status,
        &ApiErrorEnvelope {
            error: ApiErrorBody {
                message: message.into(),
                code: None,
                reauth_url: None,
                details: None,
            },
            code: None,
        },
    )
}

pub fn api_error_with_code(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
) -> Response {
    let code_str = code.to_string();
    api_json(
        status,
        &ApiErrorEnvelope {
            error: ApiErrorBody {
                message: message.into(),
                code: Some(code_str.clone()),
                reauth_url: None,
                details: None,
            },
            code: Some(code_str),
        },
    )
}

pub fn api_reauth_error(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
    reauth_url: &str,
) -> Response {
    let code_str = code.to_string();
    api_json(
        status,
        &ApiErrorEnvelope {
            error: ApiErrorBody {
                message: message.into(),
                code: Some(code_str.clone()),
                reauth_url: Some(reauth_url.to_string()),
                details: None,
            },
            code: Some(code_str),
        },
    )
}

pub fn app_error_response(err: ServiceError) -> Response {
    let status = err.status_code();
    let code = Some(err.code().slug().to_string());
    let message = err.public_message().into_owned();
    let details = err.details().cloned();
    if err.code() == ErrorCode::ConnectedAccountFailed {
        tracing::warn!(error = %err, "request to the server of a connected account failed");
    } else if matches!(err, ServiceError::Internal(_)) {
        err.log_hidden_cause();
    } else if status.is_server_error() {
        tracing::error!(error = %err, "console API internal error");
    }
    api_json(
        status,
        &ApiErrorEnvelope {
            error: ApiErrorBody {
                message,
                code: code.clone(),
                reauth_url: None,
                details,
            },
            code,
        },
    )
}

fn redirect_with_status(status: StatusCode, location: &str) -> Response {
    let Ok(location) = HeaderValue::from_str(location) else {
        // The address stays out of the log, it can have a code of a sign-in.
        tracing::error!("a redirect has an address that cannot be a header");
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Invalid redirect target.",
        );
    };
    let mut resp = status.into_response();
    resp.headers_mut().insert(header::LOCATION, location);
    add_no_store_headers(&mut resp);
    resp
}

pub fn redirect_found(location: &str) -> Response {
    redirect_with_status(StatusCode::FOUND, location)
}

pub fn redirect_see_other(location: &str) -> Response {
    redirect_with_status(StatusCode::SEE_OTHER, location)
}

pub fn redirect_with_err(code: ConsoleFlashError) -> Response {
    let encoded = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("err", code.as_str())
        .finish();
    redirect_see_other(&format!("/?{encoded}"))
}

#[cfg(test)]
pub fn assert_no_store_headers(headers: &axum::http::HeaderMap) {
    assert_eq!(
        headers
            .get(axum::http::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        headers
            .get(axum::http::header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers
            .get(axum::http::header::REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::extract::Request;
    use axum::routing::get;
    use tokio::sync::Notify;
    use tower::ServiceExt as _;

    use super::*;

    #[tokio::test]
    async fn a_request_that_is_too_large_is_not_called_invalid() -> anyhow::Result<()> {
        async fn read(payload: Result<Json<String>, JsonRejection>) -> ApiResult {
            parse_json(payload).map(|text| text.into_response())
        }
        let app = Router::new()
            .route("/", axum::routing::post(read))
            .layer(axum::extract::DefaultBodyLimit::max(8));
        for (body, status) in [
            ("\"short\"", StatusCode::OK),
            ("short", StatusCode::BAD_REQUEST),
            ("\"too long\"", StatusCode::PAYLOAD_TOO_LARGE),
        ] {
            let request = Request::post("/")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))?;
            assert_eq!(app.clone().oneshot(request).await?.status(), status);
        }
        Ok(())
    }

    #[tokio::test]
    async fn app_error_response_maps_statuses_without_leaking_internals() -> anyhow::Result<()> {
        use anyhow::Context as _;
        use axum::body::to_bytes;

        let cases = [
            (
                ServiceError::Invalid("bad input".into()),
                StatusCode::BAD_REQUEST,
                "bad input",
            ),
            (
                ServiceError::tool(ErrorCode::NotFound, "Connected mailbox not found."),
                StatusCode::NOT_FOUND,
                "Connected mailbox not found.",
            ),
            (
                ServiceError::Conflict("Mailbox UIDVALIDITY changed".into()),
                StatusCode::CONFLICT,
                "Mailbox UIDVALIDITY changed",
            ),
            (
                ServiceError::tool(ErrorCode::SpaceAccessDenied, "Space denied"),
                StatusCode::FORBIDDEN,
                "Space denied",
            ),
            (
                ServiceError::tool(
                    ErrorCode::ConnectedAccountFailed,
                    "Remote connection timed out",
                ),
                StatusCode::BAD_GATEWAY,
                "Remote connection timed out",
            ),
            (
                ServiceError::Unavailable("IMAP connection failed: timed out".into()),
                StatusCode::SERVICE_UNAVAILABLE,
                "IMAP connection failed: timed out",
            ),
            (
                ServiceError::Internal(anyhow::anyhow!("secret internal stack detail")),
                StatusCode::INTERNAL_SERVER_ERROR,
                "An internal server error occurred.",
            ),
        ];

        for (err, expected_status, expected_msg) in cases {
            let code = err.code().slug();
            let resp = app_error_response(err);
            assert_eq!(resp.status(), expected_status);
            let bytes = to_bytes(resp.into_body(), 4096).await?;
            let json: serde_json::Value = serde_json::from_slice(&bytes)?;
            assert_eq!(json["code"], code);
            assert_eq!(json["error"]["code"], code);
            assert_eq!(json["error"]["message"], expected_msg);
            let msg = json["error"]["message"]
                .as_str()
                .context("expected error message string")?;
            assert!(!msg.contains("secret internal stack detail"));
        }
        Ok(())
    }

    #[test]
    fn redirect_with_err_emits_typed_flash_code() {
        let resp = redirect_with_err(ConsoleFlashError::SignInStartFailed);
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            resp.headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some("/?err=sign_in_start_failed")
        );
        assert_no_store_headers(resp.headers());
    }

    #[tokio::test]
    async fn routes_in_one_group_share_permits_and_other_groups_progress() -> anyhow::Result<()> {
        let release = Arc::new(Notify::new());
        let wait = release.clone();
        let group = Router::new()
            .route("/first", get(move || async move { wait.notified().await }))
            .route("/second", get(|| async {}));
        let timeout = Duration::from_secs(5);
        let app = limited(group, 1, timeout).merge(limited(
            Router::new().route("/other", get(|| async {})),
            1,
            timeout,
        ));
        let run = |uri: &'static str| {
            let mut req = Request::new(Body::empty());
            *req.uri_mut() = axum::http::Uri::from_static(uri);
            app.clone().oneshot(req)
        };
        let mut first = std::pin::pin!(run("/first"));
        let mut second = std::pin::pin!(run("/second"));
        // Poll in a fixed order so the test does not depend on wall-clock delays.
        tokio::select! {
            biased;
            _ = &mut first => anyhow::bail!("first handler did not wait"),
            _ = &mut second => anyhow::bail!("second route bypassed the group limit"),
            result = run("/other") => assert_eq!(result?.status(),StatusCode::OK),
        }
        release.notify_one();
        assert_eq!(first.await?.status(), StatusCode::OK);
        assert_eq!(second.await?.status(), StatusCode::OK);
        Ok(())
    }

    #[test]
    fn escape_html_escapes_all_five_metacharacters() {
        assert_eq!(
            escape_html(r#"<script>alert("x" & 'y')</script>"#),
            "&lt;script&gt;alert(&quot;x&quot; &amp; &#x27;y&#x27;)&lt;/script&gt;"
        );
    }

    #[test]
    fn redirect_with_status_sets_location_and_security_headers() {
        let resp = redirect_with_status(StatusCode::SEE_OTHER, "/?tab=connected-accounts");
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            resp.headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some("/?tab=connected-accounts")
        );
        assert_no_store_headers(resp.headers());

        let broken = redirect_with_status(StatusCode::FOUND, "/a\nb");
        assert_eq!(broken.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
