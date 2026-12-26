use std::sync::Arc;
use std::time::Duration;

use axum::extract::Query;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use myctx_core::error::{AppError, BlobError, ErrorCode};
use myctx_types::DocumentUuid;
use myctx_wire::auth::ConsoleFlashError;
use myctx_wire::{ApiErrorBody, ApiErrorEnvelope};
use serde::Serialize;
use tower::limit::GlobalConcurrencyLimitLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::timeout::TimeoutLayer;

use crate::ConsoleState;
use crate::error::HttpError as _;
use crate::http_util::{apply_json_security_headers, redirect_with_status};

pub type ConsoleRouter = Router<Arc<ConsoleState>>;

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

impl From<AppError> for ApiErr {
    fn from(err: AppError) -> Self {
        Self(app_error_response(err))
    }
}

impl From<BlobError> for ApiErr {
    fn from(err: BlobError) -> Self {
        Self::from(AppError::from(err))
    }
}

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        self.0
    }
}

pub type ApiResult = Result<Response, ApiErr>;

pub fn parse_json<T>(payload: Result<Json<T>, JsonRejection>) -> Result<T, ApiErr> {
    payload.map(|Json(v)| v).map_err(|err| {
        ApiErr(api_error(
            StatusCode::BAD_REQUEST,
            format!("Invalid JSON request body: {}", err.body_text()),
        ))
    })
}

pub fn parse_query<T>(query: Result<Query<T>, QueryRejection>) -> Result<T, ApiErr> {
    query.map(|Query(q)| q).map_err(|_invalid| {
        ApiErr(api_error(
            StatusCode::BAD_REQUEST,
            "Invalid query parameters.",
        ))
    })
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("Invalid boolean for `{0}`.")]
pub struct InvalidBoolean(&'static str);

pub fn parse_opt_bool(raw: Option<&str>, name: &'static str) -> Result<bool, InvalidBoolean> {
    let value = raw.unwrap_or_default().trim();
    match value {
        "" | "0" => Ok(false),
        "1" => Ok(true),
        _ if value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("yes") => Ok(true),
        _ if value.eq_ignore_ascii_case("false") || value.eq_ignore_ascii_case("no") => Ok(false),
        _ => Err(InvalidBoolean(name)),
    }
}

#[cfg(test)]
pub fn validate_reason(raw: Option<&str>, default: &'static str) -> Result<String, AppError> {
    myctx_types::AuditReason::parse_or_default(raw, default)
        .map(myctx_types::AuditReason::into_inner)
        .map_err(AppError::from)
}

pub fn parse_document_id(raw: &str) -> Result<DocumentUuid, ApiErr> {
    parse_uuid(raw, "document")
}

pub fn bad_request(msg: impl std::fmt::Display) -> ApiErr {
    ApiErr(api_error(StatusCode::BAD_REQUEST, msg.to_string()))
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

// ============================================================================
// Response helpers
// ============================================================================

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

fn error_code_slug(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::NotFound => "not_found",
        ErrorCode::SpaceAccessDenied => "space_access_denied",
        ErrorCode::VaultAccessDenied => "vault_access_denied",
        ErrorCode::WriteAccessDenied => "write_access_denied",
        ErrorCode::OwnerAccessRequired => "owner_access_required",
        ErrorCode::CannotModifyCoOwner => "cannot_modify_co_owner",
        ErrorCode::LastOwnerProtected => "last_owner_protected",
        ErrorCode::UserDisabled => "user_disabled",
        ErrorCode::InsufficientScope => "insufficient_scope",
        ErrorCode::FreshAuthRequired => "fresh_auth_required",
        ErrorCode::EligibilityRecheckRequired => "eligibility_recheck_required",
        ErrorCode::InviteInvalidOrExpired => "invite_invalid_or_expired",
        ErrorCode::InviteIssuerMismatch => "invite_issuer_mismatch",
        ErrorCode::InviteEmailMismatch => "invite_email_mismatch",
        ErrorCode::InviteLimitExceeded => "invite_limit_exceeded",
        ErrorCode::IdentityAlreadyLinked => "identity_already_linked",
        ErrorCode::VerifiedEmailExists => "verified_email_exists",
        ErrorCode::LastIdentityProtected => "last_identity_protected",
        ErrorCode::VersionConflict => "version_conflict",
        ErrorCode::DocumentArchived => "document_archived",
        ErrorCode::ExternalKeyConflict => "external_key_conflict",
        ErrorCode::SecretShareConfirmationRequired => "secret_share_confirmation_required",
        ErrorCode::InvalidInput => "invalid_input",
        ErrorCode::QueryTimeout => "query_timeout",
        ErrorCode::LockTimeout => "lock_timeout",
        ErrorCode::QuotaExceeded => "quota_exceeded",
        ErrorCode::InternalError => "internal_error",
    }
}

pub fn app_error_response(err: AppError) -> Response {
    let status = err.status_code();
    let code = match &err {
        AppError::Tool { code, .. } => Some(error_code_slug(*code).to_string()),
        AppError::Validation(_) => Some(error_code_slug(ErrorCode::InvalidInput).to_string()),
        _ => None,
    };
    let payload = err.mcp_error_payload();
    if matches!(err, AppError::BadGateway(_)) {
        tracing::warn!(error = %err, "upstream connector request failed");
    } else if matches!(err, AppError::Io(_) | AppError::Internal(_)) {
        err.log_hidden_cause();
    } else if status.is_server_error() {
        tracing::error!(error = %err, "console API internal error");
    }
    api_json(
        status,
        &ApiErrorEnvelope {
            error: ApiErrorBody {
                message: payload.error.message,
                code: code.clone(),
                reauth_url: None,
                details: payload.error.details,
            },
            code,
        },
    )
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
    async fn app_error_response_maps_statuses_without_leaking_internals() -> anyhow::Result<()> {
        use anyhow::Context as _;
        use axum::body::to_bytes;

        let cases = [
            (
                AppError::BadRequest("bad input".into()),
                StatusCode::BAD_REQUEST,
                "bad input",
            ),
            (
                AppError::tool(ErrorCode::NotFound, "Email source not found."),
                StatusCode::NOT_FOUND,
                "Email source not found.",
            ),
            (
                AppError::Conflict("Mailbox UIDVALIDITY changed".into()),
                StatusCode::CONFLICT,
                "Mailbox UIDVALIDITY changed",
            ),
            (
                AppError::tool(ErrorCode::SpaceAccessDenied, "Space denied"),
                StatusCode::FORBIDDEN,
                "Space denied",
            ),
            (
                AppError::BadGateway("Remote connection timed out".into()),
                StatusCode::BAD_GATEWAY,
                "Remote connection timed out",
            ),
            (
                AppError::ServiceUnavailable("IMAP connection failed: timed out".into()),
                StatusCode::SERVICE_UNAVAILABLE,
                "IMAP connection failed: timed out",
            ),
            (
                AppError::Io(std::io::Error::other("secret internal stack detail")),
                StatusCode::INTERNAL_SERVER_ERROR,
                "An internal server error occurred.",
            ),
        ];

        for (err, expected_status, expected_msg) in cases {
            let resp = app_error_response(err);
            assert_eq!(resp.status(), expected_status);
            let bytes = to_bytes(resp.into_body(), 4096).await?;
            let json: serde_json::Value = serde_json::from_slice(&bytes)?;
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

    #[test]
    fn optional_boolean_flags_accept_existing_spellings_across_routes() {
        ["1", "true", "TrUe", " yes "]
            .into_iter()
            .for_each(|value| {
                assert_eq!(parse_opt_bool(Some(value), "flag"), Ok(true));
            });
        [None, Some(""), Some("0"), Some("FaLsE"), Some(" NO ")]
            .into_iter()
            .for_each(|value| {
                assert_eq!(parse_opt_bool(value, "flag"), Ok(false));
            });
        assert!(parse_opt_bool(Some("maybe"), "flag").is_err());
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
}
