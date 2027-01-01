//! A provider says that somebody has signed out there (OIDC Back-Channel Logout 1.0).

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use myctx_identity::LogoutError;

use crate::auth::oauth::SignInState;
use crate::auth::oauth::answers::json_error;
use crate::headers::add_no_store_headers;

pub async fn backchannel_logout(
    State(SignInState { oauth, .. }): State<SignInState>,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(provider) = oauth.backchannel(&provider_id) else {
        let mut resp = StatusCode::NOT_FOUND.into_response();
        add_no_store_headers(&mut resp);
        return resp;
    };

    let content_type_ok = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|ct| ct.split(';').next())
        .is_some_and(|mime| {
            mime.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    if !content_type_ok {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Expected application/x-www-form-urlencoded content type.",
        );
    }

    let logout_token = url::form_urlencoded::parse(&body)
        .find(|(k, _)| k == "logout_token")
        .map(|(_, v)| v.into_owned())
        .filter(|t| !t.trim().is_empty());

    let Some(logout_token) = logout_token else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing logout_token parameter.",
        );
    };

    match provider.logout(&logout_token).await {
        Err(LogoutError::Invalid(message)) => {
            return json_error(StatusCode::BAD_REQUEST, "invalid_request", message);
        }
        Err(LogoutError::Persistence(err)) => {
            tracing::error!(error = %format!("{err:#}"), "failed applying backchannel logout");
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Failed processing logout notification.",
            );
        }
        Ok(()) => {}
    }
    let mut resp = StatusCode::OK.into_response();
    add_no_store_headers(&mut resp);
    resp
}
