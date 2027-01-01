//! Who may call `/mcp`, and where an assistant learns how to sign in.

use std::time::Duration;

use axum::Json;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use myctx_identity::{AccessTokenVerifyError, verify_access_token};
use serde::{Deserialize, Serialize};

use crate::auth::oauth::SignInState;
use crate::auth::oauth::answers::json_error;
use crate::headers::add_no_store_headers;
use crate::http::api_error;
use crate::options::HttpOptions;

const MAX_PUBLIC_MCP_BODY_BYTES: usize = 16 * 1024;
// Slow anonymous uploads must not hold the shared MCP concurrency slots.
const PUBLIC_MCP_BODY_TIMEOUT: Duration = Duration::from_secs(2);

/// Axum middleware enforcing external-AS Bearer JWT auth on `/mcp` and injecting `AuthUser`.
pub async fn bearer_auth_middleware(
    State(SignInState { options, oauth }): State<SignInState>,
    mut req: Request,
    next: Next,
) -> Response {
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let (scheme, rest) = v.split_once(' ')?;
            if scheme.eq_ignore_ascii_case("bearer") {
                Some(rest.trim())
            } else {
                None
            }
        })
        .filter(|t| !t.is_empty())
        .map(str::to_owned);

    let Some(token) = token else {
        if options.public_tool_list
            && req.method() == Method::POST
            && !req.headers().contains_key(header::AUTHORIZATION)
            && let Some(req) = public_mcp_request(req).await
        {
            // No AuthUser is attached, so a tool handler would still return an error.
            return next.run(req).await;
        }
        return unauthorized_response(&options);
    };

    match verify_access_token(&oauth, &token).await {
        Ok(auth_user) => {
            req.extensions_mut().insert(auth_user);
            next.run(req).await
        }
        Err(AccessTokenVerifyError::AccessDenied {
            description,
            detail,
        }) => {
            tracing::debug!(error = %format!("{detail:#}"), "bearer token denied");
            json_error(StatusCode::FORBIDDEN, "access_denied", &description)
        }
        Err(AccessTokenVerifyError::InsufficientScope {
            required_scopes,
            detail,
        }) => {
            tracing::debug!(error = %format!("{detail:#}"), "bearer token rejected due to insufficient_scope");
            insufficient_scope_response(&options, &required_scopes)
        }
        Err(AccessTokenVerifyError::InvalidToken(err)) => {
            tracing::debug!(error = %format!("{err:#}"), "bearer token rejected");
            unauthorized_response(&options)
        }
        // Without a challenge, because it would ask the person to connect the app again.
        Err(AccessTokenVerifyError::Unavailable(err)) => {
            tracing::error!(error = %format!("{err:#}"), "cannot check a bearer token");
            api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "Could not check the access token. Please try again in a moment.",
            )
        }
    }
}

/// Return the request with its body restored if it is a single tool-discovery message.
async fn public_mcp_request(req: Request) -> Option<Request> {
    #[derive(Deserialize)]
    struct Message {
        method: String,
    }

    let (parts, body) = req.into_parts();
    let read = to_bytes(body, MAX_PUBLIC_MCP_BODY_BYTES);
    let body = tokio::time::timeout(PUBLIC_MCP_BODY_TIMEOUT, read)
        .await
        .ok()?
        .ok()?;
    // Serde also reads a struct from an array, which is not a single JSON-RPC message.
    if !body.trim_ascii_start().starts_with(b"{") {
        return None;
    }
    let message: Message = serde_json::from_slice(&body).ok()?;
    matches!(
        message.method.as_str(),
        "initialize" | "notifications/initialized" | "tools/list"
    )
    .then(|| Request::from_parts(parts, Body::from(body)))
}

/// Format the RFC 9728 / RFC 6750 initial `401 WWW-Authenticate` challenge header value.
/// Advertises `required_scopes` (initial scopes), NOT the full `scopes_supported` list.
fn www_authenticate_header(options: &HttpOptions) -> String {
    let base = &options.public_base_url;
    let scopes = options.external_as.required_scopes.join(" ");
    format!(
        r#"Bearer realm="myctx", resource_metadata="{base}/.well-known/oauth-protected-resource/mcp", scope="{scopes}""#
    )
}

fn unauthorized_response(options: &HttpOptions) -> Response {
    challenge(
        StatusCode::UNAUTHORIZED,
        "invalid_token",
        "Missing or invalid Bearer access token.",
        &www_authenticate_header(options),
    )
}

fn insufficient_scope_response(options: &HttpOptions, required_scopes: &str) -> Response {
    let base = &options.public_base_url;
    let www_auth = format!(
        r#"Bearer realm="myctx", resource_metadata="{base}/.well-known/oauth-protected-resource/mcp", error="insufficient_scope", scope="{required_scopes}""#
    );
    challenge(
        StatusCode::FORBIDDEN,
        "insufficient_scope",
        "Bearer access token lacks required scope.",
        &www_auth,
    )
}

fn challenge(status: StatusCode, error: &str, description: &str, www_auth: &str) -> Response {
    let mut resp = json_error(status, error, description);
    if let Ok(val) = HeaderValue::from_str(www_auth) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, val);
    }
    resp
}

#[derive(Serialize)]
struct ProtectedResourceMetadata {
    resource: String,
    authorization_servers: Vec<String>,
    scopes_supported: Vec<String>,
    bearer_methods_supported: Vec<&'static str>,
    resource_name: &'static str,
}

pub async fn protected_resource_metadata(
    State(SignInState { options, oauth }): State<SignInState>,
) -> Response {
    let issuer = match oauth.authorization_server_issuer().await {
        Ok(issuer) => issuer,
        // `myctx-oidc` has logged why, once for each time that it asked the provider.
        Err(_) => {
            let mut resp = StatusCode::SERVICE_UNAVAILABLE.into_response();
            add_no_store_headers(&mut resp);
            return resp;
        }
    };
    let body = ProtectedResourceMetadata {
        resource: options.mcp_resource.clone(),
        authorization_servers: vec![issuer],
        scopes_supported: options.external_as.scopes_supported.clone(),
        bearer_methods_supported: vec!["header"],
        resource_name: "myctx",
    };
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    add_no_store_headers(&mut resp);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{test_oauth_options, test_options, test_provider};

    /// It asks for the scopes that an assistant needs at first, and not for all that there are.
    #[test]
    fn the_challenge_names_the_required_scopes() -> anyhow::Result<()> {
        let scopes = |names: &str| names.split(' ').map(str::to_owned).collect();
        let provider = test_provider("rauthy", "https://id.example.com")?;
        let mut options =
            test_options(&test_oauth_options("http://localhost:8090", vec![provider]));
        options.external_as.scopes_supported = scopes("context:read context:write vault:read");
        options.external_as.required_scopes = scopes("context:read context:write");
        assert_eq!(
            www_authenticate_header(&options),
            r#"Bearer realm="myctx", resource_metadata="http://localhost:8090/.well-known/oauth-protected-resource/mcp", scope="context:read context:write""#
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn slow_anonymous_mcp_body_is_dropped() -> anyhow::Result<()> {
        let body =
            Body::from_stream(futures_util::stream::pending::<std::io::Result<bytes::Bytes>>());
        let started = tokio::time::Instant::now();
        assert!(public_mcp_request(Request::new(body)).await.is_none());
        assert_eq!(started.elapsed(), PUBLIC_MCP_BODY_TIMEOUT);
        Ok(())
    }
}
