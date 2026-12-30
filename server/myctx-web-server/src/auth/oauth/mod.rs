use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::extract::{DefaultBodyLimit, Form, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{
    Json, Router,
    routing::{get, post},
};
use myctx_console_api::auth::ConsoleFlashError;
use myctx_identity::broker::{
    AccessTokenVerifyError, CallbackError, CallbackQuery, CallbackRedirectError, InviteError,
    LogoutError, complete_callback, sanitize_web_return_to, verify_access_token_detailed,
};
use myctx_identity::{OAuthState, generate_random_token};
use secrecy::ExposeSecret as _;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;

use crate::cookies::AuthCookie;
use crate::error::HttpError as _;
use crate::http_util::{add_no_store_headers, escape_html};
use crate::options::HttpOptions;

#[cfg(test)]
mod tests;

const MAX_INVITE_BODY_BYTES: usize = 4 * 1024;
const MAX_BCL_BODY_BYTES: usize = 16 * 1024;
const MAX_PUBLIC_MCP_BODY_BYTES: usize = 16 * 1024;
// Slow anonymous uploads must not hold the shared MCP concurrency slots.
const PUBLIC_MCP_BODY_TIMEOUT: Duration = Duration::from_secs(2);

/// What the routes of sign-in and the check of tokens share.
#[derive(Clone)]
pub struct SignInState {
    pub options: Arc<HttpOptions>,
    pub oauth: Arc<OAuthState>,
}

/// Build the Axum router serving RFC 9728 Protected Resource Metadata, OIDC RP `/oauth/callback`,
/// and OIDC Back-Channel Logout `POST /oauth/backchannel-logout/{provider_id}`.
/// Built-in OAuth AS routes (`/.well-known/oauth-authorization-server`, `/oauth/authorize`,
/// `/oauth/consent`, `/oauth/token`, `/oauth/revoke`, `/oauth/register`) are permanently absent.
pub fn router(state: SignInState) -> Router {
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(protected_resource_metadata),
        )
        .route("/oauth/callback", get(oauth_callback))
        .route(
            "/oauth/backchannel-logout/{provider_id}",
            post(backchannel_logout).layer(DefaultBodyLimit::max(MAX_BCL_BODY_BYTES)),
        )
        .with_state(state)
}

/// Build the Axum router serving double-CSRF-protected `/invite/{token}` and `POST /invite/accept`.
pub fn invite_router(state: SignInState) -> Router {
    Router::new()
        .route("/invite/{token}", get(invite_get))
        .route(
            "/invite/accept",
            post(invite_accept).layer(DefaultBodyLimit::max(MAX_INVITE_BODY_BYTES)),
        )
        .with_state(state)
}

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

    match verify_access_token_detailed(&oauth, &token).await {
        Ok(auth_user) => {
            req.extensions_mut().insert(auth_user);
            next.run(req).await
        }
        Err(AccessTokenVerifyError::AccessDenied {
            description,
            detail,
        }) => {
            tracing::debug!(error = %detail, "bearer token denied");
            access_denied_response(&description)
        }
        Err(AccessTokenVerifyError::InsufficientScope {
            required_scopes,
            detail,
        }) => {
            tracing::debug!(error = %detail, "bearer token rejected due to insufficient_scope");
            insufficient_scope_response(&options, &required_scopes)
        }
        Err(AccessTokenVerifyError::InvalidToken(err)) => {
            tracing::debug!(error = %err, "bearer token rejected");
            unauthorized_response(&options)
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
pub fn www_authenticate_header(options: &HttpOptions) -> String {
    let base = &options.public_base_url;
    let scopes = options.external_as.required_scopes.join(" ");
    format!(
        r#"Bearer realm="myctx", resource_metadata="{base}/.well-known/oauth-protected-resource/mcp", scope="{scopes}""#
    )
}

fn unauthorized_response(options: &HttpOptions) -> Response {
    let www_auth = www_authenticate_header(options);
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({
            "error": "invalid_token",
            "error_description": "Missing or invalid Bearer access token."
        })),
    )
        .into_response();

    if let Ok(val) = HeaderValue::from_str(&www_auth) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, val);
    }
    add_no_store_headers(&mut resp);
    resp
}

fn access_denied_response(description: &str) -> Response {
    let mut resp = (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "error": "access_denied",
            "error_description": description,
        })),
    )
        .into_response();
    add_no_store_headers(&mut resp);
    resp
}

fn insufficient_scope_response(options: &HttpOptions, required_scopes: &str) -> Response {
    let base = &options.public_base_url;
    let www_auth = format!(
        r#"Bearer realm="myctx", resource_metadata="{base}/.well-known/oauth-protected-resource/mcp", error="insufficient_scope", scope="{required_scopes}""#
    );
    let mut resp = (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "error": "insufficient_scope",
            "error_description": "Bearer access token lacks required scope."
        })),
    )
        .into_response();

    if let Ok(val) = HeaderValue::from_str(&www_auth) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, val);
    }
    add_no_store_headers(&mut resp);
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

async fn protected_resource_metadata(
    State(SignInState { options, oauth }): State<SignInState>,
) -> Response {
    let issuer = match oauth.authorization_server_issuer().await {
        Ok(Some(issuer)) => issuer,
        Ok(None) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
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

// ============================================================================
// GET /oauth/callback (Login / Reauth / Link / Invite)
// ============================================================================

async fn oauth_callback(
    State(SignInState { options, oauth }): State<SignInState>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let cookie = AuthCookie::AuthTx.read(&options, &headers);
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    let mut resp = match complete_callback(&oauth, cookie, user_agent, &q).await {
        Ok(sign_in) => {
            let mut resp = redirect_see_other(&sign_in.return_to);
            if let Some(token) = sign_in.session_token
                && let Ok(mut value) = HeaderValue::from_str(
                    &AuthCookie::WebSession.set(&options, token.as_ref().expose_secret()),
                )
            {
                value.set_sensitive(true);
                resp.headers_mut().append(header::SET_COOKIE, value);
            }
            resp
        }
        Err(CallbackError::Redirect { return_to, error }) => {
            redirect_with_error(&return_to, callback_redirect_flash_code(error))
        }
        Err(CallbackError::Invalid(title, message)) => {
            error_html_response(StatusCode::BAD_REQUEST, title, &message)
        }
        Err(CallbackError::Denied(title, message)) => {
            error_html_response(StatusCode::FORBIDDEN, title, message)
        }
        Err(CallbackError::Failed(title, message)) => {
            error_html_response(StatusCode::INTERNAL_SERVER_ERROR, title, message)
        }
        Err(CallbackError::Account(title, err)) => {
            error_html_response(err.status_code(), title, &err.to_string())
        }
    };
    let clear_tx_cookie = AuthCookie::AuthTx.clear(&options);
    if let Ok(val) = HeaderValue::from_str(&clear_tx_cookie) {
        resp.headers_mut().append(header::SET_COOKIE, val);
    }
    resp
}

// ============================================================================
// POST /oauth/backchannel-logout/{provider_id} (OIDC BCL 1.0)
// ============================================================================

async fn backchannel_logout(
    State(SignInState { oauth, .. }): State<SignInState>,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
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
            tracing::error!(error = %err, "failed applying backchannel logout");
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

// ============================================================================
// Self-Service Invite Redemption (`/invite/{token}`, `POST /invite/accept`)
// ============================================================================

async fn invite_get(
    State(SignInState { options, oauth }): State<SignInState>,
    Path(token): Path<String>,
) -> Response {
    let trimmed = token.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return error_html_response(
            StatusCode::BAD_REQUEST,
            "Invalid invite link",
            "This invite link is malformed.",
        );
    }
    let invite = match oauth.pending_invite(trimmed).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return error_html_response(
                StatusCode::GONE,
                "Invite expired or unavailable",
                "This invite link is invalid, expired, or has already been redeemed.",
            );
        }
        Err(err) => {
            tracing::error!(error = %err, "failed checking invite status");
            return error_html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Server error",
                "Unable to load invite details.",
            );
        }
    };

    let summary = invite.summary();
    let mut eligible_providers = invite.providers().peekable();
    if eligible_providers.peek().is_none() {
        return error_html_response(
            StatusCode::FORBIDDEN,
            "Identity provider unavailable",
            "No configured identity provider matches this invite's allowed issuer.",
        );
    }

    let csrf_token = generate_random_token();
    let label = if summary.display_name.trim().is_empty() {
        summary.username.clone()
    } else {
        format!("{} ({})", summary.display_name, summary.username)
    };
    let buttons_html: String = eligible_providers.map(|(id, name)| {
        let pid = escape_html(id);
        let pname = escape_html(name);
        format!(
            r#"<button type="submit" name="provider" value="{pid}" class="btn">Continue with {pname}</button>"#
        )
    }).collect();
    let html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Accept myctx invite</title><style>body{{font-family:system-ui,-apple-system,sans-serif;max-width:460px;margin:64px auto;padding:0 20px;color:#111}}h1{{font-size:1.35rem}}p{{color:#444;line-height:1.5}}.btn{{display:block;width:100%;margin-top:12px;padding:12px 16px;border:0;border-radius:8px;background:#111;color:#fff;font-size:1rem;cursor:pointer}}</style></head><body><h1>Accept myctx invite</h1><p>Sign in to link your account for <strong>{}</strong>. Expires {}.</p><form method="post" action="/invite/accept"><input type="hidden" name="token" value="{}"><input type="hidden" name="csrf" value="{}">{}</form></body></html>"#,
        escape_html(&label),
        escape_html(&format!("{:.0}", summary.expires_at)),
        escape_html(trimmed),
        escape_html(&csrf_token),
        buttons_html
    );

    let mut resp = (StatusCode::OK, html).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
        ),
    );
    if let Ok(val) = HeaderValue::from_str(&AuthCookie::InviteCsrf.set(&options, &csrf_token)) {
        resp.headers_mut().append(header::SET_COOKIE, val);
    }
    add_no_store_headers(&mut resp);
    resp
}

#[derive(Deserialize)]
struct InviteAcceptForm {
    token: Option<String>,
    csrf: Option<String>,
    provider: Option<String>,
}

/// Leaves out both tokens.
impl fmt::Debug for InviteAcceptForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteAcceptForm")
            .field("provider", &self.provider)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for InviteAcceptForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

async fn invite_accept(
    State(SignInState { options, oauth }): State<SignInState>,
    headers: HeaderMap,
    Form(form): Form<InviteAcceptForm>,
) -> Response {
    let clear_csrf = AuthCookie::InviteCsrf.clear(&options);
    let attach_clear = |mut resp: Response| -> Response {
        if let Ok(val) = HeaderValue::from_str(&clear_csrf) {
            resp.headers_mut().append(header::SET_COOKIE, val);
        }
        resp
    };

    let Some(token) = form
        .token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    else {
        return attach_clear(error_html_response(
            StatusCode::BAD_REQUEST,
            "Invalid invite request",
            "Missing invite token.",
        ));
    };
    let Some(submitted_csrf) = form
        .csrf
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
    else {
        return attach_clear(error_html_response(
            StatusCode::BAD_REQUEST,
            "Invalid invite request",
            "Missing CSRF token.",
        ));
    };
    let Some(cookie_csrf) = AuthCookie::InviteCsrf.read(&options, &headers) else {
        return attach_clear(error_html_response(
            StatusCode::BAD_REQUEST,
            "Invalid invite request",
            "Missing CSRF cookie. Reload the invite link and try again.",
        ));
    };
    let csrf_ok = cookie_csrf.len() == submitted_csrf.len()
        && bool::from(cookie_csrf.as_bytes().ct_eq(submitted_csrf.as_bytes()));
    if !csrf_ok {
        return attach_clear(error_html_response(
            StatusCode::FORBIDDEN,
            "CSRF validation failed",
            "Reload the invite link and try again.",
        ));
    }

    let invite = match oauth.pending_invite(token).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return attach_clear(error_html_response(
                StatusCode::GONE,
                "Invite expired or unavailable",
                "This invite link is invalid, expired, or has already been redeemed.",
            ));
        }
        Err(err) => {
            tracing::error!(error = %err, "failed checking invite on accept");
            return attach_clear(error_html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Server error",
                "Unable to process invite.",
            ));
        }
    };

    match invite.begin(form.provider.as_deref()).await {
        Err(InviteError::UnknownProvider) => attach_clear(render_unknown_provider_response()),
        Err(InviteError::MissingIssuer) => attach_clear(error_html_response(
            StatusCode::FORBIDDEN,
            "Identity provider unavailable",
            "No configured identity provider matches this invite's allowed issuer.",
        )),
        Err(InviteError::IssuerMismatch) => attach_clear(error_html_response(
            StatusCode::FORBIDDEN,
            "Identity provider mismatch",
            "This invite link is restricted to a different identity provider.",
        )),
        Ok(start) => {
            let mut resp = redirect_found(&start.authorize_url);
            let set_tx_cookie = AuthCookie::AuthTx.set(&options, &start.tx_token);
            if let Ok(val) = HeaderValue::from_str(&set_tx_cookie) {
                resp.headers_mut().append(header::SET_COOKIE, val);
            }
            attach_clear(resp)
        }
        Err(InviteError::Provider(err)) => {
            tracing::error!(error = %err, "failed initiating invite OIDC flow");
            attach_clear(error_html_response(
                StatusCode::BAD_GATEWAY,
                "Identity provider unavailable",
                "Failed to initiate sign-in with identity provider.",
            ))
        }
    }
}

// ============================================================================
// Response & Redirect Utilities
// ============================================================================

/// Render the self-contained HTML provider-chooser page for `/login` when multiple
/// OIDC providers are configured and `?provider=` was omitted.
pub fn render_web_provider_chooser_response(
    options: &HttpOptions,
    return_to: &str,
    fresh: bool,
) -> Response {
    let safe_return = sanitize_web_return_to(return_to);
    let choices: Vec<(String, String)> = options
        .providers
        .iter()
        .map(|p| {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            ser.append_pair("provider", p.id.as_str());
            if safe_return != "/" {
                ser.append_pair("return_to", &safe_return);
            }
            if fresh {
                ser.append_pair("fresh", "1");
            }
            let href = format!("/login?{}", ser.finish());
            (p.display_name.clone(), href)
        })
        .collect();
    provider_chooser_html_response(
        "Sign in to myctx",
        "Choose an identity provider to sign in to the myctx console.",
        &choices,
    )
}

/// Render an HTTP 400 HTML error page for an unknown `?provider=` query parameter.
pub fn render_unknown_provider_response() -> Response {
    error_html_response(
        StatusCode::BAD_REQUEST,
        "Unknown identity provider",
        "The requested identity provider is not configured on this server.",
    )
}
const fn callback_redirect_flash_code(error: CallbackRedirectError) -> ConsoleFlashError {
    match error {
        CallbackRedirectError::SignInCanceled => ConsoleFlashError::SignInCanceled,
        CallbackRedirectError::SignInFailed => ConsoleFlashError::SignInFailed,
        CallbackRedirectError::MissingAuthCode => ConsoleFlashError::MissingAuthCode,
        CallbackRedirectError::ProviderUnreachable => ConsoleFlashError::ProviderUnreachable,
        CallbackRedirectError::ProviderConfigError => ConsoleFlashError::ProviderConfigError,
        CallbackRedirectError::ProviderAuthError => ConsoleFlashError::ProviderAuthError,
        CallbackRedirectError::TokenExchangeFailed => ConsoleFlashError::TokenExchangeFailed,
        CallbackRedirectError::MissingIdToken => ConsoleFlashError::MissingIdToken,
        CallbackRedirectError::IdTokenInvalid => ConsoleFlashError::IdTokenInvalid,
        CallbackRedirectError::SignInInterrupted => ConsoleFlashError::SignInInterrupted,
        CallbackRedirectError::UserLookupFailed => ConsoleFlashError::UserLookupFailed,
        CallbackRedirectError::SessionCreateFailed => ConsoleFlashError::SessionCreateFailed,
    }
}

fn redirect_with_error(return_to: &str, code: ConsoleFlashError) -> Response {
    let safe = sanitize_web_return_to(return_to);
    let (base, fragment) = match safe.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (safe.as_str(), None),
    };
    let sep = if base.contains('?') { '&' } else { '?' };
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("err", code.as_str());
    let target = match fragment {
        Some(f) if !f.is_empty() => format!("{base}{sep}{}#{f}", ser.finish()),
        _ => format!("{base}{sep}{}", ser.finish()),
    };
    redirect_see_other(&target)
}

fn json_error(status: StatusCode, error: &str, description: &str) -> Response {
    let mut resp = (
        status,
        Json(serde_json::json!({
            "error": error,
            "error_description": description,
        })),
    )
        .into_response();
    add_no_store_headers(&mut resp);
    resp
}

fn error_html_response(status: StatusCode, title: &str, message: &str) -> Response {
    let html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{}</title><style>body{{font-family:system-ui,-apple-system,sans-serif;max-width:460px;margin:64px auto;padding:0 20px;color:#111}}h1{{font-size:1.35rem}}p{{color:#444;line-height:1.5}}a{{color:#111}}</style></head><body><h1>{}</h1><p>{}</p><p><a href="/">Return to myctx</a></p></body></html>"#,
        escape_html(title),
        escape_html(title),
        escape_html(message)
    );
    let mut resp = (status, html).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        ),
    );
    add_no_store_headers(&mut resp);
    resp
}

fn provider_chooser_html_response(
    title: &str,
    subtitle: &str,
    options: &[(String, String)],
) -> Response {
    let links: String = options
        .iter()
        .map(|(name, href)| {
            format!(
                r#"<a class="btn" href="{}">Continue with {}</a>"#,
                escape_html(href),
                escape_html(name)
            )
        })
        .collect();
    let html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{}</title><style>body{{font-family:system-ui,-apple-system,sans-serif;max-width:460px;margin:64px auto;padding:0 20px;color:#111}}h1{{font-size:1.35rem}}p{{color:#444;line-height:1.5}}.btn{{display:block;text-align:center;text-decoration:none;margin-top:12px;padding:12px 16px;border-radius:8px;background:#111;color:#fff;font-size:1rem}}</style></head><body><h1>{}</h1><p>{}</p>{}</body></html>"#,
        escape_html(title),
        escape_html(title),
        escape_html(subtitle),
        links
    );
    let mut resp = (StatusCode::OK, html).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        ),
    );
    add_no_store_headers(&mut resp);
    resp
}

fn redirect_with_status(status: StatusCode, location: &str) -> Response {
    let Ok(loc) = HeaderValue::from_str(location) else {
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Invalid redirect target.",
        );
    };
    let mut resp = status.into_response();
    resp.headers_mut().insert(header::LOCATION, loc);
    add_no_store_headers(&mut resp);
    resp
}

fn redirect_found(location: &str) -> Response {
    redirect_with_status(StatusCode::FOUND, location)
}

fn redirect_see_other(location: &str) -> Response {
    redirect_with_status(StatusCode::SEE_OTHER, location)
}

#[cfg(test)]
mod return_to_tests {
    use super::*;

    #[test]
    fn redirect_with_error_inserts_err_before_hash_fragment() {
        let resp = redirect_with_error(
            "/?question=01960000-0000-7000-8000-000000000001#records",
            ConsoleFlashError::SignInCanceled,
        );
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let loc = resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok());
        assert_eq!(
            loc,
            Some("/?question=01960000-0000-7000-8000-000000000001&err=sign_in_canceled#records")
        );

        let resp_no_q = redirect_with_error("/#records", ConsoleFlashError::SignInFailed);
        let loc_no_q = resp_no_q
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok());
        assert_eq!(loc_no_q, Some("/?err=sign_in_failed#records"));
    }

    #[test]
    fn callback_redirect_errors_map_to_known_flash_codes() {
        let pairs = [
            (
                CallbackRedirectError::SignInCanceled,
                ConsoleFlashError::SignInCanceled,
            ),
            (
                CallbackRedirectError::SignInFailed,
                ConsoleFlashError::SignInFailed,
            ),
            (
                CallbackRedirectError::MissingAuthCode,
                ConsoleFlashError::MissingAuthCode,
            ),
            (
                CallbackRedirectError::ProviderUnreachable,
                ConsoleFlashError::ProviderUnreachable,
            ),
            (
                CallbackRedirectError::ProviderConfigError,
                ConsoleFlashError::ProviderConfigError,
            ),
            (
                CallbackRedirectError::ProviderAuthError,
                ConsoleFlashError::ProviderAuthError,
            ),
            (
                CallbackRedirectError::TokenExchangeFailed,
                ConsoleFlashError::TokenExchangeFailed,
            ),
            (
                CallbackRedirectError::MissingIdToken,
                ConsoleFlashError::MissingIdToken,
            ),
            (
                CallbackRedirectError::IdTokenInvalid,
                ConsoleFlashError::IdTokenInvalid,
            ),
            (
                CallbackRedirectError::SignInInterrupted,
                ConsoleFlashError::SignInInterrupted,
            ),
            (
                CallbackRedirectError::UserLookupFailed,
                ConsoleFlashError::UserLookupFailed,
            ),
            (
                CallbackRedirectError::SessionCreateFailed,
                ConsoleFlashError::SessionCreateFailed,
            ),
        ];
        pairs.into_iter().for_each(|(err, expected)| {
            let mapped = callback_redirect_flash_code(err);
            assert_eq!(mapped, expected);
            assert_eq!(
                ConsoleFlashError::from_code(mapped.as_str()),
                Some(expected)
            );
        });
    }
}
