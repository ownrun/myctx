use std::fmt::Write as _;
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Form, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{
    Json, Router,
    routing::{get, post},
};
use chrono::{DateTime, Duration, Utc};
use myctx_core::config::{Config, ProviderRegistrationMode};
use myctx_core::db::{IdentityLookupStatus, NewWebSession, ProvisionOidcUserParams};
use myctx_core::http_util::{add_no_store_headers, escape_html, extract_cookie};
use myctx_core::types::{AuthAuditAction, AuthTransactionPurpose, AuthTransactionRecord};
use myctx_core::validated::{OidcEmail, UserId};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::OAuthState;
use super::oidc::{
    AccessTokenVerifyError, JWT_CLOCK_SKEW_SECS, OidcDiscoveryDoc, OidcIdTokenClaims,
    OidcProviderRuntime, OidcTokenResponse, apply_oidc_token_client_auth, build_oidc_request,
    derive_jit_username_and_display, discover_oidc_provider, extract_groups_from_claims,
    read_bounded_json, verified_email, verify_access_token_detailed,
    verify_backchannel_logout_token, verify_oidc_id_token,
};
use super::session::{
    AUTH_TX_TOKEN_PREFIX, WEB_SESSION_TOKEN_PREFIX, begin_oidc_browser_tx,
    generate_random_bytes_32, generate_random_token, hash_token,
};

const MAX_INVITE_BODY_BYTES: usize = 4 * 1024;
const MAX_BCL_BODY_BYTES: usize = 16 * 1024;
const MAX_WEB_RETURN_TO_LEN: usize = 1024;
const MAX_USER_AGENT_CHARS: usize = 256;
const BCL_JTI_RETENTION_SECS: i64 = 86_400;

/// Build the Axum router serving RFC 9728 Protected Resource Metadata, OIDC RP `/oauth/callback`,
/// and OIDC Back-Channel Logout `POST /oauth/backchannel-logout/{provider_id}`.
/// Built-in OAuth AS routes (`/.well-known/oauth-authorization-server`, `/oauth/authorize`,
/// `/oauth/consent`, `/oauth/token`, `/oauth/revoke`, `/oauth/register`) are permanently absent.
pub fn router(state: Arc<OAuthState>) -> Router {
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
pub fn invite_router(state: Arc<OAuthState>) -> Router {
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
    State(state): State<Arc<OAuthState>>,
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
        return unauthorized_response(&state.config);
    };

    match verify_access_token_detailed(&state, &token).await {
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
            insufficient_scope_response(&state.config, &required_scopes)
        }
        Err(AccessTokenVerifyError::InvalidToken(err)) => {
            tracing::debug!(error = %err, "bearer token rejected");
            unauthorized_response(&state.config)
        }
    }
}

/// Format the RFC 9728 / RFC 6750 initial `401 WWW-Authenticate` challenge header value.
/// Advertises `required_scopes` (initial scopes), NOT the full `scopes_supported` list.
pub fn www_authenticate_header(config: &Config) -> String {
    let base = config.server.public_base_url_trimmed();
    let scopes = config.auth.external_as.required_scopes_param();
    format!(
        r#"Bearer realm="myctx", resource_metadata="{base}/.well-known/oauth-protected-resource/mcp", scope="{scopes}""#
    )
}

fn unauthorized_response(config: &Config) -> Response {
    let www_auth = www_authenticate_header(config);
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

fn insufficient_scope_response(config: &Config, required_scopes: &str) -> Response {
    let base = config.server.public_base_url_trimmed();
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

async fn protected_resource_metadata(State(state): State<Arc<OAuthState>>) -> Response {
    let ext = &state.config.auth.external_as;
    // RFC 8414 section 3.3 requires the exact issuer from discovery. The
    // slash-trimmed identifier used for account lookups is not a wire value.
    let Some(provider) = state.resolve_provider(ext.provider_id.as_str()) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let Ok(doc) = discover_oidc_provider(&state, &provider).await else {
        let mut resp = StatusCode::SERVICE_UNAVAILABLE.into_response();
        add_no_store_headers(&mut resp);
        return resp;
    };
    let body = ProtectedResourceMetadata {
        resource: state.config.server.mcp_resource_uri(),
        authorization_servers: vec![doc.issuer],
        scopes_supported: ext.scopes_supported.clone(),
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

#[derive(Debug, Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    iss: Option<String>,
    error: Option<String>,
}

struct VerifiedCallbackTx {
    tx: AuthTransactionRecord,
    provider: Arc<OidcProviderRuntime>,
    discovery: OidcDiscoveryDoc,
    upstream_code: String,
}

struct VerifiedCallbackId {
    claims: OidcIdTokenClaims,
    oidc_kid: String,
    authenticated_at: DateTime<Utc>,
    now: DateTime<Utc>,
}

impl VerifiedCallbackId {
    // A linked user signs in by issuer and subject. Only validate email when storing it.
    fn verified_email(&self) -> std::result::Result<Option<OidcEmail>, Response> {
        verified_email(
            self.claims.email.as_deref(),
            self.claims.email_verified.as_ref(),
        )
        .map_err(|err| {
            error_html_response(
                StatusCode::BAD_REQUEST,
                "Invalid verified email",
                &err.to_string(),
            )
        })
    }
}

async fn oauth_callback(
    State(state): State<Arc<OAuthState>>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let mut resp = match oauth_callback_inner(&state, &headers, &q).await {
        Ok(resp) | Err(resp) => resp,
    };
    let clear_tx_cookie = state.build_clear_auth_tx_cookie();
    if let Ok(val) = HeaderValue::from_str(&clear_tx_cookie) {
        resp.headers_mut().append(header::SET_COOKIE, val);
    }
    resp
}

async fn oauth_callback_inner(
    state: &OAuthState,
    headers: &HeaderMap,
    q: &CallbackQuery,
) -> std::result::Result<Response, Response> {
    let ctx = consume_and_validate_callback_tx(state, headers, q).await?;
    let verified = exchange_callback_code_for_claims(state, &ctx).await?;
    let canonical_issuer = ctx.provider.config.issuer_trimmed();

    if ctx.tx.purpose == AuthTransactionPurpose::Link {
        return complete_identity_link_callback(
            state,
            &ctx.tx,
            &ctx.provider,
            canonical_issuer,
            &verified,
        )
        .await;
    }

    enforce_callback_group_gate(&ctx.provider, &verified.claims)?;

    let (user_id, via_label) =
        resolve_callback_user(state, &ctx.tx, &ctx.provider, canonical_issuer, &verified).await?;

    mint_callback_web_session(
        state,
        headers,
        &ctx.tx,
        &ctx.provider,
        canonical_issuer,
        user_id,
        via_label,
        &verified,
    )
    .await
}

async fn consume_and_validate_callback_tx(
    state: &OAuthState,
    headers: &HeaderMap,
    q: &CallbackQuery,
) -> std::result::Result<VerifiedCallbackTx, Response> {
    let Some(upstream_state) = q.state.as_deref().filter(|s| !s.is_empty()) else {
        return Err(error_html_response(
            StatusCode::BAD_REQUEST,
            "Invalid sign-in callback",
            "Missing OIDC state parameter.",
        ));
    };
    let Some(raw_tx_cookie) = extract_cookie(headers, state.auth_tx_cookie_name())
        .filter(|c| c.starts_with(AUTH_TX_TOKEN_PREFIX))
    else {
        return Err(error_html_response(
            StatusCode::BAD_REQUEST,
            "Session expired",
            "Missing or expired browser login transaction cookie. Please start sign-in again.",
        ));
    };

    let tx_hash = hash_token(raw_tx_cookie);
    let state_hash = hash_token(upstream_state);
    let tx = match state.repo.consume_auth_tx(&tx_hash, &state_hash).await {
        Ok(Some(tx)) => tx,
        Ok(None) => {
            return Err(error_html_response(
                StatusCode::BAD_REQUEST,
                "Expired sign-in request",
                "This sign-in flow has expired or was already completed. Please try again.",
            ));
        }
        Err(err) => {
            tracing::error!(error = %err, "failed consuming auth transaction");
            return Err(error_html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Sign-in error",
                "Failed to verify browser sign-in transaction.",
            ));
        }
    };

    let Some(provider) = state.resolve_provider(&tx.provider_id) else {
        return Err(error_html_response(
            StatusCode::BAD_REQUEST,
            "Unknown identity provider",
            "The identity provider for this login flow is no longer configured.",
        ));
    };

    if let Some(raw_iss) = q.iss.as_deref()
        && raw_iss.trim().trim_end_matches('/') != provider.config.issuer_trimmed()
    {
        tracing::warn!(
            provider_id = %provider.config.id,
            "rejected /oauth/callback: RFC 9207 iss mismatch"
        );
        return Err(error_html_response(
            StatusCode::FORBIDDEN,
            "Sign-in rejected",
            "Identity provider issuer parameter did not match.",
        ));
    }

    if let Some(err) = q.error.as_deref() {
        let msg = if err == "access_denied" {
            "Sign-in was canceled or denied."
        } else {
            "Upstream sign-in failed."
        };
        return Err(redirect_with_error(&tx.return_to, msg));
    }

    let Some(upstream_code) = q.code.as_deref().filter(|s| !s.is_empty()) else {
        return Err(redirect_with_error(
            &tx.return_to,
            "Missing upstream authorization code.",
        ));
    };

    let discovery = match discover_oidc_provider(state, &provider).await {
        Ok(doc) => doc,
        Err(err) => {
            tracing::error!(provider_id = %provider.config.id, error = %err, "OIDC discovery failed");
            return Err(redirect_with_error(
                &tx.return_to,
                "Failed to contact identity provider.",
            ));
        }
    };

    if discovery.authorization_response_iss_parameter_supported == Some(true) && q.iss.is_none() {
        tracing::warn!(
            provider_id = %provider.config.id,
            "rejected /oauth/callback: RFC 9207 iss missing despite provider advertising support"
        );
        return Err(error_html_response(
            StatusCode::FORBIDDEN,
            "Sign-in rejected",
            "Identity provider issuer parameter was missing.",
        ));
    }

    Ok(VerifiedCallbackTx {
        tx,
        provider,
        discovery,
        upstream_code: upstream_code.to_string(),
    })
}

async fn exchange_callback_code_for_claims(
    state: &OAuthState,
    ctx: &VerifiedCallbackTx,
) -> std::result::Result<VerifiedCallbackId, Response> {
    let callback_uri = format!(
        "{}/oauth/callback",
        state.config.server.public_base_url_trimmed()
    );
    let token_req = match build_oidc_request(
        &state.http_client,
        &ctx.provider.config,
        reqwest::Method::POST,
        &ctx.discovery.token_endpoint,
    ) {
        Ok(r) => r,
        Err(err) => {
            tracing::error!(provider_id = %ctx.provider.config.id, error = %err, "token request build failed");
            return Err(redirect_with_error(
                &ctx.tx.return_to,
                "Upstream IdP configuration error.",
            ));
        }
    };

    let (token_req, form_body) = {
        let mut form_ser = url::form_urlencoded::Serializer::new(String::new());
        form_ser
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", &ctx.upstream_code)
            .append_pair("redirect_uri", &callback_uri)
            .append_pair("code_verifier", &ctx.tx.pkce_verifier);
        match apply_oidc_token_client_auth(
            token_req,
            &mut form_ser,
            &ctx.provider.config,
            ctx.provider.client_secret.as_ref(),
        ) {
            Ok(req) => (req, Zeroizing::new(form_ser.finish())),
            Err(err) => {
                tracing::error!(provider_id = %ctx.provider.config.id, error = %err, "token client auth failed");
                return Err(redirect_with_error(
                    &ctx.tx.return_to,
                    "Upstream IdP client authentication error.",
                ));
            }
        }
    };

    let upstream_resp = match token_req
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form_body.as_bytes().to_vec())
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            tracing::error!(provider_id = %ctx.provider.config.id, error = %err, "token endpoint unreachable");
            return Err(redirect_with_error(
                &ctx.tx.return_to,
                "Failed to contact identity provider.",
            ));
        }
    };

    let token_body: OidcTokenResponse = match read_bounded_json(
        upstream_resp,
        "OIDC token response",
    )
    .await
    {
        Ok(b) => b,
        Err(err) => {
            tracing::warn!(provider_id = %ctx.provider.config.id, error = %err, "OIDC token exchange failed");
            return Err(redirect_with_error(
                &ctx.tx.return_to,
                "Identity provider rejected authorization code.",
            ));
        }
    };

    let Some(id_token) = token_body.id_token.as_deref() else {
        return Err(redirect_with_error(
            &ctx.tx.return_to,
            "Identity provider response missing id_token.",
        ));
    };

    let (id_claims, oidc_kid) = match verify_oidc_id_token(
        state,
        &ctx.provider,
        &ctx.discovery.jwks_uri,
        id_token,
        &ctx.tx.nonce,
    )
    .await
    {
        Ok(c) => c,
        Err(err) => {
            tracing::warn!(provider_id = %ctx.provider.config.id, error = %err, "OIDC id_token verification failed");
            return Err(redirect_with_error(
                &ctx.tx.return_to,
                "Identity token verification failed.",
            ));
        }
    };

    let now = Utc::now();
    // Strict fresh-auth check: when `require_fresh_auth = true` (from `/login?fresh=1`),
    // `auth_time` MUST be present and recent (NEVER falls back to `iat`).
    let authenticated_at = if ctx.tx.require_fresh_auth {
        let Some(auth_time_ts) = id_claims.auth_time else {
            tracing::warn!(
                provider_id = %ctx.provider.config.id,
                "rejected fresh re-auth callback: id_token missing auth_time claim"
            );
            return Err(error_html_response(
                StatusCode::FORBIDDEN,
                "Fresh authentication required",
                "The identity provider did not confirm a recent authentication timestamp (auth_time).",
            ));
        };
        let max_age = (state.config.auth.sessions.fresh_auth_ttl_secs + JWT_CLOCK_SKEW_SECS) as i64;
        if now.timestamp() - auth_time_ts > max_age {
            return Err(error_html_response(
                StatusCode::FORBIDDEN,
                "Fresh authentication required",
                "Your sign-in was not recent enough. Please authenticate again.",
            ));
        }
        DateTime::from_timestamp(auth_time_ts, 0)
            .map(|ts| ts.min(now))
            .unwrap_or(now)
    } else {
        id_claims
            .auth_time
            .and_then(|ts| DateTime::from_timestamp(ts, 0))
            .map(|ts| ts.min(now))
            .unwrap_or(now)
    };

    Ok(VerifiedCallbackId {
        claims: id_claims,
        oidc_kid,
        authenticated_at,
        now,
    })
}

async fn complete_identity_link_callback(
    state: &OAuthState,
    tx: &AuthTransactionRecord,
    provider: &OidcProviderRuntime,
    canonical_issuer: &str,
    verified: &VerifiedCallbackId,
) -> std::result::Result<Response, Response> {
    let Some(link_user_id) = tx.link_user_id else {
        return Err(error_html_response(
            StatusCode::BAD_REQUEST,
            "Invalid link request",
            "Missing target user for identity link transaction.",
        ));
    };
    let email = verified.verified_email()?;
    if let Err(err) = state
        .repo
        .link_identity_row(
            link_user_id,
            canonical_issuer,
            &verified.claims.sub,
            email.as_ref().map_or("", OidcEmail::as_str),
            email.is_some(),
        )
        .await
    {
        return Err(error_html_response(
            err.status_code(),
            "Unable to link identity",
            &err.to_string(),
        ));
    }
    state
        .repo
        .record_auth_audit(
            Some(link_user_id),
            AuthAuditAction::IdentityLinked,
            "console-ui",
            Some(provider.config.id_str()),
            None,
            serde_json::json!({ "issuer": canonical_issuer, "oidc_kid": verified.oidc_kid }),
        )
        .await;
    Ok(redirect_see_other(&tx.return_to))
}

fn enforce_callback_group_gate(
    provider: &OidcProviderRuntime,
    id_claims: &OidcIdTokenClaims,
) -> std::result::Result<(), Response> {
    if provider.config.registration == ProviderRegistrationMode::Group {
        let token_groups =
            extract_groups_from_claims(&id_claims.extra, &provider.config.groups_claim);
        if !provider.config.matches_allowed_groups(&token_groups) {
            tracing::warn!(
                provider_id = %provider.config.id,
                groups_claim = %provider.config.groups_claim,
                "OIDC login denied: account is not in an allowed group"
            );
            return Err(error_html_response(
                StatusCode::FORBIDDEN,
                "Group membership required",
                "Your account is not a member of an authorized group for this server.",
            ));
        }
    }
    Ok(())
}

async fn resolve_callback_user(
    state: &OAuthState,
    tx: &AuthTransactionRecord,
    provider: &OidcProviderRuntime,
    canonical_issuer: &str,
    verified: &VerifiedCallbackId,
) -> std::result::Result<(UserId, &'static str), Response> {
    if tx.purpose == AuthTransactionPurpose::Invite {
        let Some(invite_hash) = tx.invite_token_hash else {
            return Err(error_html_response(
                StatusCode::BAD_REQUEST,
                "Invalid invite request",
                "Missing invite token binding.",
            ));
        };
        let email = verified.verified_email()?;
        let redeemed = match state
            .repo
            .redeem_invite_row(
                &invite_hash,
                canonical_issuer,
                &verified.claims.sub,
                email.as_ref().map_or("", OidcEmail::as_str),
                email.is_some(),
            )
            .await
        {
            Ok(u) => u,
            Err(err) => {
                return Err(error_html_response(
                    err.status_code(),
                    "Invite could not be accepted",
                    &err.to_string(),
                ));
            }
        };
        state
            .repo
            .record_auth_audit(
                Some(redeemed.user_id),
                AuthAuditAction::InviteRedeemed,
                "console-ui",
                Some(provider.config.id_str()),
                None,
                serde_json::json!({ "oidc_kid": verified.oidc_kid }),
            )
            .await;
        return Ok((redeemed.user_id, "invite"));
    }

    match state
        .repo
        .lookup_identity_status(canonical_issuer, &verified.claims.sub)
        .await
    {
        Ok(IdentityLookupStatus::Enabled(identity)) => {
            // A sign-in started before a revocation must not mint a session after it.
            if identity
                .effective_tokens_valid_after()
                .is_some_and(|cutoff| tx.created_at < cutoff)
            {
                return Err(redirect_with_error(
                    &tx.return_to,
                    "Sign-in was interrupted by a sign-out. Please sign in again.",
                ));
            }
            state
                .repo
                .touch_identity_login(&identity.issuer, &identity.subject)
                .await;
            Ok((identity.user.user_id, "login"))
        }
        Ok(IdentityLookupStatus::Disabled) => Err(error_html_response(
            StatusCode::FORBIDDEN,
            "Account disabled",
            "This myctx account is disabled.",
        )),
        Ok(IdentityLookupStatus::NotFound) => {
            if !provider.config.allows_jit_provisioning() {
                return Err(error_html_response(
                    StatusCode::FORBIDDEN,
                    "Account not registered",
                    "Your account is not registered on this server. Ask an operator for an invite link.",
                ));
            }
            let email = verified.verified_email()?;
            let (preferred, display) = derive_jit_username_and_display(
                canonical_issuer,
                &verified.claims.sub,
                verified.claims.preferred_username.as_deref(),
                email.as_ref().map(OidcEmail::as_str),
                verified.claims.name.as_deref(),
            )
            .map_err(|err| {
                error_html_response(
                    StatusCode::BAD_REQUEST,
                    "Invalid display name",
                    &err.to_string(),
                )
            })?;
            let params = ProvisionOidcUserParams {
                issuer: canonical_issuer,
                subject: &verified.claims.sub,
                preferred_username: &preferred,
                display_name: &display,
                email: email.as_ref().map_or("", OidcEmail::as_str),
                email_verified: email.is_some(),
                starter_circles: &[],
            };
            match state.repo.provision_oidc_user(&params).await {
                Ok(provisioned) => {
                    if provisioned.created {
                        state
                            .repo
                            .record_auth_audit(
                                Some(provisioned.identity.user.user_id),
                                AuthAuditAction::UserProvisioned,
                                "console-ui",
                                Some(provider.config.id_str()),
                                None,
                                serde_json::json!({ "via": "console", "oidc_kid": verified.oidc_kid }),
                            )
                            .await;
                    }
                    Ok((provisioned.identity.user.user_id, "jit"))
                }
                Err(err) => Err(error_html_response(
                    err.status_code(),
                    "Registration not permitted",
                    &err.to_string(),
                )),
            }
        }
        Err(err) => {
            tracing::error!(error = %err, "failed querying mcp.user_identities");
            Err(redirect_with_error(
                &tx.return_to,
                "Failed to verify user mapping.",
            ))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn mint_callback_web_session(
    state: &OAuthState,
    headers: &HeaderMap,
    tx: &AuthTransactionRecord,
    provider: &OidcProviderRuntime,
    canonical_issuer: &str,
    user_id: UserId,
    via_label: &'static str,
    verified: &VerifiedCallbackId,
) -> std::result::Result<Response, Response> {
    let raw_session_token = format!("{WEB_SESSION_TOKEN_PREFIX}{}", generate_random_token());
    let session_id = Uuid::now_v7();
    let sessions_cfg = state.config.auth.sessions;
    let absolute_expires_at =
        verified.now + Duration::seconds(sessions_cfg.absolute_ttl_secs as i64);
    let idle_expires_at = (verified.now + Duration::seconds(sessions_cfg.idle_ttl_secs as i64))
        .min(absolute_expires_at);
    let user_agent: String = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_USER_AGENT_CHARS)
        .collect();

    let new_session = NewWebSession {
        id: session_id,
        token_hash: hash_token(&raw_session_token),
        user_id,
        identity_issuer: canonical_issuer.to_string(),
        identity_subject: verified.claims.sub.clone(),
        upstream_sid: verified.claims.sid.clone(),
        csrf_secret: generate_random_bytes_32(),
        authenticated_at: verified.authenticated_at,
        eligibility_checked_at: verified.now,
        last_seen_at: verified.now,
        idle_expires_at,
        absolute_expires_at,
        user_agent,
    };
    if let Err(err) = state.repo.insert_web_session(&new_session).await {
        tracing::error!(error = %err, "failed persisting mcp.web_sessions row");
        return Err(redirect_with_error(
            &tx.return_to,
            "Failed to create browser session.",
        ));
    }

    state
        .repo
        .record_auth_audit(
            Some(user_id),
            AuthAuditAction::SessionLogin,
            "console-ui",
            Some(provider.config.id_str()),
            Some(session_id),
            serde_json::json!({
                "via": via_label,
                "oidc_kid": verified.oidc_kid,
                "fresh": tx.require_fresh_auth
            }),
        )
        .await;

    let session_cookie = state.build_web_session_cookie(&raw_session_token);
    let mut resp = redirect_see_other(&tx.return_to);
    if let Ok(val) = HeaderValue::from_str(&session_cookie) {
        resp.headers_mut().append(header::SET_COOKIE, val);
    }
    Ok(resp)
}

// ============================================================================
// POST /oauth/backchannel-logout/{provider_id} (OIDC BCL 1.0)
// ============================================================================

async fn backchannel_logout(
    State(state): State<Arc<OAuthState>>,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let Some(provider) = state.resolve_provider(&provider_id) else {
        let mut resp = StatusCode::NOT_FOUND.into_response();
        add_no_store_headers(&mut resp);
        return resp;
    };
    if !provider.config.backchannel_logout {
        let mut resp = StatusCode::NOT_FOUND.into_response();
        add_no_store_headers(&mut resp);
        return resp;
    }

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

    let discovery = match discover_oidc_provider(&state, &provider).await {
        Ok(doc) => doc,
        Err(err) => {
            tracing::warn!(provider_id = %provider.config.id, error = %err, "BCL discovery failed");
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Unable to verify logout token issuer.",
            );
        }
    };

    let claims = match verify_backchannel_logout_token(
        &state,
        &provider,
        &discovery.jwks_uri,
        &logout_token,
    )
    .await
    {
        Ok(c) => c,
        Err(err) => {
            tracing::warn!(provider_id = %provider.config.id, error = %err, "rejected BCL logout_token");
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Invalid logout_token.",
            );
        }
    };

    let canonical_issuer = provider.config.issuer_trimmed();
    let jti_expires_at = claims
        .exp
        .and_then(|ts| DateTime::from_timestamp(ts + JWT_CLOCK_SKEW_SECS as i64, 0))
        .unwrap_or_else(|| Utc::now() + Duration::seconds(BCL_JTI_RETENTION_SECS));

    match state
        .repo
        .record_bcl_jti(canonical_issuer, claims.jti.trim(), jti_expires_at)
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Replayed logout_token jti.",
            );
        }
        Err(err) => {
            tracing::error!(error = %err, "failed persisting BCL logout_token jti");
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Failed processing logout notification.",
            );
        }
    }

    let mut revoked_sessions = 0u64;
    if let Some(ref sid) = claims.sid
        && !sid.trim().is_empty()
        && let Ok(n) = state
            .repo
            .revoke_sessions_by_sid(canonical_issuer, sid.trim())
            .await
    {
        revoked_sessions = revoked_sessions.saturating_add(n);
    }

    let mut affected_user_id = None;
    if let Some(ref sub) = claims.sub
        && !sub.trim().is_empty()
    {
        let sub_trimmed = sub.trim();
        if let Ok(IdentityLookupStatus::Enabled(id)) = state
            .repo
            .lookup_identity_status(canonical_issuer, sub_trimmed)
            .await
        {
            affected_user_id = Some(id.user.user_id);
        }
        if let Ok(n) = state
            .repo
            .revoke_sessions_by_identity(canonical_issuer, sub_trimmed)
            .await
        {
            revoked_sessions = revoked_sessions.saturating_add(n);
        }
        let _ = state
            .repo
            .advance_identity_tokens_valid_after(canonical_issuer, sub_trimmed)
            .await;
    }

    state
        .repo
        .record_auth_audit(
            affected_user_id,
            AuthAuditAction::BackchannelLogout,
            "backchannel-logout",
            Some(provider.config.id_str()),
            None,
            serde_json::json!({
                "revoked_sessions": revoked_sessions,
                "has_sid": claims.sid.is_some(),
                "has_sub": claims.sub.is_some(),
            }),
        )
        .await;

    let mut resp = StatusCode::OK.into_response();
    add_no_store_headers(&mut resp);
    resp
}

// ============================================================================
// Self-Service Invite Redemption (`/invite/{token}`, `POST /invite/accept`)
// ============================================================================

async fn invite_get(State(state): State<Arc<OAuthState>>, Path(token): Path<String>) -> Response {
    let trimmed = token.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return error_html_response(
            StatusCode::BAD_REQUEST,
            "Invalid invite link",
            "This invite link is malformed.",
        );
    }
    let token_hash = hash_token(trimmed);
    let summary = match state.repo.lookup_pending_invite_summary(&token_hash).await {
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

    let eligible_providers: Vec<&Arc<OidcProviderRuntime>> = match summary.allowed_issuer.as_deref()
    {
        Some(allowed) => {
            let canonical = allowed.trim().trim_end_matches('/');
            state
                .providers
                .iter()
                .filter(|p| p.config.issuer_trimmed() == canonical)
                .collect()
        }
        None => state.providers.iter().collect(),
    };
    if eligible_providers.is_empty() {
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
    let mut buttons_html = String::new();
    for p in eligible_providers {
        let pid = escape_html(p.config.id_str());
        let pname = escape_html(&p.config.display_name);
        let _ = write!(
            &mut buttons_html,
            r#"<button type="submit" name="provider" value="{pid}" class="btn">Continue with {pname}</button>"#
        );
    }
    let html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Accept myctx invite</title><style>body{{font-family:system-ui,-apple-system,sans-serif;max-width:460px;margin:64px auto;padding:0 20px;color:#111}}h1{{font-size:1.35rem}}p{{color:#444;line-height:1.5}}.btn{{display:block;width:100%;margin-top:12px;padding:12px 16px;border:0;border-radius:8px;background:#111;color:#fff;font-size:1rem;cursor:pointer}}</style></head><body><h1>Accept myctx invite</h1><p>Sign in to link your account for <strong>{}</strong>. Expires {}.</p><form method="post" action="/invite/accept"><input type="hidden" name="token" value="{}"><input type="hidden" name="csrf" value="{}">{}</form></body></html>"#,
        escape_html(&label),
        escape_html(&summary.expires_at.to_rfc3339()),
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
    if let Ok(val) = HeaderValue::from_str(&state.build_invite_csrf_cookie(&csrf_token)) {
        resp.headers_mut().append(header::SET_COOKIE, val);
    }
    add_no_store_headers(&mut resp);
    resp
}

#[derive(Debug, Deserialize)]
struct InviteAcceptForm {
    token: Option<String>,
    csrf: Option<String>,
    provider: Option<String>,
}

async fn invite_accept(
    State(state): State<Arc<OAuthState>>,
    headers: HeaderMap,
    Form(form): Form<InviteAcceptForm>,
) -> Response {
    let clear_csrf = state.build_clear_invite_csrf_cookie();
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
    let Some(cookie_csrf) = extract_cookie(&headers, state.invite_csrf_cookie_name()) else {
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

    let token_hash = hash_token(token);
    let summary = match state.repo.lookup_pending_invite_summary(&token_hash).await {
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

    let provider = match form
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        Some(pid) => match state.resolve_provider(pid) {
            Some(p) => p,
            None => return attach_clear(state.render_unknown_provider_response()),
        },
        None => match summary.allowed_issuer.as_deref() {
            Some(iss) => match state.resolve_provider_by_issuer(iss) {
                Some(p) => p,
                None => {
                    return attach_clear(error_html_response(
                        StatusCode::FORBIDDEN,
                        "Identity provider unavailable",
                        "No configured identity provider matches this invite's allowed issuer.",
                    ));
                }
            },
            None => state.default_provider(),
        },
    };

    if let Some(ref allowed) = summary.allowed_issuer
        && allowed.trim().trim_end_matches('/') != provider.config.issuer_trimmed()
    {
        return attach_clear(error_html_response(
            StatusCode::FORBIDDEN,
            "Identity provider mismatch",
            "This invite link is restricted to a different identity provider.",
        ));
    }

    match begin_oidc_browser_tx(
        &state,
        &provider,
        AuthTransactionPurpose::Invite,
        "/",
        Some(token_hash),
        None,
        false,
    )
    .await
    {
        Ok((authorize_url, set_tx_cookie)) => {
            let mut resp = redirect_found(&authorize_url);
            if let Ok(val) = HeaderValue::from_str(&set_tx_cookie) {
                resp.headers_mut().append(header::SET_COOKIE, val);
            }
            attach_clear(resp)
        }
        Err(err) => {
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

pub fn sanitize_web_return_to(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_WEB_RETURN_TO_LEN
        || !trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || trimmed.starts_with("/\\")
        || trimmed.chars().any(char::is_control)
    {
        return "/".to_string();
    }
    trimmed.to_string()
}

fn redirect_with_error(return_to: &str, message: &str) -> Response {
    let safe = sanitize_web_return_to(return_to);
    let (base, fragment) = match safe.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (safe.as_str(), None),
    };
    let sep = if base.contains('?') { '&' } else { '?' };
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("err", message);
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

pub fn error_html_response(status: StatusCode, title: &str, message: &str) -> Response {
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

pub fn provider_chooser_html_response(
    title: &str,
    subtitle: &str,
    options: &[(String, String)],
) -> Response {
    let mut links = String::new();
    for (name, href) in options {
        let _ = write!(
            &mut links,
            r#"<a class="btn" href="{}">Continue with {}</a>"#,
            escape_html(href),
            escape_html(name)
        );
    }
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
            "/?tab=secrets#approval-01960000-0000-7000-8000-000000000001",
            "Sign-in canceled",
        );
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let loc = resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok());
        assert_eq!(
            loc,
            Some(
                "/?tab=secrets&err=Sign-in+canceled#approval-01960000-0000-7000-8000-000000000001"
            )
        );

        let resp_no_q =
            redirect_with_error("/#approval-01960000-0000-7000-8000-000000000001", "Denied");
        let loc_no_q = resp_no_q
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok());
        assert_eq!(
            loc_no_q,
            Some("/?err=Denied#approval-01960000-0000-7000-8000-000000000001")
        );
    }
}
