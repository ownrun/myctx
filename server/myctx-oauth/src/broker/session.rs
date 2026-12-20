use anyhow::{Context, Result, anyhow};
use axum::http::StatusCode;
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use cookie::time::Duration as CookieDuration;
use cookie::{Cookie, SameSite};
use myctx_core::config::{DbRole, OidcProviderConfig, ProviderRegistrationMode};
use myctx_core::error::AppError;
use myctx_core::types::{AuthAuditAction, AuthTransactionPurpose, NewAuthTransaction};
use myctx_core::validated::{UserId, Username};
use rand::Rng as _;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use url::Url;
use uuid::Uuid;

use super::OAuthState;
use super::handlers::{
    error_html_response, provider_chooser_html_response, sanitize_web_return_to,
};
use super::oidc::{OidcProviderRuntime, discover_oidc_provider};

pub const WEB_SESSION_COOKIE_NAME: &str = "lc_session";
pub const AUTH_TX_COOKIE_NAME: &str = "lc_tx";
pub const WEB_SESSION_TOKEN_PREFIX: &str = "lc_ws_";
pub const AUTH_TX_TOKEN_PREFIX: &str = "lc_tx_";
pub const AUTH_TX_TTL_SECS: u64 = 300;
pub const INVITE_CSRF_TTL_SECS: u64 = 600;
const SESSION_SLIDING_DEBOUNCE_SECS: i64 = 300;

/// Typed first-party authentication cookies issued by the OIDC RP BFF.
/// Enforces consistent `__Host-` prefix, `Path=/`, `HttpOnly`, `SameSite=Lax`, and `Secure`
/// attributes across HTTPS production and loopback HTTP development.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthCookie {
    WebSession,
    AuthTx,
    InviteCsrf,
}

impl AuthCookie {
    pub const fn name(self, is_https: bool) -> &'static str {
        match (self, is_https) {
            (Self::WebSession, true) => "__Host-lc_session",
            (Self::WebSession, false) => WEB_SESSION_COOKIE_NAME,
            (Self::AuthTx, true) => "__Host-lc_tx",
            (Self::AuthTx, false) => AUTH_TX_COOKIE_NAME,
            (Self::InviteCsrf, true) => "__Host-lc_invite_csrf",
            (Self::InviteCsrf, false) => "lc_invite_csrf",
        }
    }

    pub fn build_set(self, is_https: bool, value: &str, max_age_secs: u64) -> String {
        let max_age = i64::try_from(max_age_secs).unwrap_or(i64::MAX);
        Cookie::build((self.name(is_https), value))
            .http_only(true)
            .same_site(SameSite::Lax)
            .secure(is_https)
            .path("/")
            .max_age(CookieDuration::seconds(max_age))
            .build()
            .to_string()
    }

    pub fn build_clear(self, is_https: bool) -> String {
        self.build_set(is_https, "", 0)
    }
}

/// Per-table deleted row counts returned by `OAuthState::run_prune_expired_auth_rows`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuthPruneCounts {
    pub web_sessions: u64,
    pub auth_transactions: u64,
    pub logout_token_jtis: u64,
}

impl AuthPruneCounts {
    pub fn total(&self) -> u64 {
        self.web_sessions
            .saturating_add(self.auth_transactions)
            .saturating_add(self.logout_token_jtis)
    }
}

pub use myctx_core::types::generate_random_token;

/// Generate 32 random bytes from OS CSPRNG.
pub fn generate_random_bytes_32() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    bytes
}

/// SHA-256 digest of a raw opaque token/cookie for database storage (`BYTEA` 32 bytes).
pub fn hash_token(raw: &str) -> [u8; 32] {
    let digest = Sha256::digest(raw.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Compute RFC 7636 PKCE `S256` code challenge (`BASE64URL(SHA256(verifier))`).
pub fn compute_pkce_s256(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Encode an `(issuer, subject)` pair into an opaque base64url identity handle (`b64url(issuer|subject)`).
pub fn encode_identity_id(issuer: &str, subject: &str) -> String {
    URL_SAFE_NO_PAD.encode(format!("{issuer}|{subject}"))
}

/// Decode an opaque identity handle (`b64url(issuer|subject)`) back into `(issuer, subject)`.
pub fn decode_identity_id(id: &str) -> Option<(String, String)> {
    let bytes = URL_SAFE_NO_PAD.decode(id.trim()).ok()?;
    let decoded = String::from_utf8(bytes).ok()?;
    let (issuer, subject) = decoded.split_once('|')?;
    if issuer.trim().is_empty() || subject.trim().is_empty() {
        return None;
    }
    Some((issuer.to_string(), subject.to_string()))
}

/// Verified durable browser session identity for Web Console routes (`/` and `/api/*`).
#[derive(Debug, Clone)]
pub struct WebSessionUser {
    pub session_id: Uuid,
    pub user_id: UserId,
    pub db_role: DbRole,
    pub display_name: String,
    pub provider_id: Option<String>,
    pub oidc_issuer: String,
    pub subject: String,
    pub csrf_token: String,
    pub authenticated_at: DateTime<Utc>,
    pub eligibility_checked_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub idle_expires_at: DateTime<Utc>,
    pub absolute_expires_at: DateTime<Utc>,
}

impl WebSessionUser {
    pub fn username(&self) -> &Username {
        &self.db_role
    }

    /// Returns `true` when the session's `authenticated_at` is within `fresh_auth_ttl_secs`.
    pub fn is_fresh(&self, fresh_auth_ttl_secs: u64) -> bool {
        Utc::now() <= self.fresh_auth_until(fresh_auth_ttl_secs)
    }

    /// Timestamp until which this session satisfies fresh-auth checks for sensitive mutations.
    pub fn fresh_auth_until(&self, fresh_auth_ttl_secs: u64) -> DateTime<Utc> {
        self.authenticated_at + Duration::seconds(fresh_auth_ttl_secs as i64)
    }

    /// Constant-time CSRF token verification against the session's persisted secret.
    pub fn verify_csrf(&self, submitted: &str) -> bool {
        let a = self.csrf_token.as_bytes();
        let b = submitted.trim().as_bytes();
        !a.is_empty() && a.len() == b.len() && bool::from(a.ct_eq(b))
    }
}

/// Typed failure returned by `OAuthState::verify_web_session` so Console `/api/*` can distinguish
/// normal unauthenticated requests from stale group-eligibility sessions requiring re-auth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsoleSessionError {
    Unauthorized,
    EligibilityRecheckRequired {
        provider_id: String,
        reauth_url: String,
    },
}

pub async fn begin_oidc_browser_tx(
    state: &OAuthState,
    provider: &OidcProviderRuntime,
    purpose: AuthTransactionPurpose,
    return_to: &str,
    invite_token_hash: Option<[u8; 32]>,
    link_user_id: Option<UserId>,
    require_fresh_auth: bool,
) -> Result<(String, String)> {
    let safe_return = sanitize_web_return_to(return_to);
    let doc = discover_oidc_provider(state, provider).await?;

    let raw_tx = format!("{AUTH_TX_TOKEN_PREFIX}{}", generate_random_token());
    let tx_hash = hash_token(&raw_tx);
    let upstream_state = generate_random_token();
    let state_hash = hash_token(&upstream_state);
    let upstream_nonce = generate_random_token();
    let upstream_code_verifier = generate_random_token();
    let upstream_code_challenge = compute_pkce_s256(&upstream_code_verifier);
    let expires_at = Utc::now() + Duration::seconds(AUTH_TX_TTL_SECS as i64);

    let new_tx = NewAuthTransaction {
        id: Uuid::now_v7(),
        tx_hash,
        purpose,
        provider_id: provider.config.id_str().to_string(),
        state_hash,
        nonce: upstream_nonce.clone(),
        pkce_verifier: upstream_code_verifier,
        return_to: safe_return,
        invite_token_hash,
        link_user_id,
        require_fresh_auth,
        expires_at,
    };
    let _ = state.repo.create_auth_tx(&new_tx).await?;

    let max_age = require_fresh_auth.then_some(state.config.auth.sessions.fresh_auth_ttl_secs);
    let url = build_oidc_authorize_url(
        state,
        &provider.config,
        &doc.authorization_endpoint,
        &upstream_state,
        &upstream_nonce,
        &upstream_code_challenge,
        max_age,
    )?;
    let set_cookie = state.build_auth_tx_cookie(&raw_tx);
    Ok((url.into(), set_cookie))
}

fn build_oidc_authorize_url(
    state: &OAuthState,
    provider: &OidcProviderConfig,
    authorization_endpoint: &str,
    upstream_state: &str,
    upstream_nonce: &str,
    upstream_code_challenge: &str,
    max_age_secs: Option<u64>,
) -> Result<Url> {
    let base = state.config.server.public_base_url_trimmed();
    let callback = format!("{base}/oauth/callback");
    let scopes = provider.scopes_param();
    let mut url =
        Url::parse(authorization_endpoint).context("invalid OIDC authorization_endpoint URL")?;
    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("client_id", &provider.client_id)
            .append_pair("redirect_uri", &callback)
            .append_pair("response_type", "code")
            .append_pair("scope", &scopes)
            .append_pair("state", upstream_state)
            .append_pair("nonce", upstream_nonce)
            .append_pair("code_challenge", upstream_code_challenge)
            .append_pair("code_challenge_method", "S256");
        if let Some(max_age) = max_age_secs {
            qp.append_pair("max_age", &max_age.to_string());
        }
    }
    Ok(url)
}

impl OAuthState {
    /// Start an OIDC PKCE browser login (or fresh re-auth) using the default provider.
    pub async fn begin_web_login(&self, return_to: &str, fresh: bool) -> Result<(String, String)> {
        let provider = self.default_provider();
        let purpose = if fresh {
            AuthTransactionPurpose::Reauth
        } else {
            AuthTransactionPurpose::Login
        };
        begin_oidc_browser_tx(self, &provider, purpose, return_to, None, None, fresh).await
    }

    /// Start an OIDC PKCE browser login (or fresh re-auth) for a specific `provider_id`.
    pub async fn begin_web_login_for_provider(
        &self,
        provider_id: &str,
        return_to: &str,
        fresh: bool,
    ) -> Result<(String, String)> {
        let provider = self
            .resolve_provider(provider_id)
            .ok_or_else(|| anyhow!("unknown OIDC provider: {provider_id}"))?;
        let purpose = if fresh {
            AuthTransactionPurpose::Reauth
        } else {
            AuthTransactionPurpose::Login
        };
        begin_oidc_browser_tx(self, &provider, purpose, return_to, None, None, fresh).await
    }

    /// Start an OIDC PKCE identity-linking transaction bound to `user_id`.
    pub async fn begin_identity_link(
        &self,
        user_id: UserId,
        provider_id: &str,
        return_to: &str,
    ) -> Result<(String, String)> {
        let provider = self
            .resolve_provider(provider_id)
            .ok_or_else(|| anyhow!("unknown OIDC provider: {provider_id}"))?;
        begin_oidc_browser_tx(
            self,
            &provider,
            AuthTransactionPurpose::Link,
            return_to,
            None,
            Some(user_id),
            false,
        )
        .await
    }

    /// Render the self-contained HTML provider-chooser page for `/login` when multiple
    /// OIDC providers are configured and `?provider=` was omitted.
    pub fn render_web_provider_chooser_response(&self, return_to: &str, fresh: bool) -> Response {
        let safe_return = sanitize_web_return_to(return_to);
        let options: Vec<(String, String)> = self
            .providers
            .iter()
            .map(|p| {
                let mut ser = url::form_urlencoded::Serializer::new(String::new());
                ser.append_pair("provider", p.config.id_str());
                if safe_return != "/" {
                    ser.append_pair("return_to", &safe_return);
                }
                if fresh {
                    ser.append_pair("fresh", "1");
                }
                let href = format!("/login?{}", ser.finish());
                (p.config.display_name.clone(), href)
            })
            .collect();
        provider_chooser_html_response(
            "Sign in to myctx",
            "Choose an identity provider to sign in to the myctx console.",
            &options,
        )
    }

    /// Render an HTTP 400 HTML error page for an unknown `?provider=` query parameter.
    pub fn render_unknown_provider_response(&self) -> Response {
        error_html_response(
            StatusCode::BAD_REQUEST,
            "Unknown identity provider",
            "The requested identity provider is not configured on this server.",
        )
    }

    /// Verify an opaque Console BFF session cookie (`lc_ws_...`), enforce idle/absolute expiry,
    /// live user + identity status, `tokens_valid_after` against the session's `created_at`,
    /// group eligibility recheck TTL, and debounced 5-minute sliding extension.
    pub async fn verify_web_session(
        &self,
        raw_token: &str,
    ) -> std::result::Result<WebSessionUser, ConsoleSessionError> {
        let trimmed = raw_token.trim();
        if !trimmed.starts_with(WEB_SESSION_TOKEN_PREFIX) {
            return Err(ConsoleSessionError::Unauthorized);
        }
        let token_hash = hash_token(trimmed);
        let Some(session) = self
            .repo
            .lookup_web_session(&token_hash)
            .await
            .map_err(|_| ConsoleSessionError::Unauthorized)?
        else {
            return Err(ConsoleSessionError::Unauthorized);
        };

        let now = Utc::now();
        if session.revoked_at.is_some()
            || session.idle_expires_at <= now
            || session.absolute_expires_at <= now
        {
            return Err(ConsoleSessionError::Unauthorized);
        }

        let Some(identity) = self
            .repo
            .lookup_user_identity(
                session.user_id,
                &session.identity_issuer,
                &session.identity_subject,
            )
            .await
            .map_err(|_| ConsoleSessionError::Unauthorized)?
        else {
            return Err(ConsoleSessionError::Unauthorized);
        };

        // Mint time, not IdP `auth_time`: a reused IdP session keeps its old `auth_time`, which
        // made every sign-in after a revocation dead on arrival. Fresh-auth still uses `auth_time`.
        if let Some(cutoff) = identity.effective_tokens_valid_after()
            && session.created_at < cutoff
        {
            return Err(ConsoleSessionError::Unauthorized);
        }

        let provider = self.resolve_provider_by_issuer(&session.identity_issuer);
        let provider_id = provider.as_ref().map(|p| p.config.id_str().to_string());

        // Enforce continuing group eligibility recheck TTL for `registration = "group"` providers.
        if let Some(ref prov) = provider
            && prov.config.registration == ProviderRegistrationMode::Group
        {
            let recheck_secs = self.config.auth.sessions.eligibility_recheck_ttl_secs as i64;
            if (now - session.eligibility_checked_at).num_seconds() > recheck_secs {
                let pid = prov.config.id_str().to_string();
                let reauth_url = format!("/login?provider={pid}");
                return Err(ConsoleSessionError::EligibilityRecheckRequired {
                    provider_id: pid,
                    reauth_url,
                });
            }
        }

        // Debounced 5-minute sliding extension (NEVER touches authenticated_at or eligibility_checked_at).
        let mut last_seen_at = session.last_seen_at;
        let mut idle_expires_at = session.idle_expires_at;
        if (now - session.last_seen_at).num_seconds() >= SESSION_SLIDING_DEBOUNCE_SECS {
            let next_idle = (now
                + Duration::seconds(self.config.auth.sessions.idle_ttl_secs as i64))
            .min(session.absolute_expires_at);
            self.repo
                .touch_web_session_row(session.id, now, next_idle)
                .await;
            last_seen_at = now;
            idle_expires_at = next_idle;
        }

        Ok(WebSessionUser {
            session_id: session.id,
            user_id: identity.user.user_id,
            db_role: identity.user.username,
            display_name: identity.user.display_name,
            provider_id,
            oidc_issuer: identity.issuer,
            subject: identity.subject,
            csrf_token: URL_SAFE_NO_PAD.encode(session.csrf_secret),
            authenticated_at: session.authenticated_at,
            eligibility_checked_at: session.eligibility_checked_at,
            last_seen_at,
            idle_expires_at,
            absolute_expires_at: session.absolute_expires_at,
        })
    }

    /// Revoke the current browser session, record `SessionLogout` audit, and optionally return an
    /// RP-Initiated Logout redirect URL if the session's provider enables `rp_initiated_logout`.
    pub async fn logout_web_session(&self, raw_token: &str) -> Result<Option<String>> {
        let trimmed = raw_token.trim();
        if !trimmed.starts_with(WEB_SESSION_TOKEN_PREFIX) {
            return Ok(None);
        }
        let token_hash = hash_token(trimmed);
        let Some(session) = self.repo.lookup_web_session(&token_hash).await? else {
            return Ok(None);
        };
        let _ = self.repo.revoke_web_session_by_id(session.id).await?;
        let provider = self.resolve_provider_by_issuer(&session.identity_issuer);
        let provider_id = provider.as_ref().map(|p| p.config.id_str());

        self.repo
            .record_auth_audit(
                Some(session.user_id),
                AuthAuditAction::SessionLogout,
                "console-ui",
                provider_id,
                Some(session.id),
                serde_json::json!({}),
            )
            .await;

        if let Some(prov) = provider
            && prov.config.rp_initiated_logout
            && let Ok(doc) = discover_oidc_provider(self, &prov).await
            && let Some(ref end_session) = doc.end_session_endpoint
            && let Ok(mut url) = Url::parse(end_session)
        {
            let post_logout = format!("{}/", self.config.server.public_base_url_trimmed());
            url.query_pairs_mut()
                .append_pair("client_id", &prov.config.client_id)
                .append_pair("post_logout_redirect_uri", &post_logout);
            return Ok(Some(url.into()));
        }

        Ok(None)
    }

    /// Revoke all sessions and advance user `tokens_valid_after` via `context.revoke_my_sessions()`,
    /// recording `SessionRevokedAll` in `mcp.auth_audit_log`.
    pub async fn logout_all_sessions(&self, session: &WebSessionUser) -> Result<u64> {
        let (count, cutoff) = self.repo.revoke_all_user_sessions(session).await?;

        self.repo
            .record_auth_audit(
                Some(session.user_id),
                AuthAuditAction::SessionRevokedAll,
                "console-ui",
                session.provider_id.as_deref(),
                Some(session.session_id),
                serde_json::json!({ "tokens_valid_after": cutoff.to_rfc3339() }),
            )
            .await;

        Ok(count)
    }

    /// Revoke a single owned browser session (`DELETE /api/auth/sessions/{id}`).
    pub async fn revoke_single_session(
        &self,
        session: &WebSessionUser,
        target_session_id: Uuid,
    ) -> Result<bool> {
        let revoked = self
            .repo
            .revoke_web_session_owned(target_session_id, session.user_id)
            .await?;
        if revoked {
            self.repo
                .record_auth_audit(
                    Some(session.user_id),
                    AuthAuditAction::SessionRevoked,
                    "console-ui",
                    session.provider_id.as_deref(),
                    Some(session.session_id),
                    serde_json::json!({ "revoked_session_id": target_session_id.to_string() }),
                )
                .await;
        }
        Ok(revoked)
    }

    /// Unlink an owned identity by opaque `identity_id` (`b64url(issuer|subject)`).
    pub async fn unlink_identity(
        &self,
        session: &WebSessionUser,
        identity_id: &str,
    ) -> std::result::Result<(), AppError> {
        let Some((issuer, subject)) = decode_identity_id(identity_id) else {
            return Err(AppError::BadRequest(
                "Invalid identity identifier.".to_string(),
            ));
        };
        self.repo
            .unlink_identity_row(session.user_id, &issuer, &subject)
            .await?;
        let provider_id = self
            .resolve_provider_by_issuer(&issuer)
            .map(|p| p.config.id_str().to_string());
        self.repo
            .record_auth_audit(
                Some(session.user_id),
                AuthAuditAction::IdentityUnlinked,
                "console-ui",
                provider_id.as_deref(),
                Some(session.session_id),
                serde_json::json!({ "issuer": issuer }),
            )
            .await;
        Ok(())
    }

    /// Cleanup of expired rows in `mcp.{web_sessions,auth_transactions,logout_token_jtis}`.
    /// Runs each prune independently so a failure on one table does not starve the others,
    /// logs any errors with `tracing::warn!`, and returns an error if any table failed.
    pub async fn run_prune_expired_auth_rows(&self) -> Result<AuthPruneCounts> {
        self.repo.prune_expired_auth_rows().await
    }
}
