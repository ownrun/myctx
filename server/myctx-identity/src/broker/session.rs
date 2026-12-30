use std::time::Duration;

use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::SignedDuration;
use jiff::Timestamp;
use myctx_caller::{Caller, ServiceError};
use myctx_secret::{SecretKey, SecretText};
use myctx_types::{
    AUDIT_ACTOR_UI, AuthTransactionPurpose, AuthTxUuid, DbRole, EffectiveScopes, OidcProviderId,
    OidcSubject, ProviderRegistrationMode, SessionUuid, StoredOidcIssuer, TokenHash, UserId,
    Username,
};
use nutype::nutype;
use sha2::{Digest as _, Sha256};
use url::Url;

use crate::SignIns;
use crate::audit::AuthAuditAction;
use crate::broker::OAuthState;
use crate::broker::oidc::{OidcProviderRuntime, discover_oidc_provider};
use crate::db::{self, NewAuthTransaction};
use crate::options::ProviderOptions;

const MAX_WEB_RETURN_TO_LEN: usize = 1024;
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

const WEB_SESSION_TOKEN_PREFIX: &str = "lc_ws_";
const AUTH_TX_TOKEN_PREFIX: &str = "lc_tx_";
pub const AUTH_TX_TTL: Duration = Duration::from_secs(300);
const SESSION_SLIDING_DEBOUNCE: SignedDuration = SignedDuration::from_secs(300);

/// Whoever has it is signed in. Only the browser keeps it, in a cookie. The database has its hash.
#[nutype(constructor(visibility = private), derive(Debug, AsRef))]
pub struct SessionToken(SecretText);

impl SessionToken {
    pub fn generate() -> Self {
        Self::new(SecretText::generate_with_prefix(WEB_SESSION_TOKEN_PREFIX))
    }

    /// `None` if the cookie cannot be one of ours.
    pub fn from_cookie(value: &str) -> Option<Self> {
        with_prefix(WEB_SESSION_TOKEN_PREFIX, value).map(Self::new)
    }

    pub fn hash(&self) -> TokenHash {
        TokenHash::of(self.as_ref().expose())
    }
}

/// Ties a sign-in to the browser that started it. That browser keeps it in a cookie, and the database has its hash.
#[nutype(constructor(visibility = private), derive(Debug, AsRef))]
pub struct AuthTxToken(SecretText);

impl AuthTxToken {
    pub(crate) fn generate() -> Self {
        Self::new(SecretText::generate_with_prefix(AUTH_TX_TOKEN_PREFIX))
    }

    /// `None` if the cookie cannot be one of ours.
    pub fn from_cookie(value: &str) -> Option<Self> {
        with_prefix(AUTH_TX_TOKEN_PREFIX, value).map(Self::new)
    }

    pub(crate) fn hash(&self) -> TokenHash {
        TokenHash::of(self.as_ref().expose())
    }
}

fn with_prefix(prefix: &str, value: &str) -> Option<SecretText> {
    let value = value.trim();
    value.starts_with(prefix).then(|| value.into())
}

/// Makes a [`CsrfToken`]. The database keeps the one of each session.
#[nutype(constructor(visibility = pub(crate)), derive(Debug, AsRef))]
pub struct CsrfSecret(SecretKey<32>);

impl CsrfSecret {
    pub fn generate() -> Self {
        Self::new(SecretKey::generate())
    }

    pub fn token(&self) -> CsrfToken {
        CsrfToken::new(URL_SAFE_NO_PAD.encode(self.as_ref().expose()).into())
    }
}

/// Shows that a request comes from our own page and not from another site.
#[nutype(constructor(visibility = private), derive(Debug, Clone, AsRef, PartialEq))]
pub struct CsrfToken(SecretText);

impl CsrfToken {
    /// What a request sends in a header, a form or a cookie. `None` if it is empty.
    pub fn from_request(value: &str) -> Option<Self> {
        let value = value.trim();
        (!value.is_empty()).then(|| Self::new(value.into()))
    }
}

/// The provider repeats it in its answer, which shows that the answer belongs to this sign-in.
#[nutype(constructor(visibility = pub(crate)), derive(Debug, AsRef, PartialEq))]
pub struct SignInNonce(SecretText);

/// Shows the provider that whoever redeems the code also started the sign-in (PKCE, RFC 7636).
#[nutype(constructor(visibility = pub(crate)), derive(Debug, AsRef))]
pub struct PkceVerifier(SecretText);

impl PkceVerifier {
    /// The hash that the provider gets first, for the method `S256`.
    pub(crate) fn challenge(&self) -> String {
        URL_SAFE_NO_PAD.encode(Sha256::digest(self.as_ref().expose()))
    }
}

/// Where to send the browser to sign in, and the token that ties the answer to that browser. It has no
/// `Debug`, because the address has the state and the nonce of this sign-in.
pub struct SignInStart {
    pub authorize_url: String,
    pub tx_token: AuthTxToken,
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

/// Encode an `(issuer, subject)` pair into an opaque base64url identity handle (`b64url(issuer|subject)`).
pub fn encode_identity_id(issuer: &str, subject: &str) -> String {
    URL_SAFE_NO_PAD.encode(format!("{issuer}|{subject}"))
}

/// Decode an opaque identity handle (`b64url(issuer|subject)`) back into `(issuer, subject)`.
pub fn decode_identity_id(id: &str) -> Option<(String, String)> {
    let bytes = URL_SAFE_NO_PAD.decode(id.trim()).ok()?;
    let decoded = String::from_utf8(bytes).ok()?;
    let (issuer, subject) = decoded.split_once('|')?;
    if issuer.trim().is_empty() || OidcSubject::try_new(subject).is_err() {
        return None;
    }
    Some((issuer.to_string(), subject.to_string()))
}

/// Verified durable browser session identity for Web Console routes (`/` and `/api/*`).
#[derive(Debug, Clone)]
pub struct WebSessionUser {
    pub session_id: SessionUuid,
    pub user_id: UserId,
    pub db_role: DbRole,
    pub display_name: myctx_types::DisplayName,
    pub provider_id: Option<OidcProviderId>,
    pub oidc_issuer: StoredOidcIssuer,
    pub subject: OidcSubject,
    pub csrf_token: CsrfToken,
    pub authenticated_at: Timestamp,
    pub eligibility_checked_at: Timestamp,
    pub last_seen_at: Timestamp,
    pub idle_expires_at: Timestamp,
    pub absolute_expires_at: Timestamp,
}

impl WebSessionUser {
    pub fn username(&self) -> &Username {
        &self.db_role
    }

    /// The person in the console, with all rights.
    #[expect(clippy::disallowed_methods, reason = "a signed-in person")]
    pub fn caller(&self) -> Caller {
        Caller::new(
            self.user_id,
            EffectiveScopes::console_full(),
            AUDIT_ACTOR_UI,
        )
    }

    /// Returns `true` when the session's `authenticated_at` is within `fresh_auth_ttl`.
    pub fn is_fresh(&self, fresh_auth_ttl: Duration) -> bool {
        Timestamp::now() <= self.fresh_auth_until(fresh_auth_ttl)
    }

    /// Timestamp until which this session satisfies fresh-auth checks for sensitive mutations.
    pub fn fresh_auth_until(&self, fresh_auth_ttl: Duration) -> Timestamp {
        let ttl = SignedDuration::try_from(fresh_auth_ttl).unwrap_or(SignedDuration::MAX);
        self.authenticated_at + ttl
    }

    /// Constant-time CSRF token verification against the session's persisted secret.
    pub fn verify_csrf(&self, submitted: &str) -> bool {
        CsrfToken::from_request(submitted).is_some_and(|token| token == self.csrf_token)
    }
}

/// Typed failure returned by `OAuthState::verify_web_session` so Console `/api/*` can distinguish
/// normal unauthenticated requests from stale group-eligibility sessions requiring re-auth.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConsoleSessionError {
    #[error("Unauthorized")]
    Unauthorized,
    #[error("Sign in again to confirm eligibility")]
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
    invite_token_hash: Option<TokenHash>,
    link_user_id: Option<UserId>,
    require_fresh_auth: bool,
) -> Result<SignInStart> {
    let safe_return = sanitize_web_return_to(return_to);
    let doc = discover_oidc_provider(state, provider).await?;

    let tx_token = AuthTxToken::generate();
    let upstream_state = SecretText::generate();
    let auth_tx_ttl = SignedDuration::try_from(AUTH_TX_TTL).unwrap_or(SignedDuration::MAX);
    let expires_at = Timestamp::now() + auth_tx_ttl;

    let new_tx = NewAuthTransaction {
        id: AuthTxUuid::now_v7(),
        tx_hash: tx_token.hash(),
        purpose,
        provider_id: provider.options.id.clone(),
        state_hash: TokenHash::of(upstream_state.expose()),
        nonce: SignInNonce::new(SecretText::generate()),
        pkce_verifier: PkceVerifier::new(SecretText::generate()),
        return_to: safe_return,
        invite_token_hash,
        link_user_id,
        require_fresh_auth,
        expires_at,
    };
    let _ = db::create_auth_transaction(&state.pools, &new_tx)
        .await
        .context("failed creating mcp.auth_transactions row")?;

    let max_age = require_fresh_auth.then_some(state.sessions.fresh_auth_ttl);
    let url = build_oidc_authorize_url(
        state,
        &provider.options,
        &doc.authorization_endpoint,
        upstream_state.expose(),
        new_tx.nonce.as_ref().expose(),
        &new_tx.pkce_verifier.challenge(),
        max_age,
    )?;
    Ok(SignInStart {
        authorize_url: url.into(),
        tx_token,
    })
}

fn build_oidc_authorize_url(
    state: &OAuthState,
    provider: &ProviderOptions,
    authorization_endpoint: &str,
    upstream_state: &str,
    upstream_nonce: &str,
    upstream_code_challenge: &str,
    max_age: Option<Duration>,
) -> Result<Url> {
    let base = &state.public_base_url;
    let callback = format!("{base}/oauth/callback");
    let scopes = provider.scopes.join(" ");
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
        if let Some(max_age) = max_age {
            qp.append_pair("max_age", &max_age.as_secs().to_string());
        }
    }
    Ok(url)
}

impl OAuthState {
    /// Start an OIDC PKCE browser login (or fresh re-auth) using the default provider.
    pub async fn begin_web_login(&self, return_to: &str, fresh: bool) -> Result<SignInStart> {
        let provider = self.default_provider();
        let purpose = if fresh {
            AuthTransactionPurpose::Reauth
        } else {
            AuthTransactionPurpose::Login
        };
        begin_oidc_browser_tx(self, provider, purpose, return_to, None, None, fresh).await
    }

    /// Start an OIDC PKCE browser login (or fresh re-auth) for a specific `provider_id`.
    pub async fn begin_web_login_for_provider(
        &self,
        provider_id: &str,
        return_to: &str,
        fresh: bool,
    ) -> Result<SignInStart> {
        let provider = self
            .resolve_provider(provider_id)
            .ok_or_else(|| anyhow::anyhow!("unknown OIDC provider: {provider_id}"))?;
        let purpose = if fresh {
            AuthTransactionPurpose::Reauth
        } else {
            AuthTransactionPurpose::Login
        };
        begin_oidc_browser_tx(self, provider, purpose, return_to, None, None, fresh).await
    }

    /// Start an OIDC PKCE identity-linking transaction bound to `user_id`.
    pub async fn begin_identity_link(
        &self,
        user_id: UserId,
        provider_id: &str,
        return_to: &str,
    ) -> Result<SignInStart> {
        let provider = self
            .resolve_provider(provider_id)
            .ok_or_else(|| anyhow::anyhow!("unknown OIDC provider: {provider_id}"))?;
        begin_oidc_browser_tx(
            self,
            provider,
            AuthTransactionPurpose::Link,
            return_to,
            None,
            Some(user_id),
            false,
        )
        .await
    }

    /// Verify an opaque Console BFF session cookie (`lc_ws_...`), enforce idle/absolute expiry,
    /// live user + identity status, `tokens_valid_after` against the session's `created_at`,
    /// group eligibility recheck TTL, and debounced 5-minute sliding extension.
    pub async fn verify_web_session(
        &self,
        token: &SessionToken,
    ) -> std::result::Result<WebSessionUser, ConsoleSessionError> {
        let token_hash = token.hash();
        let lookup_failed = |err: anyhow::Error| {
            tracing::error!(error = %format!("{err:#}"), "web session lookup failed");
            ConsoleSessionError::Unauthorized
        };
        let Some(session) = db::lookup_web_session_by_hash(&self.pools, &token_hash)
            .await
            .context("failed looking up mcp.web_sessions row")
            .map_err(lookup_failed)?
        else {
            return Err(ConsoleSessionError::Unauthorized);
        };

        let now = Timestamp::now();
        if session.revoked_at.is_some()
            || session.idle_expires_at <= now
            || session.absolute_expires_at <= now
        {
            return Err(ConsoleSessionError::Unauthorized);
        }

        let Some(identity) = db::lookup_user_identity(
            &self.pools,
            session.user_id,
            &session.identity_issuer,
            &session.identity_subject,
        )
        .await
        .context("failed querying mcp.user_identities by user_id")
        .map_err(lookup_failed)?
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
        let provider_id = provider.as_ref().map(|p| p.options.id.clone());

        // Enforce continuing group eligibility recheck TTL for `registration = "group"` providers.
        if let Some(prov) = provider
            && prov.options.registration == ProviderRegistrationMode::Group
        {
            let recheck_ttl = SignedDuration::try_from(self.sessions.eligibility_recheck_ttl)
                .unwrap_or(SignedDuration::MAX);
            if now.duration_since(session.eligibility_checked_at) > recheck_ttl {
                let pid = prov.options.id.as_str().to_string();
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
        if now.duration_since(session.last_seen_at) >= SESSION_SLIDING_DEBOUNCE {
            let idle_ttl =
                SignedDuration::try_from(self.sessions.idle_ttl).unwrap_or(SignedDuration::MAX);
            let next_idle = (now + idle_ttl).min(session.absolute_expires_at);
            if let Err(err) = db::touch_web_session(&self.pools, session.id, now, next_idle).await {
                tracing::warn!(
                    error = %err,
                    session_id = %session.id,
                    "failed sliding mcp.web_sessions expiry"
                );
            }
            last_seen_at = now;
            idle_expires_at = next_idle;
        }

        Ok(WebSessionUser {
            session_id: session.id,
            user_id: identity.user.user_id,
            db_role: identity.user.username,
            display_name: identity.user.display_name,
            provider_id,
            oidc_issuer: session.identity_issuer,
            subject: session.identity_subject,
            csrf_token: session.csrf_secret.token(),
            authenticated_at: session.authenticated_at,
            eligibility_checked_at: session.eligibility_checked_at,
            last_seen_at,
            idle_expires_at,
            absolute_expires_at: session.absolute_expires_at,
        })
    }

    /// Revoke the current browser session, record `SessionLogout` audit, and optionally return an
    /// RP-Initiated Logout redirect URL if the session's provider enables `rp_initiated_logout`.
    pub async fn logout_web_session(&self, token: &SessionToken) -> Result<Option<String>> {
        let token_hash = token.hash();
        let Some(session) = db::lookup_web_session_by_hash(&self.pools, &token_hash)
            .await
            .context("failed looking up mcp.web_sessions row")?
        else {
            return Ok(None);
        };
        let _ = db::revoke_web_session_by_id(&self.pools, session.id)
            .await
            .context("failed revoking web session")?;
        let provider = self.resolve_provider_by_issuer(&session.identity_issuer);
        let provider_id = provider.as_ref().map(|p| p.options.id.as_str());

        self.record_auth_audit(
            Some(session.user_id),
            AuthAuditAction::SessionLogout,
            "console-ui",
            provider_id,
            Some(session.id),
            serde_json::json!({}),
        )
        .await;

        if let Some(prov) = provider
            && prov.options.rp_initiated_logout
            && let Ok(doc) = discover_oidc_provider(self, prov).await
            && let Some(ref end_session) = doc.end_session_endpoint
            && let Ok(mut url) = Url::parse(end_session)
        {
            let post_logout = format!("{}/", self.public_base_url);
            url.query_pairs_mut()
                .append_pair("client_id", &prov.options.client_id)
                .append_pair("post_logout_redirect_uri", &post_logout);
            return Ok(Some(url.into()));
        }

        Ok(None)
    }

    /// Revoke all sessions and advance user `tokens_valid_after` via `context.revoke_my_sessions()`,
    /// recording `SessionRevokedAll` in `mcp.auth_audit_log`.
    pub async fn logout_all_sessions(&self, session: &WebSessionUser) -> Result<u64> {
        #[expect(clippy::disallowed_methods, reason = "the console, not a worker")]
        let caller = session
            .caller()
            .with_actor("console-ui")
            .with_credential_id(Some(session.session_id.to_string()))
            .with_reason("user requested logout-all");

        let count = db::list_user_web_sessions(&SignIns::new(self.pools.clone()), session.user_id)
            .await
            .map(|v| v.len() as u64)
            .unwrap_or(0);
        let cutoff = db::revoke_my_sessions(&self.pools, &caller)
            .await
            .context("failed executing context.revoke_my_sessions()")?;

        self.record_auth_audit(
            Some(session.user_id),
            AuthAuditAction::SessionRevokedAll,
            "console-ui",
            session.provider_id.as_ref().map(OidcProviderId::as_str),
            Some(session.session_id),
            serde_json::json!({ "tokens_valid_after": cutoff }),
        )
        .await;

        Ok(count)
    }

    /// Revoke a single owned browser session (`DELETE /api/auth/sessions/{id}`).
    pub async fn revoke_single_session(
        &self,
        session: &WebSessionUser,
        target_session_id: SessionUuid,
    ) -> Result<bool> {
        let revoked = db::revoke_web_session(&self.pools, target_session_id, session.user_id)
            .await
            .context("failed revoking owned web session")?;
        if revoked {
            self.record_auth_audit(
                Some(session.user_id),
                AuthAuditAction::SessionRevoked,
                "console-ui",
                session.provider_id.as_ref().map(OidcProviderId::as_str),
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
    ) -> std::result::Result<(), ServiceError> {
        let Some((issuer, subject)) = decode_identity_id(identity_id) else {
            return Err(ServiceError::Invalid(
                "Invalid identity identifier.".to_string(),
            ));
        };
        db::unlink_oidc_identity(&self.pools, session.user_id, &issuer, &subject).await?;
        let provider_id = self
            .resolve_provider_by_issuer(&issuer)
            .map(|p| p.options.id.as_str().to_string());
        self.record_auth_audit(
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
        let mut counts = AuthPruneCounts::default();
        let mut errors: Vec<String> = Vec::new();

        match db::prune_expired_web_sessions(&self.pools).await {
            Ok(n) => counts.web_sessions = n,
            Err(e) => {
                tracing::warn!(error = %e, "failed to prune expired mcp.web_sessions");
                errors.push(format!("mcp.web_sessions: {e}"));
            }
        }
        match db::prune_expired_auth_transactions(&self.pools).await {
            Ok(n) => counts.auth_transactions = n,
            Err(e) => {
                tracing::warn!(error = %e, "failed to prune expired mcp.auth_transactions");
                errors.push(format!("mcp.auth_transactions: {e}"));
            }
        }
        match db::prune_expired_logout_token_jtis(&self.pools).await {
            Ok(n) => counts.logout_token_jtis = n,
            Err(e) => {
                tracing::warn!(error = %e, "failed to prune expired mcp.logout_token_jtis");
                errors.push(format!("mcp.logout_token_jtis: {e}"));
            }
        }

        if errors.is_empty() {
            Ok(counts)
        } else {
            anyhow::bail!(
                "expired auth row pruning encountered {} error(s): {}",
                errors.len(),
                errors.join("; ")
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_token_shows_nothing_and_comes_back_from_the_cookie() -> Result<()> {
        let token = SessionToken::generate();
        let text = token.as_ref().expose();
        assert!(!format!("{token:?}").contains(text));
        let cookie = SessionToken::from_cookie(&format!(" {text} ")).context("our own cookie")?;
        assert_eq!(cookie.hash(), token.hash());
        assert_ne!(SessionToken::generate().hash(), token.hash());
        assert!(SessionToken::from_cookie("lc_tx_other").is_none());
        Ok(())
    }

    #[test]
    fn the_token_of_a_sign_in_is_not_one_of_a_session() -> Result<()> {
        let token = AuthTxToken::generate();
        let text = token.as_ref().expose();
        assert!(!format!("{token:?}").contains(text));
        let cookie = AuthTxToken::from_cookie(text).context("our own cookie")?;
        assert_eq!(cookie.hash(), token.hash());
        assert!(SessionToken::from_cookie(text).is_none());
        assert!(AuthTxToken::from_cookie(SessionToken::generate().as_ref().expose()).is_none());
        Ok(())
    }

    #[test]
    fn an_empty_text_is_no_token_against_forged_requests() -> Result<()> {
        assert!(CsrfToken::from_request("").is_none());
        assert!(CsrfToken::from_request("  ").is_none());
        let token = CsrfSecret::generate().token();
        let sent = format!(" {} ", token.as_ref().expose());
        assert_eq!(
            CsrfToken::from_request(&sent).context("our own token")?,
            token
        );
        Ok(())
    }

    #[test]
    fn no_text_shows_the_token_against_forged_requests() -> Result<()> {
        let now = Timestamp::now();
        let session = WebSessionUser {
            session_id: SessionUuid::now_v7(),
            user_id: UserId::from_non_nil(uuid::Uuid::now_v7())?,
            db_role: DbRole::parse("alice")?,
            display_name: myctx_types::DisplayName::try_new("Alice")?,
            provider_id: None,
            oidc_issuer: StoredOidcIssuer::try_new("https://auth.example.com")?,
            subject: OidcSubject::try_new("alice")?,
            csrf_token: CsrfToken::new("secret".into()),
            authenticated_at: now,
            eligibility_checked_at: now,
            last_seen_at: now,
            idle_expires_at: now,
            absolute_expires_at: now,
        };
        let text = format!("{session:?}");
        assert!(!text.contains("secret"), "{text}");
        Ok(())
    }

    #[test]
    fn the_challenge_of_a_verifier_is_the_one_in_rfc_7636() {
        let verifier = PkceVerifier::new("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".into());
        assert_eq!(
            verifier.challenge(),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn identity_id_roundtrip() {
        let encoded = encode_identity_id("https://auth.example.com/auth/v1", "user-sub-123");
        assert_eq!(
            decode_identity_id(&encoded),
            Some((
                "https://auth.example.com/auth/v1".to_string(),
                "user-sub-123".to_string()
            ))
        );
        assert!(decode_identity_id("not-valid-base64!!!").is_none());
        assert!(decode_identity_id("").is_none());
        assert!(
            decode_identity_id(&encode_identity_id(
                "https://auth.example.com/auth/v1",
                "user-sub-123 "
            ))
            .is_none()
        );
        assert!(
            decode_identity_id(&encode_identity_id(
                "https://auth.example.com/auth/v1",
                " user-sub-123"
            ))
            .is_none()
        );
    }
}
