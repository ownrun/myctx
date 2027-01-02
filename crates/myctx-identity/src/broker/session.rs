use std::time::Duration;

use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::SignedDuration;
use jiff::Timestamp;
use myctx_database::TokenHash;
use myctx_database::auth::audit::{AuthAuditAction, NewAuthAuditEvent};
use myctx_database::auth::backchannel_logout::prune_expired_logout_token_jtis;
use myctx_database::auth::identities::{find_enabled_identity, unlink_my_oidc_identity};
use myctx_database::auth::sessions::{
    find_active_web_session, prune_expired_web_sessions, revoke_my_sessions, revoke_my_web_session,
    touch_web_session,
};
use myctx_database::auth::sign_ins::{
    AuthTransactionPurpose, NewSignIn, PkceVerifier, ReturnTo, SignInNonce, create_sign_in,
    prune_expired_sign_ins,
};
use myctx_database::{Caller, ServiceError};
use myctx_oidc::AuthorizeRequest;
use myctx_types::{
    AUDIT_ACTOR_UI, AUTH_ACTOR_UI, AuthTxUuid, DbRole, EffectiveScopes, OidcProviderId,
    OidcSubject, ProviderRegistrationMode, SessionUuid, StoredOidcIssuer, UserId, Username,
};

use crate::broker::{OAuthState, SignInProvider};
use crate::tokens::{AuthTxToken, CsrfToken, OidcState, SessionToken};

pub const AUTH_TX_TTL: Duration = Duration::from_secs(300);
const SESSION_SLIDING_DEBOUNCE: SignedDuration = SignedDuration::from_secs(300);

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
fn decode_identity_id(id: &str) -> Option<(String, String)> {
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
    pub csrf_token: CsrfToken,
    pub authenticated_at: Timestamp,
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
        self.fresh_auth_until(fresh_auth_ttl)
            .inspect_err(
                |err| tracing::error!(error = %err, "cannot calculate how long sign-in is fresh"),
            )
            .is_ok_and(|until| Timestamp::now() <= until)
    }

    /// Timestamp until which this session satisfies fresh-auth checks for sensitive mutations.
    pub fn fresh_auth_until(&self, fresh_auth_ttl: Duration) -> Result<Timestamp, jiff::Error> {
        self.authenticated_at.checked_add(fresh_auth_ttl)
    }
}

/// A session that can only be signed out. It may need a new check of its groups, so it gives nobody a [`Caller`].
#[derive(Debug, Clone)]
pub struct SessionToEnd(Box<WebSessionUser>);

impl SessionToEnd {
    pub fn user_id(&self) -> UserId {
        self.0.user_id
    }
}

impl From<WebSessionUser> for SessionToEnd {
    fn from(session: WebSessionUser) -> Self {
        Self(Box::new(session))
    }
}

/// Typed failure returned by `OAuthState::verify_web_session` so Console `/api/*` can distinguish
/// normal unauthenticated requests from stale group-eligibility sessions requiring re-auth, and from a database that does
/// not answer.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ConsoleSessionError {
    #[error("Unauthorized")]
    Unauthorized,
    #[error("Sign in again to confirm eligibility")]
    EligibilityRecheckRequired {
        session: SessionToEnd,
        /// Where the person must sign in again.
        provider_id: OidcProviderId,
    },
    /// The session may well be valid, so nobody has to sign in again.
    #[error("Cannot check the session right now")]
    Unavailable,
}

#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error("unknown sign-in provider")]
    UnknownProvider,
    #[error("cannot start a sign-in")]
    Failed(#[from] anyhow::Error),
}

#[derive(Debug, thiserror::Error)]
pub enum UnlinkError {
    #[error(transparent)]
    Database(#[from] ServiceError),
    #[error("Invalid identity identifier.")]
    WrongId,
}

pub async fn begin_oidc_browser_tx(
    state: &OAuthState,
    provider: &SignInProvider,
    purpose: AuthTransactionPurpose,
    return_to: ReturnTo,
    invite_token_hash: Option<TokenHash>,
    link_user_id: Option<UserId>,
    require_fresh_auth: bool,
) -> Result<SignInStart> {
    let tx_token = AuthTxToken::generate();
    let upstream_state = OidcState::generate();
    let auth_tx_ttl = SignedDuration::try_from(AUTH_TX_TTL).unwrap_or(SignedDuration::MAX);
    let expires_at = Timestamp::now() + auth_tx_ttl;

    let new_tx = NewSignIn {
        id: AuthTxUuid::now_v7(),
        tx_hash: tx_token.hash(),
        purpose,
        provider_id: provider.id().clone(),
        state_hash: upstream_state.hash(),
        nonce: SignInNonce::generate(),
        pkce_verifier: PkceVerifier::generate(),
        return_to,
        invite_token_hash,
        link_user_id,
        require_fresh_auth,
        expires_at,
    };
    let authorize_url = provider
        .client
        .authorize_url(&AuthorizeRequest {
            redirect_uri: state.callback_uri(),
            state: upstream_state.as_ref().clone(),
            nonce: new_tx.nonce.as_ref().clone(),
            pkce_verifier: new_tx.pkce_verifier.as_ref().clone(),
            max_age: require_fresh_auth.then_some(state.sessions.fresh_auth_ttl),
        })
        .await?;
    create_sign_in(&state.pools, &new_tx)
        .await
        .context("failed creating mcp.auth_transactions row")?;

    Ok(SignInStart {
        authorize_url: authorize_url.into(),
        tx_token,
    })
}

impl OAuthState {
    /// Start a sign-in at the provider with this ID, or at the default one. With `fresh`, a person who is signed in
    /// shows again who they are.
    pub async fn begin_web_login(
        &self,
        provider_id: Option<&str>,
        return_to: ReturnTo,
        fresh: bool,
    ) -> Result<SignInStart, StartError> {
        let provider = match provider_id {
            Some(id) => self
                .resolve_provider(id)
                .ok_or(StartError::UnknownProvider)?,
            None => self.default_provider(),
        };
        let purpose = if fresh {
            AuthTransactionPurpose::Reauth
        } else {
            AuthTransactionPurpose::Login
        };
        Ok(begin_oidc_browser_tx(self, provider, purpose, return_to, None, None, fresh).await?)
    }

    /// Start a sign-in that adds another identity to this person.
    pub async fn begin_identity_link(
        &self,
        user_id: UserId,
        provider_id: &str,
        return_to: ReturnTo,
    ) -> Result<SignInStart, StartError> {
        let provider = self
            .resolve_provider(provider_id)
            .ok_or(StartError::UnknownProvider)?;
        let purpose = AuthTransactionPurpose::Link;
        let person = Some(user_id);
        Ok(begin_oidc_browser_tx(self, provider, purpose, return_to, None, person, false).await?)
    }

    /// Verify the session cookie of the console (`lc_ws_...`), enforce idle/absolute expiry,
    /// live user + identity status, `tokens_valid_after` against the session's `created_at`,
    /// group eligibility recheck TTL, and debounced 5-minute sliding extension.
    pub async fn verify_web_session(
        &self,
        token: &SessionToken,
    ) -> std::result::Result<WebSessionUser, ConsoleSessionError> {
        let token_hash = token.hash();
        let lookup_failed = |err: anyhow::Error| {
            tracing::error!(error = %format!("{err:#}"), "web session lookup failed");
            ConsoleSessionError::Unavailable
        };
        let Some(session) = find_active_web_session(&self.pools, &token_hash)
            .await
            .context("failed looking up mcp.web_sessions row")
            .map_err(lookup_failed)?
        else {
            return Err(ConsoleSessionError::Unauthorized);
        };

        let now = Timestamp::now();
        let Some(identity) = find_enabled_identity(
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
        let user = WebSessionUser {
            session_id: session.id,
            user_id: identity.user.user_id,
            db_role: identity.user.username,
            display_name: identity.user.display_name,
            provider_id: provider.as_ref().map(|p| p.id().clone()),
            oidc_issuer: session.identity_issuer,
            csrf_token: CsrfToken::of(&session.csrf_secret),
            authenticated_at: session.authenticated_at,
        };

        // Enforce continuing group eligibility recheck TTL for `registration = "group"` providers.
        if let Some(prov) = provider
            && prov.registration == ProviderRegistrationMode::Group
        {
            let recheck_ttl = SignedDuration::try_from(self.sessions.eligibility_recheck_ttl)
                .unwrap_or(SignedDuration::MAX);
            if now.duration_since(session.eligibility_checked_at) > recheck_ttl {
                return Err(ConsoleSessionError::EligibilityRecheckRequired {
                    session: user.into(),
                    provider_id: prov.id().clone(),
                });
            }
        }

        // Debounced 5-minute sliding extension (NEVER touches authenticated_at or eligibility_checked_at).
        if now.duration_since(session.last_seen_at) >= SESSION_SLIDING_DEBOUNCE {
            let idle_expires_at = now.checked_add(self.sessions.idle_ttl).map_err(|err| {
                tracing::error!(error = %err, "cannot calculate the idle session expiry");
                ConsoleSessionError::Unavailable
            })?;
            if let Err(err) = touch_web_session(&self.pools, session.id, now, idle_expires_at).await
            {
                tracing::warn!(
                    error = %format!("{:#}", anyhow::Error::from(err)),
                    session_id = %session.id,
                    "failed sliding mcp.web_sessions expiry"
                );
            }
        }

        Ok(user)
    }

    /// Revoke the current browser session, record `SessionLogout` audit, and optionally return an
    /// RP-Initiated Logout redirect URL if the session's provider enables `rp_initiated_logout`.
    pub async fn logout_web_session(
        &self,
        SessionToEnd(session): &SessionToEnd,
    ) -> Result<Option<String>> {
        let provider = self.resolve_provider_by_issuer(&session.oidc_issuer);
        let event = NewAuthAuditEvent {
            user_id: Some(session.user_id),
            action: AuthAuditAction::SessionLogout,
            actor: AUTH_ACTOR_UI,
            provider_id: provider.map(|p| p.id().as_str()),
            session_id: Some(session.session_id),
            details: serde_json::json!({}),
        };
        // `false` means that somebody else ended it since the check, which is as good.
        revoke_my_web_session(&self.pools, &session.caller(), session.session_id, &event)
            .await
            .with_context(|| format!("failed revoking web session {}", session.session_id))?;

        if let Some(prov) = provider
            && prov.rp_initiated_logout
        {
            let return_to = format!("{}/", self.public_base_url);
            match prov.client.end_session_url(&return_to).await {
                Ok(url) => return Ok(url.map(Into::into)),
                Err(err) => tracing::warn!(
                    provider_id = %prov.id(),
                    error = format!("{err:#}"),
                    "signed out here, but not at the provider"
                ),
            }
        }

        Ok(None)
    }

    /// Revoke all sessions and advance user `tokens_valid_after` via `context.revoke_my_sessions()`.
    pub async fn logout_all_sessions(&self, session: &WebSessionUser) -> Result<()> {
        #[expect(clippy::disallowed_methods, reason = "the console, not a worker")]
        let caller = session
            .caller()
            .with_actor(AUTH_ACTOR_UI)
            .with_credential_id(Some(session.session_id.to_string()))
            .with_reason("user requested logout-all");

        let provider_id = session.provider_id.as_ref().map(OidcProviderId::as_str);
        revoke_my_sessions(&self.pools, &caller, session.session_id, provider_id)
            .await
            .context("failed executing context.revoke_my_sessions()")
    }

    /// Revoke a single owned browser session (`DELETE /api/auth/sessions/{id}`).
    pub async fn revoke_single_session(
        &self,
        session: &WebSessionUser,
        target_session_id: SessionUuid,
    ) -> Result<bool> {
        let event = NewAuthAuditEvent {
            user_id: Some(session.user_id),
            action: AuthAuditAction::SessionRevoked,
            actor: AUTH_ACTOR_UI,
            provider_id: session.provider_id.as_ref().map(OidcProviderId::as_str),
            session_id: Some(session.session_id),
            details: serde_json::json!({ "revoked_session_id": target_session_id.to_string() }),
        };
        revoke_my_web_session(&self.pools, &session.caller(), target_session_id, &event)
            .await
            .context("failed revoking owned web session")
    }

    /// Unlink an owned identity by opaque `identity_id` (`b64url(issuer|subject)`).
    pub async fn unlink_identity(
        &self,
        session: &WebSessionUser,
        identity_id: &str,
    ) -> std::result::Result<(), UnlinkError> {
        let Some((issuer, subject)) = decode_identity_id(identity_id) else {
            return Err(UnlinkError::WrongId);
        };
        unlink_my_oidc_identity(&self.pools, &session.caller(), &issuer, &subject).await?;
        let provider_id = self
            .resolve_provider_by_issuer(&issuer)
            .map(|p| p.id().as_str().to_string());
        self.record_auth_audit(
            Some(session.user_id),
            AuthAuditAction::IdentityUnlinked,
            AUTH_ACTOR_UI,
            provider_id.as_deref(),
            Some(session.session_id),
            serde_json::json!({ "issuer": issuer }),
        )
        .await;
        Ok(())
    }

    /// Delete expired sessions, sign-ins and IDs of logouts. If one of them fails, the others are still deleted.
    pub async fn run_prune_expired_auth_rows(&self) -> Result<AuthPruneCounts> {
        let mut errors = Vec::new();
        let mut count = |table, deleted: Result<u64, ServiceError>| {
            deleted.unwrap_or_else(|err| {
                errors.push(format!("{table}: {:#}", anyhow::Error::from(err)));
                0
            })
        };
        let counts = AuthPruneCounts {
            web_sessions: count("sessions", prune_expired_web_sessions(&self.pools).await),
            auth_transactions: count("sign-ins", prune_expired_sign_ins(&self.pools).await),
            logout_token_jtis: count(
                "IDs of logouts",
                prune_expired_logout_token_jtis(&self.pools).await,
            ),
        };
        anyhow::ensure!(
            errors.is_empty(),
            "cannot delete expired rows: {}",
            errors.join("; ")
        );
        Ok(counts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed_in(authenticated_at: Timestamp) -> Result<WebSessionUser> {
        Ok(WebSessionUser {
            session_id: SessionUuid::now_v7(),
            user_id: UserId::from_non_nil(uuid::Uuid::now_v7())?,
            db_role: DbRole::parse("alice")?,
            display_name: myctx_types::DisplayName::try_new("Alice")?,
            provider_id: None,
            oidc_issuer: StoredOidcIssuer::try_new("https://auth.example.com")?,
            csrf_token: CsrfToken::from_request("secret").context("a token")?,
            authenticated_at,
        })
    }

    #[test]
    fn an_expiry_outside_the_range_does_not_count_as_fresh() -> Result<()> {
        let ttl = Duration::from_secs(1);
        let session = signed_in(Timestamp::MAX.checked_sub(ttl)?)?;
        assert_eq!(session.fresh_auth_until(ttl)?, Timestamp::MAX);
        assert!(session.is_fresh(ttl));
        let too_long = ttl + Duration::from_nanos(1);
        assert!(session.fresh_auth_until(too_long).is_err());
        assert!(!session.is_fresh(too_long));
        Ok(())
    }

    #[test]
    fn no_text_shows_the_token_against_forged_requests() -> Result<()> {
        let session = signed_in(Timestamp::now())?;
        let text = format!("{session:?}");
        assert!(!text.contains("secret"), "{text}");
        Ok(())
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
