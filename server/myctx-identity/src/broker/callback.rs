use std::fmt;

use anyhow::Context as _;
use jiff::SignedDuration;
use jiff::Timestamp;
use myctx_caller::ServiceError;
use myctx_types::{
    AuthTransactionPurpose, OidcEmail, ProviderRegistrationMode, SessionUuid, TokenHash, UserId,
};
use reqwest::header;
use serde::Deserialize;
use zeroize::Zeroizing;

use super::OAuthState;
use super::oidc::{
    JWT_CLOCK_SKEW, OidcDiscoveryDoc, OidcIdTokenClaims, OidcProviderRuntime, OidcTokenResponse,
    apply_oidc_token_client_auth, build_oidc_request, derive_jit_username_and_display,
    discover_oidc_provider, extract_groups_from_claims, read_bounded_json, verified_email,
    verify_oidc_id_token,
};
use super::session::{
    AUTH_TX_TOKEN_PREFIX, WEB_SESSION_TOKEN_PREFIX, generate_random_bytes_32, generate_random_token,
};
use crate::audit::AuthAuditAction;
use crate::db::{
    self, AuthTransactionRecord, IdentityLookupStatus, NewWebSession, ProvisionOidcUserParams,
};

const MAX_USER_AGENT_CHARS: usize = 256;

pub struct SignIn {
    pub return_to: String,
    /// The token of the new session. Missing when an identity was linked to an existing one.
    pub session_token: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallbackRedirectError {
    SignInCanceled,
    SignInFailed,
    MissingAuthCode,
    ProviderUnreachable,
    ProviderConfigError,
    ProviderAuthError,
    TokenExchangeFailed,
    MissingIdToken,
    IdTokenInvalid,
    SignInInterrupted,
    UserLookupFailed,
    SessionCreateFailed,
}

#[derive(Debug, thiserror::Error)]
pub enum CallbackError {
    #[error("Invalid sign-in request")]
    Invalid(&'static str, String),
    #[error("Sign-in denied")]
    Denied(&'static str, &'static str),
    #[error("Sign-in failed")]
    Failed(&'static str, &'static str),
    #[error("Account operation failed")]
    Account(&'static str, #[source] ServiceError),
    #[error("Sign-in requires a redirect")]
    Redirect {
        return_to: String,
        error: CallbackRedirectError,
    },
}

fn retry(return_to: &str, error: CallbackRedirectError) -> CallbackError {
    CallbackError::Redirect {
        return_to: return_to.to_owned(),
        error,
    }
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    iss: Option<String>,
    error: Option<String>,
}

/// Leaves out the code and the state, which finish the sign-in.
impl fmt::Debug for CallbackQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallbackQuery")
            .field("iss", &self.iss)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for CallbackQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

struct VerifiedCallbackTx<'a> {
    tx: AuthTransactionRecord,
    provider: &'a OidcProviderRuntime,
    discovery: OidcDiscoveryDoc,
    upstream_code: String,
}

struct VerifiedCallbackId {
    claims: OidcIdTokenClaims,
    oidc_kid: String,
    authenticated_at: Timestamp,
    now: Timestamp,
}

impl VerifiedCallbackId {
    // A linked user signs in by issuer and subject. Only validate email when storing it.
    fn verified_email(&self) -> Result<Option<OidcEmail>, CallbackError> {
        verified_email(
            self.claims.email.as_deref(),
            self.claims.email_verified.as_ref(),
        )
        .map_err(|err| CallbackError::Invalid("Invalid verified email", err.to_string()))
    }
}

pub async fn complete_callback(
    state: &OAuthState,
    cookie: Option<&str>,
    user_agent: Option<&str>,
    q: &CallbackQuery,
) -> Result<SignIn, CallbackError> {
    let ctx = consume_and_validate_callback_tx(state, cookie, q).await?;
    let verified = exchange_callback_code_for_claims(state, &ctx).await?;
    let canonical_issuer = ctx.provider.options.issuer.as_str();

    if ctx.tx.purpose == AuthTransactionPurpose::Link {
        return complete_identity_link_callback(
            state,
            &ctx.tx,
            ctx.provider,
            canonical_issuer,
            &verified,
        )
        .await;
    }

    enforce_callback_group_gate(ctx.provider, &verified.claims)?;

    let (user_id, via_label) =
        resolve_callback_user(state, &ctx.tx, ctx.provider, canonical_issuer, &verified).await?;

    mint_callback_web_session(state, user_agent, &ctx, user_id, via_label, &verified).await
}

async fn consume_and_validate_callback_tx<'a>(
    state: &'a OAuthState,
    cookie: Option<&str>,
    q: &CallbackQuery,
) -> Result<VerifiedCallbackTx<'a>, CallbackError> {
    let Some(upstream_state) = q.state.as_deref().filter(|s| !s.is_empty()) else {
        return Err(CallbackError::Invalid(
            "Invalid sign-in callback",
            "Missing OIDC state parameter.".to_owned(),
        ));
    };
    let Some(raw_tx_cookie) = cookie.filter(|c| c.starts_with(AUTH_TX_TOKEN_PREFIX)) else {
        return Err(CallbackError::Invalid(
            "Session expired",
            "Missing or expired browser login transaction cookie. Please start sign-in again."
                .to_owned(),
        ));
    };

    let tx_hash = TokenHash::of(raw_tx_cookie);
    let state_hash = TokenHash::of(upstream_state);
    let tx = match db::consume_auth_transaction(&state.pools, &tx_hash, &state_hash)
        .await
        .context("failed consuming mcp.auth_transactions row")
    {
        Ok(Some(tx)) => tx,
        Ok(None) => {
            return Err(CallbackError::Invalid(
                "Expired sign-in request",
                "This sign-in flow has expired or was already completed. Please try again."
                    .to_owned(),
            ));
        }
        Err(err) => {
            tracing::error!(error = %err, "failed consuming auth transaction");
            return Err(CallbackError::Failed(
                "Sign-in error",
                "Failed to verify browser sign-in transaction.",
            ));
        }
    };

    let Some(provider) = state.resolve_provider(&tx.provider_id) else {
        return Err(CallbackError::Invalid(
            "Unknown identity provider",
            "The identity provider for this login flow is no longer configured.".to_owned(),
        ));
    };

    if let Some(raw_iss) = q.iss.as_deref()
        && raw_iss.trim().trim_end_matches('/') != provider.options.issuer.as_str()
    {
        tracing::warn!(
            provider_id = %provider.options.id,
            "rejected /oauth/callback: RFC 9207 iss mismatch"
        );
        return Err(CallbackError::Denied(
            "Sign-in rejected",
            "Identity provider issuer parameter did not match.",
        ));
    }

    if let Some(err) = q.error.as_deref() {
        let code = if err == "access_denied" {
            CallbackRedirectError::SignInCanceled
        } else {
            CallbackRedirectError::SignInFailed
        };
        return Err(retry(&tx.return_to, code));
    }

    let Some(upstream_code) = q.code.as_deref().filter(|s| !s.is_empty()) else {
        return Err(retry(&tx.return_to, CallbackRedirectError::MissingAuthCode));
    };

    let discovery = match discover_oidc_provider(state, provider).await {
        Ok(doc) => doc,
        Err(err) => {
            tracing::error!(provider_id = %provider.options.id, error = %err, "OIDC discovery failed");
            return Err(retry(
                &tx.return_to,
                CallbackRedirectError::ProviderUnreachable,
            ));
        }
    };

    if discovery.authorization_response_iss_parameter_supported == Some(true) && q.iss.is_none() {
        tracing::warn!(
            provider_id = %provider.options.id,
            "rejected /oauth/callback: RFC 9207 iss missing despite provider advertising support"
        );
        return Err(CallbackError::Denied(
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
    ctx: &VerifiedCallbackTx<'_>,
) -> Result<VerifiedCallbackId, CallbackError> {
    let callback_uri = format!("{}/oauth/callback", state.public_base_url);
    let token_req = match build_oidc_request(
        &state.http_client,
        &ctx.provider.options,
        reqwest::Method::POST,
        &ctx.discovery.token_endpoint,
    ) {
        Ok(r) => r,
        Err(err) => {
            tracing::error!(provider_id = %ctx.provider.options.id, error = %err, "token request build failed");
            return Err(retry(
                &ctx.tx.return_to,
                CallbackRedirectError::ProviderConfigError,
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
        match apply_oidc_token_client_auth(token_req, &mut form_ser, &ctx.provider.options) {
            Ok(req) => (req, Zeroizing::new(form_ser.finish())),
            Err(err) => {
                tracing::error!(provider_id = %ctx.provider.options.id, error = %err, "token client auth failed");
                return Err(retry(
                    &ctx.tx.return_to,
                    CallbackRedirectError::ProviderAuthError,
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
            tracing::error!(provider_id = %ctx.provider.options.id, error = %err, "token endpoint unreachable");
            return Err(retry(
                &ctx.tx.return_to,
                CallbackRedirectError::ProviderUnreachable,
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
            tracing::warn!(provider_id = %ctx.provider.options.id, error = %err, "OIDC token exchange failed");
            return Err(retry(
                &ctx.tx.return_to,
                CallbackRedirectError::TokenExchangeFailed,
            ));
        }
    };

    let Some(id_token) = token_body.id_token.as_deref() else {
        return Err(retry(
            &ctx.tx.return_to,
            CallbackRedirectError::MissingIdToken,
        ));
    };

    let (id_claims, oidc_kid) = match verify_oidc_id_token(
        state,
        ctx.provider,
        &ctx.discovery.jwks_uri,
        id_token,
        &ctx.tx.nonce,
    )
    .await
    {
        Ok(c) => c,
        Err(err) => {
            tracing::warn!(provider_id = %ctx.provider.options.id, error = %err, "OIDC id_token verification failed");
            return Err(retry(
                &ctx.tx.return_to,
                CallbackRedirectError::IdTokenInvalid,
            ));
        }
    };

    let now = Timestamp::now();
    // Strict fresh-auth check: when `require_fresh_auth = true` (from `/login?fresh=1`),
    // `auth_time` MUST be present and recent (NEVER falls back to `iat`).
    let authenticated_at = if ctx.tx.require_fresh_auth {
        let Some(auth_time_ts) = id_claims.auth_time else {
            tracing::warn!(
                provider_id = %ctx.provider.options.id,
                "rejected fresh re-auth callback: id_token missing auth_time claim"
            );
            return Err(CallbackError::Denied(
                "Fresh authentication required",
                "The identity provider did not confirm a recent authentication timestamp (auth_time).",
            ));
        };
        let max_age =
            SignedDuration::try_from(state.sessions.fresh_auth_ttl.saturating_add(JWT_CLOCK_SKEW))
                .unwrap_or(SignedDuration::MAX);
        let Ok(auth_time) = Timestamp::from_second(auth_time_ts) else {
            return Err(CallbackError::Denied(
                "Fresh authentication required",
                "Your sign-in was not recent enough. Please authenticate again.",
            ));
        };
        if now.duration_since(auth_time) > max_age {
            return Err(CallbackError::Denied(
                "Fresh authentication required",
                "Your sign-in was not recent enough. Please authenticate again.",
            ));
        }
        auth_time.min(now)
    } else {
        id_claims
            .auth_time
            .and_then(|ts| Timestamp::from_second(ts).ok())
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
) -> Result<SignIn, CallbackError> {
    let Some(link_user_id) = tx.link_user_id else {
        return Err(CallbackError::Invalid(
            "Invalid link request",
            "Missing target user for identity link transaction.".to_owned(),
        ));
    };
    let email = verified.verified_email()?;
    if let Err(err) = db::link_oidc_identity(
        &state.pools,
        link_user_id,
        canonical_issuer,
        &verified.claims.sub,
        email.as_ref().map_or("", OidcEmail::as_str),
        email.is_some(),
    )
    .await
    {
        return Err(CallbackError::Account("Unable to link identity", err));
    }
    state
        .record_auth_audit(
            Some(link_user_id),
            AuthAuditAction::IdentityLinked,
            "console-ui",
            Some(provider.options.id.as_str()),
            None,
            serde_json::json!({ "issuer": canonical_issuer, "oidc_kid": verified.oidc_kid }),
        )
        .await;
    Ok(SignIn {
        return_to: tx.return_to.clone(),
        session_token: None,
    })
}

fn enforce_callback_group_gate(
    provider: &OidcProviderRuntime,
    id_claims: &OidcIdTokenClaims,
) -> Result<(), CallbackError> {
    if provider.options.registration == ProviderRegistrationMode::Group {
        let token_groups =
            extract_groups_from_claims(&id_claims.extra, &provider.options.groups_claim);
        if !provider.options.matches_allowed_groups(&token_groups) {
            tracing::warn!(
                provider_id = %provider.options.id,
                groups_claim = %provider.options.groups_claim,
                "OIDC login denied: account is not in an allowed group"
            );
            return Err(CallbackError::Denied(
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
) -> Result<(UserId, &'static str), CallbackError> {
    if tx.purpose == AuthTransactionPurpose::Invite {
        let Some(invite_hash) = tx.invite_token_hash else {
            return Err(CallbackError::Invalid(
                "Invalid invite request",
                "Missing invite token binding.".to_owned(),
            ));
        };
        let email = verified.verified_email()?;
        let redeemed = match db::redeem_invite(
            &state.pools,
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
                return Err(CallbackError::Account("Invite could not be accepted", err));
            }
        };
        state
            .record_auth_audit(
                Some(redeemed.user_id),
                AuthAuditAction::InviteRedeemed,
                "console-ui",
                Some(provider.options.id.as_str()),
                None,
                serde_json::json!({ "oidc_kid": verified.oidc_kid }),
            )
            .await;
        return Ok((redeemed.user_id, "invite"));
    }

    match db::lookup_identity_status(&state.pools, canonical_issuer, &verified.claims.sub)
        .await
        .context("failed querying mcp.user_identities")
    {
        Ok(IdentityLookupStatus::Enabled(identity)) => {
            // A sign-in started before a revocation must not mint a session after it.
            if identity
                .effective_tokens_valid_after()
                .is_some_and(|cutoff| tx.created_at < cutoff)
            {
                return Err(retry(
                    &tx.return_to,
                    CallbackRedirectError::SignInInterrupted,
                ));
            }
            if let Err(err) =
                db::touch_identity_login(&state.pools, &identity.issuer, &identity.subject).await
            {
                tracing::warn!(error = %err, "failed updating mcp.user_identities.last_login_at");
            }
            Ok((identity.user.user_id, "login"))
        }
        Ok(IdentityLookupStatus::Disabled) => Err(CallbackError::Denied(
            "Account disabled",
            "This myctx account is disabled.",
        )),
        Ok(IdentityLookupStatus::NotFound) => {
            if !provider.options.registration.allows_jit_provisioning() {
                return Err(CallbackError::Denied(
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
            .map_err(|err| CallbackError::Invalid("Invalid display name", err.to_string()))?;
            let params = ProvisionOidcUserParams {
                issuer: canonical_issuer,
                subject: &verified.claims.sub,
                preferred_username: &preferred,
                display_name: &display,
                email: email.as_ref().map_or("", OidcEmail::as_str),
                email_verified: email.is_some(),
                starter_circles: &[],
            };
            match db::provision_oidc_user(&state.pools, &params).await {
                Ok(provisioned) => {
                    if provisioned.created {
                        state
                            .record_auth_audit(
                                Some(provisioned.identity.user.user_id),
                                AuthAuditAction::UserProvisioned,
                                "console-ui",
                                Some(provider.options.id.as_str()),
                                None,
                                serde_json::json!({ "via": "console", "oidc_kid": verified.oidc_kid }),
                            )
                            .await;
                    }
                    Ok((provisioned.identity.user.user_id, "jit"))
                }
                Err(err) => Err(CallbackError::Account("Registration not permitted", err)),
            }
        }
        Err(err) => {
            tracing::error!(error = %err, "failed querying mcp.user_identities");
            Err(retry(
                &tx.return_to,
                CallbackRedirectError::UserLookupFailed,
            ))
        }
    }
}

async fn mint_callback_web_session(
    state: &OAuthState,
    user_agent: Option<&str>,
    ctx: &VerifiedCallbackTx<'_>,
    user_id: UserId,
    via_label: &'static str,
    verified: &VerifiedCallbackId,
) -> Result<SignIn, CallbackError> {
    let raw_session_token = format!("{WEB_SESSION_TOKEN_PREFIX}{}", generate_random_token());
    let session_id = SessionUuid::now_v7();
    let sessions = state.sessions;
    let absolute_ttl =
        SignedDuration::try_from(sessions.absolute_ttl).unwrap_or(SignedDuration::MAX);
    let idle_ttl = SignedDuration::try_from(sessions.idle_ttl).unwrap_or(SignedDuration::MAX);
    let absolute_expires_at = verified.now + absolute_ttl;
    let idle_expires_at = (verified.now + idle_ttl).min(absolute_expires_at);
    let user_agent: String = user_agent
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_USER_AGENT_CHARS)
        .collect();

    let identity_issuer = myctx_types::StoredOidcIssuer::try_new(
        ctx.provider.options.issuer.as_str(),
    )
    .map_err(|err| {
        tracing::error!(error = %err, "invalid provider issuer while minting web session");
        retry(
            &ctx.tx.return_to,
            CallbackRedirectError::SessionCreateFailed,
        )
    })?;
    let identity_subject =
        myctx_types::OidcSubject::try_new(&verified.claims.sub).map_err(|err| {
            tracing::error!(error = %err, "invalid OIDC subject while minting web session");
            retry(
                &ctx.tx.return_to,
                CallbackRedirectError::SessionCreateFailed,
            )
        })?;

    let new_session = NewWebSession {
        id: session_id,
        token_hash: TokenHash::of(&raw_session_token),
        user_id,
        identity_issuer,
        identity_subject,
        upstream_sid: verified.claims.sid.clone(),
        csrf_secret: generate_random_bytes_32(),
        authenticated_at: verified.authenticated_at,
        eligibility_checked_at: verified.now,
        last_seen_at: verified.now,
        idle_expires_at,
        absolute_expires_at,
        user_agent,
    };
    if let Err(err) = db::create_web_session(&state.pools, &new_session)
        .await
        .context("failed creating mcp.web_sessions row")
    {
        tracing::error!(error = %err, "failed persisting mcp.web_sessions row");
        return Err(retry(
            &ctx.tx.return_to,
            CallbackRedirectError::SessionCreateFailed,
        ));
    }

    state
        .record_auth_audit(
            Some(user_id),
            AuthAuditAction::SessionLogin,
            "console-ui",
            Some(ctx.provider.options.id.as_str()),
            Some(session_id),
            serde_json::json!({
                "via": via_label,
                "oidc_kid": verified.oidc_kid,
                "fresh": ctx.tx.require_fresh_auth
            }),
        )
        .await;

    Ok(SignIn {
        return_to: ctx.tx.return_to.clone(),
        session_token: Some(raw_session_token),
    })
}

#[cfg(test)]
mod tests {
    use anyhow::Result;

    use super::*;

    #[test]
    fn no_text_shows_the_code_or_the_state() -> Result<()> {
        let query: CallbackQuery = serde_json::from_value(serde_json::json!({
            "code": "secret-code",
            "state": "secret-state",
            "error": "access_denied",
        }))?;
        let text = format!("{query:?} {query}");
        assert!(
            !text.contains("secret") && text.contains("access_denied"),
            "{text}"
        );
        Ok(())
    }
}
