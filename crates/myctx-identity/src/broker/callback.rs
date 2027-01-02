use anyhow::Context as _;
use jiff::SignedDuration;
use jiff::Timestamp;
use myctx_database::ServiceError;
use myctx_database::auth::audit::{AuthAuditAction, NewAuthAuditEvent};
use myctx_database::auth::identities::{
    IdentityStatus, ProvisionOidcUserParams, find_identity, link_oidc_identity,
    provision_oidc_user, touch_identity_login,
};
use myctx_database::auth::invites::redeem_invite;
use myctx_database::auth::sessions::{CsrfSecret, NewWebSession, create_web_session};
use myctx_database::auth::sign_ins::{
    AuthTransactionPurpose, ReturnTo, StartedSignIn, consume_sign_in,
};
use myctx_oidc::{CLOCK_SKEW, CodeToRedeem, IdTokenClaims, RedeemError, SignInCode};
use myctx_types::{AUTH_ACTOR_UI, OidcEmail, ProviderRegistrationMode, SessionUuid, UserId};
use serde::Deserialize;

use crate::broker::person::{
    derive_jit_username_and_display, extract_groups_from_claims, verified_email,
};
use crate::broker::{OAuthState, SignInProvider};
use crate::tokens::{AuthTxToken, OidcState, SessionToken};

const MAX_USER_AGENT_CHARS: usize = 256;

pub struct SignIn {
    pub return_to: ReturnTo,
    /// The token of the new session. Missing when an identity was linked to an existing one.
    pub session_token: Option<SessionToken>,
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
        return_to: ReturnTo,
        error: CallbackRedirectError,
    },
}

fn retry(return_to: &ReturnTo, error: CallbackRedirectError) -> CallbackError {
    CallbackError::Redirect {
        return_to: return_to.clone(),
        error,
    }
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    code: Option<SignInCode>,
    state: Option<OidcState>,
    iss: Option<String>,
    error: Option<String>,
}

struct VerifiedCallbackTx<'a> {
    tx: StartedSignIn,
    provider: &'a SignInProvider,
}

struct VerifiedCallbackId {
    claims: IdTokenClaims,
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
    cookie: Option<AuthTxToken>,
    user_agent: Option<&str>,
    q: CallbackQuery,
) -> Result<SignIn, CallbackError> {
    let (ctx, code) = consume_and_validate_callback_tx(state, cookie, q).await?;
    let verified = exchange_callback_code_for_claims(state, &ctx, code).await?;
    let canonical_issuer = ctx.provider.issuer();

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
    cookie: Option<AuthTxToken>,
    q: CallbackQuery,
) -> Result<(VerifiedCallbackTx<'a>, SignInCode), CallbackError> {
    let Some(upstream_state) = q.state.filter(|s| !s.as_ref().expose().is_empty()) else {
        return Err(CallbackError::Invalid(
            "Invalid sign-in callback",
            "Missing OIDC state parameter.".to_owned(),
        ));
    };
    let Some(tx_token) = cookie else {
        return Err(CallbackError::Invalid(
            "Session expired",
            "Missing or expired browser login transaction cookie. Please start sign-in again."
                .to_owned(),
        ));
    };

    let state_hash = upstream_state.hash();
    let tx = match consume_sign_in(&state.pools, &tx_token.hash(), &state_hash)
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
            tracing::error!(error = %format!("{err:#}"), "failed consuming auth transaction");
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
        && raw_iss.trim().trim_end_matches('/') != provider.issuer()
    {
        tracing::warn!(
            provider_id = %provider.id(),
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

    let Some(upstream_code) = q.code.filter(|s| !s.as_ref().expose().is_empty()) else {
        return Err(retry(&tx.return_to, CallbackRedirectError::MissingAuthCode));
    };

    let discovery = match provider.client.discover().await {
        Ok(doc) => doc,
        Err(err) => {
            tracing::error!(provider_id = %provider.id(), error = %format!("{err:#}"), "OIDC discovery failed");
            return Err(retry(
                &tx.return_to,
                CallbackRedirectError::ProviderUnreachable,
            ));
        }
    };

    if discovery.authorization_response_iss_parameter_supported == Some(true) && q.iss.is_none() {
        tracing::warn!(
            provider_id = %provider.id(),
            "rejected /oauth/callback: RFC 9207 iss missing despite provider advertising support"
        );
        return Err(CallbackError::Denied(
            "Sign-in rejected",
            "Identity provider issuer parameter was missing.",
        ));
    }

    let ctx = VerifiedCallbackTx { tx, provider };
    Ok((ctx, upstream_code))
}

/// What the person sees, and whether an administrator has to look at it.
fn answer_for_redeem_error(err: &RedeemError) -> (CallbackRedirectError, bool) {
    match err {
        RedeemError::Unreachable(_) => (CallbackRedirectError::ProviderUnreachable, true),
        RedeemError::Address(_) => (CallbackRedirectError::ProviderConfigError, true),
        RedeemError::ClientAuth(_) => (CallbackRedirectError::ProviderAuthError, true),
        RedeemError::Refused(_) => (CallbackRedirectError::TokenExchangeFailed, false),
        RedeemError::NoIdToken => (CallbackRedirectError::MissingIdToken, false),
        RedeemError::IdToken(_) => (CallbackRedirectError::IdTokenInvalid, false),
    }
}

async fn exchange_callback_code_for_claims(
    state: &OAuthState,
    ctx: &VerifiedCallbackTx<'_>,
    code: SignInCode,
) -> Result<VerifiedCallbackId, CallbackError> {
    let code = CodeToRedeem {
        code,
        redirect_uri: state.callback_uri(),
        nonce: ctx.tx.nonce.as_ref().clone(),
        pkce_verifier: ctx.tx.pkce_verifier.as_ref().clone(),
    };
    let id_claims = ctx.provider.client.redeem_code(code).await.map_err(|err| {
        let (code, needs_admin) = answer_for_redeem_error(&err);
        let provider_id = ctx.provider.id();
        let error = format!("{:#}", anyhow::Error::new(err));
        if needs_admin {
            tracing::error!(%provider_id, error, "cannot redeem the code of a sign-in");
        } else {
            tracing::warn!(%provider_id, error, "the provider did not confirm a sign-in");
        }
        retry(&ctx.tx.return_to, code)
    })?;

    let now = Timestamp::now();
    // Strict fresh-auth check: when `require_fresh_auth = true` (from `/login?fresh=1`),
    // `auth_time` MUST be present and recent (NEVER falls back to `iat`).
    let authenticated_at = if ctx.tx.require_fresh_auth {
        let Some(auth_time_ts) = id_claims.auth_time else {
            tracing::warn!(
                provider_id = %ctx.provider.id(),
                "rejected fresh re-auth callback: id_token missing auth_time claim"
            );
            return Err(CallbackError::Denied(
                "Fresh authentication required",
                "The identity provider did not confirm a recent authentication timestamp (auth_time).",
            ));
        };
        let max_age =
            SignedDuration::try_from(state.sessions.fresh_auth_ttl.saturating_add(CLOCK_SKEW))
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
        authenticated_at,
        now,
    })
}

async fn complete_identity_link_callback(
    state: &OAuthState,
    tx: &StartedSignIn,
    provider: &SignInProvider,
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
    if let Err(err) = link_oidc_identity(
        &state.pools,
        link_user_id,
        canonical_issuer,
        &verified.claims.sub,
        email.as_ref(),
    )
    .await
    {
        return Err(CallbackError::Account("Unable to link identity", err));
    }
    state
        .record_auth_audit(
            Some(link_user_id),
            AuthAuditAction::IdentityLinked,
            AUTH_ACTOR_UI,
            Some(provider.id().as_str()),
            None,
            serde_json::json!({ "issuer": canonical_issuer, "oidc_kid": verified.claims.key_id }),
        )
        .await;
    Ok(SignIn {
        return_to: tx.return_to.clone(),
        session_token: None,
    })
}

fn enforce_callback_group_gate(
    provider: &SignInProvider,
    id_claims: &IdTokenClaims,
) -> Result<(), CallbackError> {
    if provider.registration == ProviderRegistrationMode::Group {
        let token_groups = extract_groups_from_claims(&id_claims.extra, &provider.groups_claim);
        if !provider.matches_allowed_groups(&token_groups) {
            tracing::warn!(
                provider_id = %provider.id(),
                groups_claim = %provider.groups_claim,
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
    tx: &StartedSignIn,
    provider: &SignInProvider,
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
        let user_id = match redeem_invite(
            &state.pools,
            &invite_hash,
            canonical_issuer,
            &verified.claims.sub,
            email.as_ref(),
        )
        .await
        {
            Ok(user_id) => user_id,
            Err(err) => {
                return Err(CallbackError::Account("Invite could not be accepted", err));
            }
        };
        state
            .record_auth_audit(
                Some(user_id),
                AuthAuditAction::InviteRedeemed,
                AUTH_ACTOR_UI,
                Some(provider.id().as_str()),
                None,
                serde_json::json!({ "oidc_kid": verified.claims.key_id }),
            )
            .await;
        return Ok((user_id, "invite"));
    }

    match find_identity(&state.pools, canonical_issuer, &verified.claims.sub)
        .await
        .context("failed querying mcp.user_identities")
    {
        Ok(IdentityStatus::Enabled(identity)) => {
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
                touch_identity_login(&state.pools, &identity.issuer, &identity.subject).await
            {
                tracing::warn!(error = %format!("{:#}", anyhow::Error::from(err)), "failed updating mcp.user_identities.last_login_at");
            }
            Ok((identity.user.user_id, "login"))
        }
        Ok(IdentityStatus::Disabled) => Err(CallbackError::Denied(
            "Account disabled",
            "This myctx account is disabled.",
        )),
        Ok(IdentityStatus::NotFound) => {
            if !provider.registration.allows_jit_provisioning() {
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
                verified_email: email.as_ref(),
            };
            match provision_oidc_user(&state.pools, &params).await {
                Ok(provisioned) => {
                    if provisioned.created {
                        state
                            .record_auth_audit(
                                Some(provisioned.identity.user.user_id),
                                AuthAuditAction::UserProvisioned,
                                AUTH_ACTOR_UI,
                                Some(provider.id().as_str()),
                                None,
                                serde_json::json!({ "via": "console", "oidc_kid": verified.claims.key_id }),
                            )
                            .await;
                    }
                    Ok((provisioned.identity.user.user_id, "jit"))
                }
                Err(err) => Err(CallbackError::Account("Registration not permitted", err)),
            }
        }
        Err(err) => {
            tracing::error!(error = %format!("{err:#}"), "failed querying mcp.user_identities");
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
    let session_token = SessionToken::generate();
    let session_id = SessionUuid::now_v7();
    let sessions = state.sessions;
    // A duration that fit at startup may no longer fit at sign-in.
    let expires_at = |ttl| {
        verified.now.checked_add(ttl).map_err(|err| {
            tracing::error!(error = %err, "cannot calculate the session expiry");
            retry(
                &ctx.tx.return_to,
                CallbackRedirectError::SessionCreateFailed,
            )
        })
    };
    let absolute_expires_at = expires_at(sessions.absolute_ttl)?;
    let idle_expires_at = expires_at(sessions.idle_ttl)?.min(absolute_expires_at);
    let user_agent: String = user_agent
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_USER_AGENT_CHARS)
        .collect();

    let identity_issuer =
        myctx_types::StoredOidcIssuer::try_new(ctx.provider.issuer()).map_err(|err| {
            tracing::error!(error = %err, "invalid provider issuer while minting web session");
            retry(
                &ctx.tx.return_to,
                CallbackRedirectError::SessionCreateFailed,
            )
        })?;
    let new_session = NewWebSession {
        id: session_id,
        token_hash: session_token.hash(),
        user_id,
        identity_issuer,
        identity_subject: verified.claims.sub.clone(),
        upstream_sid: verified.claims.sid.clone(),
        csrf_secret: CsrfSecret::generate(),
        authenticated_at: verified.authenticated_at,
        eligibility_checked_at: verified.now,
        last_seen_at: verified.now,
        idle_expires_at,
        absolute_expires_at,
        user_agent,
    };
    let event = NewAuthAuditEvent {
        user_id: Some(user_id),
        action: AuthAuditAction::SessionLogin,
        actor: AUTH_ACTOR_UI,
        provider_id: Some(ctx.provider.id().as_str()),
        session_id: Some(session_id),
        details: serde_json::json!({
            "via": via_label,
            "oidc_kid": verified.claims.key_id,
            "fresh": ctx.tx.require_fresh_auth
        }),
    };
    if let Err(err) = create_web_session(&state.pools, &new_session, &event)
        .await
        .context("failed creating mcp.web_sessions row")
    {
        tracing::error!(error = %format!("{err:#}"), "failed persisting mcp.web_sessions row");
        return Err(retry(
            &ctx.tx.return_to,
            CallbackRedirectError::SessionCreateFailed,
        ));
    }

    Ok(SignIn {
        return_to: ctx.tx.return_to.clone(),
        session_token: Some(session_token),
    })
}

#[cfg(test)]
mod tests {
    use anyhow::Result;

    use super::*;

    #[test]
    fn a_person_sees_why_a_code_failed() {
        let cause = || anyhow::anyhow!("cause");
        [
            (
                RedeemError::Unreachable(cause()),
                CallbackRedirectError::ProviderUnreachable,
                true,
            ),
            (
                RedeemError::Address(cause()),
                CallbackRedirectError::ProviderConfigError,
                true,
            ),
            (
                RedeemError::ClientAuth(cause()),
                CallbackRedirectError::ProviderAuthError,
                true,
            ),
            (
                RedeemError::Refused(cause()),
                CallbackRedirectError::TokenExchangeFailed,
                false,
            ),
            (
                RedeemError::NoIdToken,
                CallbackRedirectError::MissingIdToken,
                false,
            ),
            (
                RedeemError::IdToken(cause()),
                CallbackRedirectError::IdTokenInvalid,
                false,
            ),
        ]
        .into_iter()
        .for_each(|(err, answer, needs_admin)| {
            assert_eq!(answer_for_redeem_error(&err), (answer, needs_admin));
        });
    }

    #[test]
    fn no_text_shows_the_code_or_the_state() -> Result<()> {
        let query: CallbackQuery = serde_json::from_value(serde_json::json!({
            "code": "secret-code",
            "state": "secret-state",
            "error": "access_denied",
        }))?;
        let text = format!("{query:?}");
        assert!(
            !text.contains("secret") && text.contains("access_denied"),
            "{text}"
        );
        Ok(())
    }
}
