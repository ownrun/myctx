use jiff::SignedDuration;
use jiff::Timestamp;
use myctx_database::auth::audit::AuthAuditAction;
use myctx_database::auth::backchannel_logout::{BackchannelLogout, apply_backchannel_logout};

use crate::broker::OAuthState;
use crate::broker::oidc::{
    JWT_CLOCK_SKEW, OidcProviderRuntime, discover_oidc_provider, verify_backchannel_logout_token,
};

const BCL_JTI_RETENTION: SignedDuration = SignedDuration::from_hours(24);

#[derive(Debug, thiserror::Error)]
pub enum LogoutError {
    #[error("{0}")]
    Invalid(&'static str),
    #[error("Failed processing logout notification.")]
    Persistence(#[from] anyhow::Error),
}

pub struct Backchannel<'a> {
    state: &'a OAuthState,
    provider: &'a OidcProviderRuntime,
}

impl OAuthState {
    pub fn backchannel(&self, id: &str) -> Option<Backchannel<'_>> {
        let provider = self
            .resolve_provider(id)
            .filter(|p| p.options.backchannel_logout)?;
        Some(Backchannel {
            state: self,
            provider,
        })
    }
}

impl Backchannel<'_> {
    pub async fn logout(self, logout_token: &str) -> Result<(), LogoutError> {
        let Self { state, provider } = self;
        let discovery = match discover_oidc_provider(state, provider).await {
            Ok(doc) => doc,
            Err(err) => {
                tracing::warn!(provider_id = %provider.options.id, error = %err, "BCL discovery failed");
                return Err(LogoutError::Invalid(
                    "Unable to verify logout token issuer.",
                ));
            }
        };

        let claims = match verify_backchannel_logout_token(
            state,
            provider,
            &discovery.jwks_uri,
            logout_token,
        )
        .await
        {
            Ok(c) => c,
            Err(err) => {
                tracing::warn!(provider_id = %provider.options.id, error = %err, "rejected BCL logout_token");
                return Err(LogoutError::Invalid("Invalid logout_token."));
            }
        };

        let canonical_issuer = provider.options.issuer.as_str();
        let skew = SignedDuration::try_from(JWT_CLOCK_SKEW).unwrap_or(SignedDuration::ZERO);
        let jti_expires_at = claims
            .exp
            .and_then(|ts| Timestamp::from_second(ts).ok()?.checked_add(skew).ok())
            .unwrap_or_else(|| Timestamp::now() + BCL_JTI_RETENTION);

        let Ok(issued_at) = Timestamp::from_second(claims.iat) else {
            return Err(LogoutError::Invalid("Invalid logout_token."));
        };
        let request = BackchannelLogout {
            issuer: canonical_issuer,
            jti: claims.jti.trim(),
            issued_at,
            expires_at: jti_expires_at,
            sid: claims
                .sid
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            subject: claims.sub.as_deref(),
        };
        let outcome = match apply_backchannel_logout(&state.pools, &request).await {
            Ok(Some(outcome)) => outcome,
            Ok(None) => {
                return Err(LogoutError::Invalid("Replayed logout_token jti."));
            }
            Err(err) => {
                return Err(LogoutError::Persistence(err));
            }
        };

        state
            .record_auth_audit(
                outcome.user_id,
                AuthAuditAction::BackchannelLogout,
                "backchannel-logout",
                Some(provider.options.id.as_str()),
                None,
                serde_json::json!({
                    "revoked_sessions": outcome.revoked_sessions,
                    "has_sid": claims.sid.is_some(),
                    "has_sub": claims.sub.is_some(),
                }),
            )
            .await;

        Ok(())
    }
}
