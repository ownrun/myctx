use jiff::SignedDuration;
use myctx_core::Timestamp;
use myctx_core::types::AuthAuditAction;

use super::OAuthState;
use super::oidc::{
    JWT_CLOCK_SKEW_SECS, OidcProviderRuntime, discover_oidc_provider,
    verify_backchannel_logout_token,
};
use super::repo::LogoutRequest;

const BCL_JTI_RETENTION_SECS: i64 = 86_400;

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
            .filter(|p| p.config.backchannel_logout)?;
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
                tracing::warn!(provider_id = %provider.config.id, error = %err, "BCL discovery failed");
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
                tracing::warn!(provider_id = %provider.config.id, error = %err, "rejected BCL logout_token");
                return Err(LogoutError::Invalid("Invalid logout_token."));
            }
        };

        let canonical_issuer = provider.config.issuer_trimmed();
        let jti_expires_at = claims
            .exp
            .and_then(|ts| Timestamp::from_second(ts + JWT_CLOCK_SKEW_SECS as i64))
            .unwrap_or_else(|| {
                Timestamp::now() + SignedDuration::from_secs(BCL_JTI_RETENTION_SECS)
            });

        let request = LogoutRequest {
            issuer: canonical_issuer,
            jti: claims.jti.trim(),
            expires_at: jti_expires_at,
            sid: claims
                .sid
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            subject: claims
                .sub
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        };
        let outcome = match state.repo.apply_logout(&request).await {
            Ok(Some(outcome)) => outcome,
            Ok(None) => {
                return Err(LogoutError::Invalid("Replayed logout_token jti."));
            }
            Err(err) => {
                return Err(LogoutError::Persistence(err));
            }
        };

        state
            .repo
            .record_auth_audit(
                outcome.user_id,
                AuthAuditAction::BackchannelLogout,
                "backchannel-logout",
                Some(provider.config.id_str()),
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
