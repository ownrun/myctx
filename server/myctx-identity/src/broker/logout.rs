use jiff::SignedDuration;
use jiff::Timestamp;
use myctx_database::auth::backchannel_logout::{BackchannelLogout, apply_backchannel_logout};
use myctx_oidc::CLOCK_SKEW;
use myctx_types::OidcSubject;

use crate::broker::{OAuthState, SignInProvider};

/// For a token without `exp`. `myctx-oidc` accepts such a token only for a few minutes.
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
    provider: &'a SignInProvider,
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
        // The check of the token does this too, but here it has an answer of its own.
        if let Err(err) = provider.client.discover().await {
            tracing::warn!(provider_id = %provider.options.client.id, error = %err, "BCL discovery failed");
            return Err(LogoutError::Invalid(
                "Unable to verify logout token issuer.",
            ));
        }

        let claims = match provider.client.verify_logout_token(logout_token).await {
            Ok(c) => c,
            Err(err) => {
                tracing::warn!(provider_id = %provider.options.client.id, error = %err, "rejected BCL logout_token");
                return Err(LogoutError::Invalid("Invalid logout_token."));
            }
        };

        let canonical_issuer = provider.options.client.issuer.as_str();
        let skew = SignedDuration::try_from(CLOCK_SKEW).unwrap_or(SignedDuration::ZERO);
        let jti_expires_at = claims
            .exp
            .and_then(|ts| Timestamp::from_second(ts).ok()?.checked_add(skew).ok())
            .unwrap_or_else(|| Timestamp::now() + BCL_JTI_RETENTION);

        let Ok(issued_at) = Timestamp::from_second(claims.iat) else {
            return Err(LogoutError::Invalid("Invalid logout_token."));
        };
        let request = BackchannelLogout {
            provider_id: provider.options.client.id.as_str(),
            issuer: canonical_issuer,
            jti: claims.jti.trim(),
            issued_at,
            expires_at: jti_expires_at,
            sid: claims
                .sid
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            subject: claims.sub.as_ref().map(OidcSubject::as_str),
        };
        if apply_backchannel_logout(&state.pools, &request).await? {
            Ok(())
        } else {
            Err(LogoutError::Invalid("Replayed logout_token jti."))
        }
    }
}
