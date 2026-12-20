use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use myctx_core::db::IdentityLookupStatus;
use myctx_core::types::AuthAuditAction;

use super::OAuthState;
use super::oidc::{
    JWT_CLOCK_SKEW_SECS, OidcProviderRuntime, discover_oidc_provider,
    verify_backchannel_logout_token,
};

const BCL_JTI_RETENTION_SECS: i64 = 86_400;

pub enum LogoutError {
    Invalid(&'static str),
    Persistence,
}

pub struct Backchannel<'a> {
    state: &'a OAuthState,
    provider: Arc<OidcProviderRuntime>,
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
        let discovery = match discover_oidc_provider(state, &provider).await {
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
            &provider,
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
            .and_then(|ts| DateTime::from_timestamp(ts + JWT_CLOCK_SKEW_SECS as i64, 0))
            .unwrap_or_else(|| Utc::now() + Duration::seconds(BCL_JTI_RETENTION_SECS));

        match state
            .repo
            .record_bcl_jti(canonical_issuer, claims.jti.trim(), jti_expires_at)
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                return Err(LogoutError::Invalid("Replayed logout_token jti."));
            }
            Err(err) => {
                tracing::error!(error = %err, "failed persisting BCL logout_token jti");
                return Err(LogoutError::Persistence);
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

        Ok(())
    }
}
