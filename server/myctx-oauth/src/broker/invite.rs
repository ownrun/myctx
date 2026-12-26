use myctx_core::types::TokenHash;

use super::OAuthState;
use super::repo::InviteSummary;
use super::session::begin_oidc_browser_tx;
use crate::db::AuthTransactionPurpose;

pub struct PendingInvite<'a> {
    state: &'a OAuthState,
    summary: InviteSummary,
    token_hash: TokenHash,
}

#[derive(Debug, thiserror::Error)]
pub enum InviteError {
    #[error("Unknown invite provider")]
    UnknownProvider,
    #[error("Missing invite issuer")]
    MissingIssuer,
    #[error("Invite issuer mismatch")]
    IssuerMismatch,
    #[error("Invite provider unavailable")]
    Provider(#[source] anyhow::Error),
}

impl OAuthState {
    pub async fn pending_invite(&self, token: &str) -> anyhow::Result<Option<PendingInvite<'_>>> {
        let token_hash = TokenHash::of(token);
        let summary = self.repo.lookup_pending_invite_summary(&token_hash).await?;
        Ok(summary.map(|summary| PendingInvite {
            state: self,
            summary,
            token_hash,
        }))
    }
}

impl PendingInvite<'_> {
    pub fn summary(&self) -> &InviteSummary {
        &self.summary
    }

    fn allows(&self, issuer: &str) -> bool {
        self.summary
            .allowed_issuer
            .as_deref()
            .is_none_or(|allowed| allowed.trim().trim_end_matches('/') == issuer)
    }

    pub fn providers(&self) -> impl Iterator<Item = (&str, &str)> {
        self.state
            .providers
            .iter()
            .filter(|p| self.allows(p.config.issuer_trimmed()))
            .map(|p| (p.config.id_str(), p.config.display_name.as_str()))
    }

    pub async fn begin(self, requested: Option<&str>) -> Result<(String, String), InviteError> {
        let provider = match requested.map(str::trim).filter(|p| !p.is_empty()) {
            Some(id) => self
                .state
                .resolve_provider(id)
                .ok_or(InviteError::UnknownProvider)?,
            None => match self.summary.allowed_issuer.as_deref() {
                Some(issuer) => self
                    .state
                    .resolve_provider_by_issuer(issuer)
                    .ok_or(InviteError::MissingIssuer)?,
                None => self.state.default_provider(),
            },
        };
        if !self.allows(provider.config.issuer_trimmed()) {
            return Err(InviteError::IssuerMismatch);
        }

        begin_oidc_browser_tx(
            self.state,
            provider,
            AuthTransactionPurpose::Invite,
            "/",
            Some(self.token_hash),
            None,
            false,
        )
        .await
        .map_err(InviteError::Provider)
    }
}
