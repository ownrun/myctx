use myctx_caller::ServiceError;
use myctx_database::auth::invites::{InviteSummary, find_pending_invite};
use myctx_database::auth::sign_ins::ReturnTo;
use myctx_types::{AuthTransactionPurpose, TokenHash};

use crate::broker::OAuthState;
use crate::broker::session::{SignInStart, begin_oidc_browser_tx};
use crate::tokens::InviteToken;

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
    pub async fn pending_invite(
        &self,
        token: &InviteToken,
    ) -> Result<Option<PendingInvite<'_>>, ServiceError> {
        let token_hash = token.hash();
        let summary = find_pending_invite(&self.pools, &token_hash).await?;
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
            .filter(|p| self.allows(p.options.client.issuer.as_str()))
            .map(|p| {
                (
                    p.options.client.id.as_str(),
                    p.options.display_name.as_str(),
                )
            })
    }

    pub async fn begin(self, requested: Option<&str>) -> Result<SignInStart, InviteError> {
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
        if !self.allows(provider.options.client.issuer.as_str()) {
            return Err(InviteError::IssuerMismatch);
        }

        begin_oidc_browser_tx(
            self.state,
            provider,
            AuthTransactionPurpose::Invite,
            ReturnTo::sanitize("/"),
            Some(self.token_hash),
            None,
            false,
        )
        .await
        .map_err(InviteError::Provider)
    }
}
