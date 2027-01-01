//! Who sends or asks about an upload in parts?

use myctx_caller::{Caller, ServiceError};
use myctx_database::BrokenRule;
use myctx_database::auth::users::find_enabled_user;
use myctx_database::transfers::multipart::{
    SessionAccess, find_session_access, find_session_starter,
};
use myctx_types::{AuthScope, EffectiveScopes, TokenHash, UploadUuid, UserId};

use crate::FileTransfers;
use crate::capability::UploadToken;

/// Authenticated caller identity for resumable multipart upload operations.
///
/// Reused by both `/u/{tok}/multipart/*` (`myctx-transfers`) and
/// `/api/content/files/multipart/*` (`myctx-web-server`).
#[derive(Debug, Clone)]
pub struct MultipartCaller {
    pub caller: Caller,
    pub capability_token_hash: Option<TokenHash>,
}

impl MultipartCaller {
    /// Returns `true` when this request is authenticated via a `/u/{tok}` capability link.
    pub fn is_capability_link(&self) -> bool {
        self.capability_token_hash.is_some()
    }

    /// Refuses the upload of another person or link. A link also ends with its upload, but a signed-in person can
    /// still see or cancel one that has expired.
    pub(crate) fn check_owns(
        &self,
        user_id: UserId,
        link: Option<TokenHash>,
        is_expired: bool,
    ) -> Result<(), ServiceError> {
        if user_id != self.caller.user_id()
            || (self.is_capability_link() && link != self.capability_token_hash)
        {
            return Err(ServiceError::NotFound(
                "Upload session not found.".to_string(),
            ));
        }
        if self.is_capability_link() && is_expired {
            return Err(ServiceError::Ended(
                "Upload session has expired.".to_string(),
            ));
        }
        Ok(())
    }
}

impl FileTransfers {
    /// Authenticate a `/u/{tok}/multipart/{upload_id}/*` request after `init`:
    /// hashes `tok` with SHA-256, compares constant-time against `capability_token_hash`,
    /// enforces `expires_at > now()`, and verifies the user is still enabled in `mcp.users_ro`.
    pub async fn authenticate_capability_session(
        &self,
        tok: &UploadToken,
        upload_id: UploadUuid,
    ) -> Result<MultipartCaller, ServiceError> {
        let provided_hash = tok.hash();
        let Some(starter) = find_session_starter(&self.pools, upload_id).await? else {
            return Err(ServiceError::NotFound(
                "Upload session not found.".to_string(),
            ));
        };
        if starter.capability_token_hash != Some(provided_hash) {
            return Err(ServiceError::NotFound(
                "Upload session not found.".to_string(),
            ));
        }
        if starter.is_expired {
            return Err(ServiceError::Ended(
                "Upload session has expired.".to_string(),
            ));
        }

        let Some(user) = find_enabled_user(&self.pools, starter.user_id).await? else {
            return Err(BrokenRule::UserDisabled.answer());
        };
        if let Some(cutoff) = user.tokens_valid_after
            && starter.created_at < cutoff
        {
            return Err(ServiceError::Ended(
                "Upload session has been revoked.".to_string(),
            ));
        }

        let mut scopes = vec![AuthScope::VaultRead, AuthScope::VaultWrite];
        if starter.attaches {
            scopes.extend([AuthScope::ContextRead, AuthScope::ContextWrite]);
        }
        let cap_scopes =
            EffectiveScopes::from_scopes(scopes).map_err(|e| ServiceError::Internal(e.into()))?;

        // An approval for an app that cannot be identified holds for one sign-in, and only the link knows which.
        // It lasts no longer than a link does by default.
        let link = self.links().get_upload(tok).await?;
        #[expect(
            clippy::disallowed_methods,
            reason = "the upload session holds who asks"
        )]
        let caller = Caller::new(
            user.user_id,
            cap_scopes.with_agent(starter.agent_id),
            starter.actor,
        )
        .with_secret_client(link.and_then(|link| link.caller.secret_client().cloned()));
        Ok(MultipartCaller {
            caller,
            capability_token_hash: Some(provided_hash),
        })
    }

    pub(super) async fn load_session_access(
        &self,
        caller: &MultipartCaller,
        upload_id: UploadUuid,
    ) -> Result<SessionAccess, ServiceError> {
        let Some(access) = find_session_access(&self.pools, upload_id).await? else {
            return Err(ServiceError::NotFound(
                "Upload session not found.".to_string(),
            ));
        };
        caller.check_owns(
            access.user_id,
            access.capability_token_hash,
            access.is_expired,
        )?;
        Ok(access)
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn an_upload_belongs_to_one_person_and_one_link() -> Result<()> {
        let owner = UserId::from_non_nil(Uuid::now_v7())?;
        let link = TokenHash::from([1; 32]);
        let of = |capability_token_hash| -> Result<MultipartCaller> {
            #[expect(clippy::disallowed_methods, reason = "a caller of the test")]
            let caller = Caller::new(owner, EffectiveScopes::console_full(), "test");
            Ok(MultipartCaller {
                caller,
                capability_token_hash,
            })
        };
        let (person, by_link) = (of(None)?, of(Some(link))?);
        let not_found = |answer| matches!(answer, Err(ServiceError::NotFound(_)));

        // Also an upload that a link started, and one that has expired.
        person.check_owns(owner, Some(link), true)?;
        by_link.check_owns(owner, Some(link), false)?;
        assert!(matches!(
            by_link.check_owns(owner, Some(link), true),
            Err(ServiceError::Ended(_))
        ));
        assert!(not_found(by_link.check_owns(
            owner,
            Some(TokenHash::from([2; 32])),
            true
        )));
        assert!(not_found(by_link.check_owns(owner, None, false)));
        let other = UserId::from_non_nil(Uuid::now_v7())?;
        assert!(not_found(person.check_owns(other, None, false)));
        assert!(not_found(by_link.check_owns(other, Some(link), false)));
        Ok(())
    }
}
