//! What an assistant filled in for a new connected account, until the person opens its setup link.

use jiff::Timestamp;
use myctx_caller::{Caller, ServiceError};
use myctx_secret::SecretText;
use myctx_types::{ConnectedAccountUuid, ConnectorKind, SyncMode, TokenHash};
use nutype::nutype;
use serde::{Deserialize, Serialize};
use sqlx::types::Json;

use crate::{Database, from_sqlx};

/// The part of a setup link that opens the draft, once and only for its owner. Any text can be one, only
/// [`ConnectedAccountDraft::consume`] knows if it is real.
#[nutype(constructor(visibility = private), derive(Debug, AsRef, Deserialize))]
pub struct DraftToken(SecretText);

impl DraftToken {
    fn hash(&self) -> TokenHash {
        // The label from before connected accounts had this name, so that a link from before an upgrade still opens.
        let labeled = format!("myctx:source-draft:v1:{}", self.as_ref().expose().trim());
        TokenHash::of(SecretText::from(labeled).expose())
    }
}

/// Non-secret pre-filled connected account configuration that an assistant filled in.
/// Passwords and API tokens are NEVER accepted or stored here - the user enters secrets in the console.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectedAccountDraft {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connected_account_id: Option<ConnectedAccountUuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<ConnectorKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_mode: Option<SyncMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

impl ConnectedAccountDraft {
    pub async fn mint(
        self,
        Database { pools, .. }: &Database,
        caller: &Caller,
    ) -> Result<(DraftToken, Timestamp), ServiceError> {
        let token = DraftToken::new(SecretText::generate());
        let expiry = sqlx::query_scalar::<_, Option<jiff_sqlx::Timestamp>>(
            "SELECT mcp.issue_setup_draft($1,$2,$3)",
        )
        .bind(token.hash().to_bytes())
        .bind(caller.user_id().as_uuid())
        .bind(Json(self))
        .fetch_one(pools.system())
        .await
        .map_err(from_sqlx)?
        .ok_or_else(|| {
            ServiceError::LimitReached("Too many setup links are open on this server. Each ends after 15 minutes, so try again then.".into())
        })?;
        Ok((token, expiry.to_jiff()))
    }

    pub async fn consume(
        Database { pools, .. }: &Database,
        caller: &Caller,
        token: &DraftToken,
    ) -> Result<Option<Self>, ServiceError> {
        if token.as_ref().expose().trim().len() != 43 {
            return Ok(None);
        }
        let draft: Option<Json<Self>> = sqlx::query_scalar("SELECT mcp.take_setup_draft($1,$2)")
            .bind(token.hash().to_bytes())
            .bind(caller.user_id().as_uuid())
            .fetch_one(pools.system())
            .await
            .map_err(from_sqlx)?;
        Ok(draft.map(|v| v.0))
    }
}
