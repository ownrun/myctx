#![expect(clippy::disallowed_methods, reason = "setup drafts live in mcp.*")]

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::Timestamp;
use myctx_caller::ServiceError;
use myctx_db::from_sqlx;
use myctx_types::{ImapTlsMode, PluginKind, PluginUuid, SyncMode, TokenHash, UserId};
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use sqlx::types::Json;

use crate::Connections;

mod serde_opt_duration_secs {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S, T>(value: &T, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        T: Copy + Into<Option<Duration>>,
    {
        (*value).into().map(|d| d.as_secs()).serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Duration>, D::Error> {
        Option::<u64>::deserialize(deserializer).map(|opt| opt.map(Duration::from_secs))
    }
}

fn generate_token_256() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Non-secret pre-filled plugin configuration that an assistant filled in.
/// Passwords and API tokens are NEVER accepted or stored here - the user enters secrets in the console.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginDraft {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugin_id: Option<PluginUuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<PluginKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_tags: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub save_pdf: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_mode: Option<ImapTlsMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folders: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_tags: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_rules_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub only_matching_rules: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub save_attachments: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_initial_messages: Option<u32>,
    #[serde(
        rename = "poll_interval_secs",
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_opt_duration_secs"
    )]
    pub poll_interval: Option<Duration>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_mode: Option<SyncMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

impl PluginDraft {
    pub async fn mint(
        self,
        Connections { pools, .. }: &Connections,
        owner: UserId,
    ) -> Result<(String, Timestamp), ServiceError> {
        let token = generate_token_256();
        let expiry = sqlx::query_scalar::<_, Option<jiff_sqlx::Timestamp>>(
            "SELECT mcp.issue_setup_draft($1,$2,$3)",
        )
        .bind(hash_draft_token(&token).to_bytes())
        .bind(owner.as_uuid())
        .bind(Json(self))
        .fetch_one(pools.main_pool())
        .await
        .map_err(from_sqlx)?
        .ok_or_else(|| {
            ServiceError::TooManyRequests("Too many setup links. Try again later.".into())
        })?;
        Ok((token, expiry.to_jiff()))
    }

    pub async fn consume(
        Connections { pools, .. }: &Connections,
        owner: UserId,
        token: &str,
    ) -> Result<Option<Self>, ServiceError> {
        let token = token.trim();
        if token.len() != 43 {
            return Ok(None);
        }
        let draft: Option<Json<Self>> = sqlx::query_scalar("SELECT mcp.take_setup_draft($1,$2)")
            .bind(hash_draft_token(token).to_bytes())
            .bind(owner.as_uuid())
            .fetch_one(pools.main_pool())
            .await
            .map_err(from_sqlx)?;
        Ok(draft.map(|v| v.0))
    }
}

fn hash_draft_token(token: &str) -> TokenHash {
    // The label from before plugins had this name, so that a link from before an upgrade still opens.
    TokenHash::of(&format!("myctx:source-draft:v1:{token}"))
}
