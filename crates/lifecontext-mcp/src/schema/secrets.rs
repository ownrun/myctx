use std::fmt;

use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const MAX_SECRET_BYTES: usize = 64 * 1024;

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetSecretInput {
    /// Pass `id`, or `space` + `external_key`.
    pub id: Option<String>,
    pub space: Option<String>,
    pub external_key: Option<String>,
    /// Historical version (`>= 1`).
    pub version: Option<i32>,
    pub reason: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetSecretInput {
    pub id: String,
    pub expected_version: Option<i32>,
    /// Sensitive key-value JSON object.
    pub secret: serde_json::Map<String, serde_json::Value>,
    /// Merge (default true) or replace (false).
    pub merge: Option<bool>,
    pub reason: String,
}

impl fmt::Debug for SetSecretInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys: Vec<&str> = self.secret.keys().map(String::as_str).collect();
        f.debug_struct("SetSecretInput")
            .field("id", &self.id)
            .field("expected_version", &self.expected_version)
            .field("secret_keys", &keys)
            .field("merge", &self.merge)
            .field("reason", &self.reason)
            .finish()
    }
}

#[derive(Serialize)]
pub struct GetSecretOutput {
    pub item_id: Uuid,
    pub space: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_on: Option<DateTime<Utc>>,
    pub version: i32,
    pub latest_version: i32,
    pub versions_available: Vec<i32>,
    pub is_historical: bool,
    pub secret: serde_json::Value,
    pub updated_at: DateTime<Utc>,
    pub updated_by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_app: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changed_fields: Option<Vec<String>>,
}

impl fmt::Debug for GetSecretOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GetSecretOutput")
            .field("item_id", &self.item_id)
            .field("space", &self.space)
            .field("title", &self.title)
            .field("ends_on", &self.ends_on)
            .field("version", &self.version)
            .field("latest_version", &self.latest_version)
            .field("versions_available", &self.versions_available)
            .field("is_historical", &self.is_historical)
            .field("secret", &"[REDACTED]")
            .field("updated_at", &self.updated_at)
            .field("updated_by", &self.updated_by)
            .field("actor_app", &self.actor_app)
            .field("change_reason", &self.change_reason)
            .field("changed_fields", &self.changed_fields)
            .finish()
    }
}

#[derive(Debug, Serialize)]
pub struct SetSecretOutput {
    pub item_id: Uuid,
    pub version: i32,
    pub outcome: &'static str,
    pub changed: bool,
    pub keys: Vec<String>,
    pub merge: bool,
    pub updated_at: DateTime<Utc>,
    pub updated_by: String,
}
