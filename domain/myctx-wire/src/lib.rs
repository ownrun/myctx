//! Portable JSON wire contracts shared between the `myctx` HTTP server and web clients.
//!
//! Keep this crate free of server (`axum`, `sqlx`, `tokio`) and browser (`leptos`, `web-sys`)
//! frameworks so both native and `wasm32-unknown-unknown` builds can import it directly.

pub mod agents;
pub mod auth;
pub mod circles;
pub mod content;
pub mod sources;
#[cfg(test)]
mod tests;

use std::fmt;
use std::str::FromStr;

pub use jiff::Timestamp;
pub use jiff::civil::Date;
use myctx_types::{AclRole, CircleAccess, CircleName, Username};
use serde::{Deserialize, Deserializer, Serialize};

pub(crate) fn deserialize_opt_blank_as_none<'de, D, T>(
    deserializer: D,
) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: FromStr,
    T::Err: fmt::Display,
{
    let Some(raw) = Option::<String>::deserialize(deserializer)? else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }
    raw.parse::<T>().map(Some).map_err(serde::de::Error::custom)
}

/// Generic `{ "ok": true }` acknowledgment envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OkResponse {
    pub ok: bool,
}

impl OkResponse {
    pub const OK: Self = Self { ok: true };
}

/// Generic `{ "deleted": true }` acknowledgment envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletedResponse {
    pub deleted: bool,
}

/// Standard JSON error envelope returned by Console `/api/*` endpoints.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiErrorEnvelope {
    pub error: ApiErrorBody,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

/// Inner error details inside [`ApiErrorEnvelope`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reauth_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

/// Portable document member ACL entry serialized across Console responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentMemberView {
    pub member: Username,
    pub role: AclRole,
    pub from_version: i32,
}

/// Portable linked circle entry on a document serialized across Console responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentCircleView {
    pub circle: CircleName,
    pub access: CircleAccess,
    pub from_version: i32,
}
