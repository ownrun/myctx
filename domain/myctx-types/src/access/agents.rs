use myctx_hidden_text::without_noise;
use nutype::nutype;
use serde::{Deserialize, Serialize};

use crate::auth::{OidcSubject, StoredOidcIssuer};
use crate::storage::{Sha256Hex, Sha256HexError};

name_validator!(AgentName, AgentNameError, "agent name");

/// User-visible MCP agent display name (`1..=80` single-line Unicode chars, trimmed, no control chars).
#[nutype(
    sanitize(with = without_noise, trim),
    validate(with = AgentName::validate, error = AgentNameError),
    derive(
        Debug,
        Clone,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        Display,
        AsRef,
        Deref,
        TryFrom,
        FromStr,
        Serialize,
        Deserialize,
    )
)]
pub struct AgentName(String);

impl AgentName {
    pub const MAX_CHARS: usize = 80;

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

/// Strictly validated 64-character lowercase SHA-256 hex digest identifying an MCP agent.
#[nutype(
    validate(with = Sha256Hex::validate, error = Sha256HexError),
    derive(
        Debug,
        Clone,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        Display,
        AsRef,
        Deref,
        TryFrom,
        FromStr,
        Serialize,
        Deserialize,
    )
)]
pub struct AgentId(String);

impl AgentId {
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the secret value is not encrypted")]
pub struct EncryptedValueError;

/// A stored value of a former secret field, which only the upgrade reads: `v1:<key ID>:<nonce and ciphertext>`. The check only keeps plain text out.
#[nutype(
    validate(with = EncryptedValue::validate, error = EncryptedValueError),
    derive(Debug, Clone, PartialEq, Eq, AsRef, FromStr)
)]
pub struct EncryptedValue(String);

impl EncryptedValue {
    const MIN_CHARS: usize = 21;

    fn validate(text: &str) -> Result<(), EncryptedValueError> {
        if !text.starts_with("v1:")
            || text.chars().count() < Self::MIN_CHARS
            || !text
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':'))
        {
            return Err(EncryptedValueError);
        }
        Ok(())
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the value is not encrypted")]
pub struct SealedValueError;

/// An encrypted text or login: one byte for the format, 8 for the ID of the key, 24 for the nonce, and the encrypted
/// bytes with 16 more that show a change. The check only keeps readable text out.
#[nutype(
    validate(with = SealedValue::validate, error = SealedValueError),
    derive(Debug, Clone, PartialEq, Eq, AsRef)
)]
pub struct SealedValue(Vec<u8>);

impl SealedValue {
    pub const FORMAT: u8 = 2;
    /// How much longer it is than the readable value.
    pub const EXTRA_BYTES: usize = 49;

    fn validate(bytes: &[u8]) -> Result<(), SealedValueError> {
        if bytes.len() < Self::EXTRA_BYTES || bytes.first() != Some(&Self::FORMAT) {
            return Err(SealedValueError);
        }
        Ok(())
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.as_ref()
    }
}

/// Verified MCP client identity passed to `context.observe_agent(client, valid_until)`.
/// Structurally omits `binding`, which `context.observe_agent` explicitly forbids.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentClientIdentity {
    pub issuer: StoredOidcIssuer,
    pub subject: OidcSubject,
    pub client_id: String,
}

impl_str_partial_eq! {
    AgentName,
    AgentId,
}

impl_json_schema_delegate! {
    AgentName => String,
    AgentId => String,
}
