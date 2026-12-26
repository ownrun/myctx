use nutype::nutype;
use serde::{Deserialize, Serialize};

use crate::auth::{OidcSubject, StoredOidcIssuer};
use crate::storage::{Sha256Hex, Sha256HexError};

single_line_validator!(AgentName, AgentNameError, "agent name");

/// User-visible MCP agent display name (`1..=80` single-line Unicode chars, trimmed, no control chars).
#[nutype(
    sanitize(trim),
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

/// Strictly validated 64-character lowercase SHA-256 hex digest identifying a secret field or file target.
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
pub struct SecretFieldId(String);

impl SecretFieldId {
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

/// Strictly validated 64-character lowercase SHA-256 hex digest identifying an agent token connection.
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
pub struct ConnectionId(String);

impl ConnectionId {
    pub fn as_str(&self) -> &str {
        self.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the secret value is not encrypted")]
pub struct EncryptedValueError;

/// A stored secret value: `v1:<key ID>:<nonce and ciphertext>`. The check only keeps plain text out.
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
pub enum SecretFieldKeyError {
    #[error("Secret field keys must not be empty.")]
    Empty,
    #[error(
        "Secret field key exceeds maximum length of {} characters.",
        SecretFieldKey::MAX_CHARS
    )]
    TooLong,
    #[error("Secret field keys must not contain control characters.")]
    ControlCharacters,
}

/// Exact JSON key. Trimming here could redirect a read or approval to another field.
#[nutype(
    validate(with = SecretFieldKey::validate, error = SecretFieldKeyError),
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
pub struct SecretFieldKey(String);

impl SecretFieldKey {
    pub(super) const MAX_CHARS: usize = 128;

    fn validate(key: &str) -> Result<(), SecretFieldKeyError> {
        if key.trim().is_empty() {
            return Err(SecretFieldKeyError::Empty);
        }
        if key.chars().count() > Self::MAX_CHARS {
            return Err(SecretFieldKeyError::TooLong);
        }
        if key.chars().any(char::is_control) {
            return Err(SecretFieldKeyError::ControlCharacters);
        }
        Ok(())
    }

    pub fn as_str(&self) -> &str {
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
    SecretFieldId,
    ConnectionId,
    SecretFieldKey,
}

#[cfg(feature = "schemars")]
impl_json_schema_delegate! {
    AgentName => String,
    AgentId => String,
    SecretFieldId => String,
    ConnectionId => String,
    SecretFieldKey => String,
}
