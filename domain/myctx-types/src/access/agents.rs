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
