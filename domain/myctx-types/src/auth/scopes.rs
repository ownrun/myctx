use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::access::AgentId;

/// Canonical OAuth / RLS capability scopes enforced across Rust handlers and PostgreSQL 18
/// `AS RESTRICTIVE` policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AuthScope {
    #[serde(rename = "context:read")]
    ContextRead,
    #[serde(rename = "context:write")]
    ContextWrite,
    #[serde(rename = "sharing:write")]
    SharingWrite,
    #[serde(rename = "vault:read")]
    VaultRead,
    #[serde(rename = "vault:write")]
    VaultWrite,
    #[serde(rename = "sources:read")]
    SourcesRead,
    #[serde(rename = "sources:write")]
    SourcesWrite,
    /// Internal-only scope minted exclusively for authenticated Web Console BFF sessions.
    /// NEVER accepted from external OAuth 2.1 JWTs or TOML `external_as` scope lists.
    #[serde(rename = "console:full")]
    ConsoleFull,
}

impl AuthScope {
    /// Canonical lowercase scope string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ContextRead => "context:read",
            Self::ContextWrite => "context:write",
            Self::SharingWrite => "sharing:write",
            Self::VaultRead => "vault:read",
            Self::VaultWrite => "vault:write",
            Self::SourcesRead => "sources:read",
            Self::SourcesWrite => "sources:write",
            Self::ConsoleFull => "console:full",
        }
    }

    /// Parse a canonical external OAuth 2.1 scope token. NEVER accepts `"console:full"`.
    pub fn parse_external(raw: &str) -> Option<Self> {
        match raw.trim() {
            "context:read" => Some(Self::ContextRead),
            "context:write" => Some(Self::ContextWrite),
            "sharing:write" => Some(Self::SharingWrite),
            "vault:read" => Some(Self::VaultRead),
            "vault:write" => Some(Self::VaultWrite),
            "sources:read" => Some(Self::SourcesRead),
            "sources:write" => Some(Self::SourcesWrite),
            _ => None,
        }
    }

    /// Returns `true` for standard OIDC / OAuth protocol scopes permitted in `external_as`
    /// metadata alongside canonical `AuthScope` values.
    pub fn is_oidc_protocol_scope(raw: &str) -> bool {
        matches!(
            raw.trim(),
            "openid" | "profile" | "email" | "groups" | "offline_access"
        )
    }
}

impl fmt::Display for AuthScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validation failure when constructing an `EffectiveScopes` set.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidScopeCombination {
    #[error("console:full is an internal-only scope and cannot be requested externally")]
    InternalScopeForbidden,
    #[error("scope {write_scope:?} requires {read_scope:?}")]
    WriteRequiresRead {
        write_scope: &'static str,
        read_scope: &'static str,
    },
}

/// Validated, canonical set of active scopes enforcing the write-requires-read lattice
/// (`context:write -> context:read`, `sharing:write -> context:read`,
/// `vault:write -> vault:read`, `sources:write -> sources:read`, with `context:*` and
/// `vault:*` remaining strictly independent).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EffectiveScopes {
    grants: BTreeSet<AuthScope>,
    // Preserve the verified registration when narrowing scopes for a file link.
    agent_id: Option<AgentId>,
    background: bool,
}

impl EffectiveScopes {
    /// Mark work a server worker does for a person without an assistant.
    /// PostgreSQL refuses ordinary scopes that have neither this label nor an agent ID.
    pub fn for_background(mut self) -> Self {
        self.background = true;
        self
    }

    pub fn is_background(&self) -> bool {
        self.background
    }

    pub fn with_agent(mut self, id: Option<AgentId>) -> Self {
        self.agent_id = id;
        self
    }

    pub fn agent_id(&self) -> Option<&AgentId> {
        self.agent_id.as_ref()
    }

    /// Readers may ask. Only an approved, audited request returns a field.
    /// Preserve access by ID for vault-only clients.
    pub fn can_request_secrets(&self) -> bool {
        self.has(AuthScope::ContextRead) || self.has(AuthScope::VaultRead)
    }

    /// Full internal scope set for authenticated Web Console BFF sessions (`{ console:full }`).
    pub fn console_full() -> Self {
        let mut set = BTreeSet::new();
        set.insert(AuthScope::ConsoleFull);
        Self {
            grants: set,
            agent_id: None,
            background: false,
        }
    }

    /// Construct and validate a scope set from any iterable of `AuthScope` values.
    pub fn from_scopes(
        iter: impl IntoIterator<Item = AuthScope>,
    ) -> Result<Self, InvalidScopeCombination> {
        let set: BTreeSet<AuthScope> = iter.into_iter().collect();
        if set.contains(&AuthScope::ConsoleFull) {
            return Ok(Self::console_full());
        }
        Self::validate_lattice(&set)?;
        Ok(Self {
            grants: set,
            agent_id: None,
            background: false,
        })
    }

    /// Parse a whitespace-delimited external OAuth 2.1 `scope` string.
    /// Rejects `"console:full"` and bare write-only scope combinations; ignores standard OIDC
    /// protocol scopes (`openid`, `profile`, `email`, `groups`, `offline_access`) and unknown
    /// non-internal vendor scopes.
    pub fn from_external_scope_str(scope_str: &str) -> Result<Self, InvalidScopeCombination> {
        let set = scope_str
            .split_ascii_whitespace()
            .filter_map(|tok| {
                if tok == AuthScope::ConsoleFull.as_str() {
                    Some(Err(InvalidScopeCombination::InternalScopeForbidden))
                } else {
                    AuthScope::parse_external(tok).map(Ok)
                }
            })
            .collect::<Result<BTreeSet<_>, _>>()?;
        Self::validate_lattice(&set)?;
        Ok(Self {
            grants: set,
            agent_id: None,
            background: false,
        })
    }

    fn validate_lattice(set: &BTreeSet<AuthScope>) -> Result<(), InvalidScopeCombination> {
        let missing_read = [
            (AuthScope::ContextWrite, AuthScope::ContextRead),
            (AuthScope::SharingWrite, AuthScope::ContextRead),
            (AuthScope::VaultWrite, AuthScope::VaultRead),
            (AuthScope::SourcesWrite, AuthScope::SourcesRead),
        ]
        .into_iter()
        .find(|(write_scope, read_scope)| set.contains(write_scope) && !set.contains(read_scope));
        match missing_read {
            Some((write_scope, read_scope)) => Err(InvalidScopeCombination::WriteRequiresRead {
                write_scope: write_scope.as_str(),
                read_scope: read_scope.as_str(),
            }),
            None => Ok(()),
        }
    }

    /// Returns `true` when no scopes are held.
    pub fn is_empty(&self) -> bool {
        self.grants.is_empty()
    }

    /// Returns `true` when this scope set grants `scope` (`console:full` grants all scopes).
    pub fn has(&self, scope: AuthScope) -> bool {
        self.grants.contains(&AuthScope::ConsoleFull) || self.grants.contains(&scope)
    }

    /// Returns `true` when this scope set is an internal Console BFF session (`console:full`).
    pub fn is_console_full(&self) -> bool {
        self.grants.contains(&AuthScope::ConsoleFull)
    }

    /// Returns `true` when database transactions need `myctx_vault` (`vault:read`,
    /// `vault:write`, or `console:full`).
    pub fn needs_vault_role(&self) -> bool {
        self.grants.contains(&AuthScope::ConsoleFull)
            || self.grants.contains(&AuthScope::VaultRead)
            || self.grants.contains(&AuthScope::VaultWrite)
    }

    /// Alias for `needs_vault_role()` checking whether scopes intersect vault capabilities.
    pub fn intersects_vault(&self) -> bool {
        self.needs_vault_role()
    }

    /// Comma-separated GUC value written into `myctx.scopes`.
    pub fn to_guc_value(&self) -> String {
        let scopes: Vec<_> = self.grants.iter().map(|s| s.as_str()).collect();
        scopes.join(",")
    }

    /// Canonical sorted list of scope strings (for `orient` and API responses).
    pub fn to_strings(&self) -> Vec<String> {
        self.grants.iter().map(|s| s.as_str().to_string()).collect()
    }

    /// Iterate over canonical active scopes in sorted order.
    pub fn iter(&self) -> impl Iterator<Item = AuthScope> + '_ {
        self.grants.iter().copied()
    }
}
