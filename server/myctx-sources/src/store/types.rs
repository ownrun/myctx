use std::time::Duration;

use jiff::Timestamp;
use myctx_caller::{AuthUser, ServiceError};
use myctx_db::Keys;
use myctx_plugin_imap::ImapCredentials;
pub use myctx_plugin_imap::{ImapCursor, ImapSourceConfig, SenderRule, parse_sender_rules_lines};
use myctx_plugin_paperless::PaperlessCredentials;
pub use myctx_plugin_paperless::PaperlessSourceConfig;
pub use myctx_types::{ImapTlsMode, SourceKind, SyncMode};
use myctx_types::{SealedValue, SourceName, SourceUuid, UserId, Username};
use serde::de::DeserializeOwned;

use crate::crypto::LoginBinding;

/// A source belongs to an immutable user ID. Audit records also carry the current username.
#[derive(Clone, Copy)]
pub struct SourceOwner<'a> {
    pub id: UserId,
    pub username: &'a Username,
}

impl<'a> From<&'a AuthUser> for SourceOwner<'a> {
    fn from(auth: &'a AuthUser) -> Self {
        Self {
            id: auth.caller.user_id(),
            username: &auth.db_role,
        }
    }
}

/// A new source, or a change of one. A new source needs new credentials.
pub struct SourceChange {
    pub name: SourceName,
    pub config: SourceConfig,
    pub credentials: CredentialUpdate,
    pub enabled: bool,
}

/// Credential mutation intent passed into transactional `update_source_tx`.
#[derive(Debug, Clone)]
pub enum CredentialUpdate {
    /// Keep the existing IMAP password (updating username if changed). Rejected if IMAP endpoint changes.
    KeepExisting { username: String },
    /// Replace IMAP credentials with a newly entered username and password.
    Replace(ImapCredentials),
    /// Keep the existing Paperless-ngx API token. Rejected if Paperless `base_url` changes.
    KeepExistingPaperless,
    /// Replace Paperless-ngx credentials with a newly entered API token.
    ReplacePaperless(PaperlessCredentials),
}

pub(crate) mod serde_opt_duration_secs {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer};

    #[expect(
        clippy::ref_option,
        reason = "serde `with` attribute passes &Option<T> to serialize"
    )]
    pub fn serialize<S>(value: &Option<Duration>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(d) => serializer.serialize_some(&d.as_secs()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Duration>, D::Error>
    where
        D: Deserializer<'de>,
    {
        Option::<u64>::deserialize(deserializer).map(|opt| opt.map(Duration::from_secs))
    }
}

/// Typed connector configuration stored inside `ingest.sources.config` alongside `ingest.sources.kind`.
/// Serializes as the inner connector object directly so existing IMAP JSONB rows stay 100% compatible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceConfig {
    Imap(ImapSourceConfig),
    Paperless(PaperlessSourceConfig),
}

impl SourceConfig {
    pub const fn kind(&self) -> SourceKind {
        match self {
            Self::Imap(_) => SourceKind::Imap,
            Self::Paperless(_) => SourceKind::Paperless,
        }
    }

    pub fn as_imap(&self) -> Option<&ImapSourceConfig> {
        match self {
            Self::Imap(cfg) => Some(cfg),
            Self::Paperless(_) => None,
        }
    }

    pub fn as_paperless(&self) -> Option<&PaperlessSourceConfig> {
        match self {
            Self::Paperless(cfg) => Some(cfg),
            Self::Imap(_) => None,
        }
    }

    pub const fn sync_mode(&self) -> SyncMode {
        match self {
            Self::Imap(cfg) => cfg.sync_mode,
            Self::Paperless(cfg) => cfg.sync_mode,
        }
    }

    pub fn set_sync_mode(&mut self, mode: SyncMode) {
        match self {
            Self::Imap(cfg) => cfg.sync_mode = mode,
            Self::Paperless(cfg) => cfg.sync_mode = mode,
        }
    }

    pub const fn poll_interval(&self) -> Duration {
        match self {
            Self::Imap(cfg) => cfg.poll_interval,
            Self::Paperless(_) => Duration::from_secs(300),
        }
    }

    pub fn default_tags(&self) -> &[String] {
        match self {
            Self::Imap(cfg) => &cfg.default_tags,
            Self::Paperless(cfg) => &cfg.default_tags,
        }
    }

    /// The server that gets the login. Every stored login names it, so this text must stay the same.
    pub fn login_endpoint(&self) -> String {
        match self {
            Self::Imap(cfg) => format!(
                "imap:{}:{}:{}",
                cfg.host.trim().to_ascii_lowercase(),
                cfg.port,
                cfg.tls_mode.as_str()
            ),
            Self::Paperless(cfg) => {
                format!("paperless:{}", cfg.base_url.trim().trim_end_matches('/'))
            }
        }
    }

    pub fn endpoint_changed(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Imap(a), Self::Imap(b)) => a.endpoint_changed(b),
            (Self::Paperless(a), Self::Paperless(b)) => a.endpoint_changed(b),
            _ => true,
        }
    }

    pub fn to_json_value(&self) -> Result<serde_json::Value, ServiceError> {
        match self {
            Self::Imap(cfg) => serde_json::to_value(cfg),
            Self::Paperless(cfg) => serde_json::to_value(cfg),
        }
        .map_err(|e| ServiceError::Internal(e.into()))
    }

    pub fn from_kind_and_json(
        kind: SourceKind,
        val: serde_json::Value,
    ) -> Result<Self, ServiceError> {
        match kind {
            SourceKind::Imap => {
                let cfg: ImapSourceConfig = serde_json::from_value(val).map_err(|e| {
                    ServiceError::Internal(anyhow::anyhow!(
                        "invalid ingest.sources.config IMAP JSON: {e}"
                    ))
                })?;
                Ok(Self::Imap(cfg))
            }
            SourceKind::Paperless => {
                let cfg: PaperlessSourceConfig = serde_json::from_value(val).map_err(|e| {
                    ServiceError::Internal(anyhow::anyhow!(
                        "invalid ingest.sources.config Paperless JSON: {e}"
                    ))
                })?;
                Ok(Self::Paperless(cfg))
            }
        }
    }
}

/// Full row from `ingest.sources` (includes encrypted credential bytes for internal sync/edit use).
#[derive(Debug, Clone)]
pub struct SourceRecord {
    pub id: SourceUuid,
    /// Immutable owner user UUID (`ingest.sources.owner_user_id -> context.users(id)`).
    pub owner_user_id: UserId,
    pub name: SourceName,
    pub kind: SourceKind,
    pub config: SourceConfig,
    pub login: SealedValue,
    pub enabled: bool,
    pub last_sync_at: Option<Timestamp>,
    pub last_success_at: Option<Timestamp>,
    pub next_sync_at: Option<Timestamp>,
    pub last_sync_count: i32,
    pub consecutive_errors: i16,
    pub last_error: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl SourceRecord {
    pub fn imap_config(&self) -> Option<&ImapSourceConfig> {
        self.config.as_imap()
    }

    pub fn paperless_config(&self) -> Option<&PaperlessSourceConfig> {
        self.config.as_paperless()
    }

    pub fn login_binding(&self) -> LoginBinding {
        LoginBinding::new(self.id, self.owner_user_id, &self.config)
    }

    /// Fails if the login was saved for another kind of service.
    pub fn open_login<T: DeserializeOwned>(&self, keys: &Keys) -> Result<T, ServiceError> {
        self.login_binding().open(keys, &self.login)
    }
}
