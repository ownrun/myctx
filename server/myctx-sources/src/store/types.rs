use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use myctx_core::error::AppError;
use myctx_core::types::AuthUser;
use myctx_core::validated::{ImapFolder, Tag, UserId};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::{
    CredentialKeyVersion, EndpointBinding, ImapCredentials, PaperlessCredentials,
    PaperlessEndpointBinding, SourceCipher,
};
use crate::paperless::validate_and_normalize_base_url;

pub const SOURCE_KIND_IMAP: &str = "imap";
pub const SOURCE_KIND_PAPERLESS: &str = "paperless";
pub const MAX_PAPERLESS_DOC_ID: u64 = 999_999_999_999;
const MAX_FOLDERS: usize = 20;
pub const MAX_TAGS: usize = 20;
const MAX_SENDER_RULES: usize = 50;

/// Supported ingestion source connector kinds persisted in `ingest.sources.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    #[default]
    Imap,
    Paperless,
}

impl SourceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Imap => SOURCE_KIND_IMAP,
            Self::Paperless => SOURCE_KIND_PAPERLESS,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, AppError> {
        match raw {
            SOURCE_KIND_IMAP => Ok(Self::Imap),
            SOURCE_KIND_PAPERLESS => Ok(Self::Paperless),
            other => Err(AppError::Internal(anyhow::anyhow!(
                "unsupported ingest source kind {other:?}"
            ))),
        }
    }

    pub fn parse_user_input(raw: &str) -> Result<Self, AppError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | SOURCE_KIND_IMAP => Ok(Self::Imap),
            SOURCE_KIND_PAPERLESS => Ok(Self::Paperless),
            other => Err(AppError::BadRequest(format!(
                "Unsupported connector kind {other:?}; expected 'imap' or 'paperless'."
            ))),
        }
    }
}

/// A source belongs to an immutable user ID. Audit records also carry the current username.
#[derive(Clone, Copy)]
pub struct SourceOwner<'a> {
    pub id: UserId,
    pub username: &'a str,
}

impl<'a> From<&'a AuthUser> for SourceOwner<'a> {
    fn from(auth: &'a AuthUser) -> Self {
        Self {
            id: auth.user_id,
            username: auth.db_role.as_str(),
        }
    }
}

/// The store accepts encrypted credentials on create and an explicit mutation on update.
pub struct SourceChange<C = CredentialUpdate> {
    pub name: String,
    pub config: SourceConfig,
    pub credentials: C,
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

/// Supported TLS transport modes for IMAP (plaintext IMAP is intentionally disallowed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImapTlsMode {
    /// Implicit TLS over port 993 (IMAPS).
    #[default]
    Implicit,
    /// Opportunistic-forbidden mandatory STARTTLS upgrade (typically port 143).
    StartTls,
}

impl ImapTlsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Implicit => "implicit",
            Self::StartTls => "starttls",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, AppError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "implicit" | "imaps" | "tls" => Ok(Self::Implicit),
            "starttls" => Ok(Self::StartTls),
            other => Err(AppError::BadRequest(format!(
                "unsupported TLS mode {other:?}; expected 'implicit' or 'starttls'"
            ))),
        }
    }
}

/// Background polling mode persisted inside `ingest.sources.config.sync_mode`.
/// - `Manual`: never auto-polled in the background; active for on-demand MCP `search_emails` /
///   `get_email` / `import_email` and explicit manual syncs.
/// - `Auto`: polled periodically by the background scheduler according to `poll_interval_secs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    Manual,
    #[default]
    Auto,
}

impl SyncMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Auto => "auto",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, AppError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "manual" => Ok(Self::Manual),
            other => Err(AppError::BadRequest(format!(
                "unsupported sync_mode {other:?}; expected 'manual' or 'auto'"
            ))),
        }
    }
}

/// Optional deterministic routing/tagging rule matched against email sender/subject.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SenderRule {
    /// Case-insensitive substring matched against `From` address/display name or `List-Id`.
    pub from_contains: String,
    /// Optional case-insensitive substring matched against `Subject`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_contains: Option<String>,
    /// Tags added to imported documents matching this rule (lowercase).
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Non-secret configuration persisted in `ingest.sources.config` for an IMAP source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImapSourceConfig {
    pub host: String,
    #[serde(default = "default_imap_port")]
    pub port: u16,
    #[serde(default)]
    pub tls_mode: ImapTlsMode,
    #[serde(default = "default_folders")]
    pub folders: Vec<String>,
    #[serde(default = "default_tags")]
    pub default_tags: Vec<String>,
    #[serde(default)]
    pub sender_rules: Vec<SenderRule>,
    /// When true, only emails matching at least one `sender_rules` entry are imported.
    #[serde(default)]
    pub only_matching_rules: bool,
    #[serde(default = "default_true")]
    pub save_attachments: bool,
    #[serde(default = "default_max_initial")]
    pub max_initial_messages: u32,
    #[serde(default = "default_poll_interval")]
    pub poll_interval_secs: u64,
    #[serde(default = "default_sync_mode")]
    pub sync_mode: SyncMode,
}

fn default_imap_port() -> u16 {
    993
}
fn default_folders() -> Vec<String> {
    vec!["INBOX".to_string()]
}
fn default_tags() -> Vec<String> {
    vec!["email".to_string()]
}
fn default_true() -> bool {
    true
}
fn default_max_initial() -> u32 {
    50
}
fn default_poll_interval() -> u64 {
    300
}
fn default_sync_mode() -> SyncMode {
    SyncMode::Auto
}

impl ImapSourceConfig {
    /// Returns true if any IMAP connection endpoint field (`host`, `port`, `tls_mode`) differs.
    pub fn endpoint_changed(&self, other: &Self) -> bool {
        self.host != other.host || self.port != other.port || self.tls_mode != other.tls_mode
    }

    pub fn validate_and_normalize(&mut self, max_initial_cap: u32) -> Result<(), AppError> {
        self.host = self.host.trim().to_ascii_lowercase();
        if self.host.is_empty()
            || self.host.len() > 253
            || self
                .host
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '@'))
        {
            return Err(AppError::BadRequest(
                "IMAP host must be a valid hostname or IP address without scheme or path."
                    .to_string(),
            ));
        }

        if self.port == 0 {
            return Err(AppError::BadRequest(
                "IMAP port must be between 1 and 65535.".to_string(),
            ));
        }

        let mut seen_folders = BTreeSet::new();
        let mut clean_folders = Vec::new();
        self.folders.iter().try_for_each(|raw| {
            if raw.trim().is_empty() {
                return Ok::<_, AppError>(());
            }
            let canonical = ImapFolder::try_new(raw)?.into_inner();
            if seen_folders.insert(canonical.clone()) {
                clean_folders.push(canonical);
            }
            Ok::<_, AppError>(())
        })?;
        if clean_folders.is_empty() {
            clean_folders.push("INBOX".to_string());
        }
        if clean_folders.len() > MAX_FOLDERS {
            return Err(AppError::BadRequest(format!(
                "At most {MAX_FOLDERS} IMAP folders may be configured per source."
            )));
        }
        self.folders = clean_folders;

        // Ensure "email" is included BEFORE enforcing MAX_TAGS so default_tags never exceeds MAX_TAGS.
        self.default_tags = Tag::merge_list(
            self.default_tags
                .iter()
                .map(String::as_str)
                .chain(["email"]),
            MAX_TAGS,
        )?;

        if self.sender_rules.len() > MAX_SENDER_RULES {
            return Err(AppError::BadRequest(format!(
                "At most {MAX_SENDER_RULES} sender rules may be configured per source."
            )));
        }
        let mut clean_rules = Vec::with_capacity(self.sender_rules.len());
        self.sender_rules.iter().try_for_each(|rule| {
            let from = rule.from_contains.trim().to_lowercase();
            let subj = rule
                .subject_contains
                .as_deref()
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty());
            if from.is_empty() && subj.is_none() {
                return Ok::<_, AppError>(());
            }
            if from.chars().count() > 200 || from.chars().any(char::is_control) {
                return Err(AppError::BadRequest(
                    "Sender rule matcher is invalid or too long.".to_string(),
                ));
            }
            if let Some(ref s) = subj
                && (s.chars().count() > 200 || s.chars().any(char::is_control))
            {
                return Err(AppError::BadRequest(
                    "Subject rule matcher is invalid or too long.".to_string(),
                ));
            }
            let tags = Tag::merge_list(&rule.tags, MAX_TAGS)?;
            clean_rules.push(SenderRule {
                from_contains: from,
                subject_contains: subj,
                tags,
            });
            Ok::<_, AppError>(())
        })?;
        self.sender_rules = clean_rules;

        if self.only_matching_rules && self.sender_rules.is_empty() {
            return Err(AppError::BadRequest(
                "'Only import matching rules' requires at least one sender/subject rule."
                    .to_string(),
            ));
        }

        let cap = max_initial_cap.clamp(1, 500);
        self.max_initial_messages = self.max_initial_messages.clamp(1, cap);
        self.poll_interval_secs = self.poll_interval_secs.clamp(60, 86_400);

        Ok(())
    }

    /// Format sender rules into a compact human-editable line format (`from_contains=tag1,tag2`).
    pub fn format_rules_lines(&self) -> String {
        let mut lines = Vec::with_capacity(self.sender_rules.len());
        self.sender_rules.iter().for_each(|r| {
            let matcher = match &r.subject_contains {
                Some(subj) if !r.from_contains.is_empty() => {
                    format!("{}|{}", r.from_contains, subj)
                }
                Some(subj) => format!("|{subj}"),
                None => r.from_contains.clone(),
            };
            if r.tags.is_empty() {
                lines.push(matcher);
            } else {
                lines.push(format!("{}={}", matcher, r.tags.join(",")));
            }
        });
        lines.join("\n")
    }
}

/// Parse user-entered multi-line sender rules (`from_contains[|subject_contains]=tag1,tag2`).
pub fn parse_sender_rules_lines(raw: &str) -> Result<Vec<SenderRule>, AppError> {
    let mut rules = Vec::new();
    raw.lines().for_each(|line| {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return;
        }
        let (matcher_part, tags_part) = match trimmed.split_once('=') {
            Some((m, t)) => (m.trim(), t.trim()),
            None => (trimmed, ""),
        };
        let (from_part, subj_part) = match matcher_part.split_once('|') {
            Some((f, s)) => (f.trim(), Some(s.trim())),
            None => (matcher_part, None),
        };
        let tags: Vec<String> = tags_part
            .split(',')
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        rules.push(SenderRule {
            from_contains: from_part.to_string(),
            subject_contains: subj_part.filter(|s| !s.is_empty()).map(str::to_string),
            tags,
        });
    });
    Ok(rules)
}

/// Non-secret configuration persisted in `ingest.sources.config` for a Paperless-ngx source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaperlessSourceConfig {
    pub base_url: String,
    #[serde(default = "default_paperless_tags")]
    pub default_tags: Vec<String>,
    #[serde(default)]
    pub include_tags: Vec<String>,
    #[serde(default)]
    pub save_pdf: bool,
    #[serde(default = "default_paperless_sync_mode")]
    pub sync_mode: SyncMode,
}

fn default_paperless_tags() -> Vec<String> {
    vec!["paperless".to_string()]
}

fn default_paperless_sync_mode() -> SyncMode {
    SyncMode::Manual
}

impl PaperlessSourceConfig {
    /// Returns true if the Paperless-ngx server URL differs.
    pub fn endpoint_changed(&self, other: &Self) -> bool {
        self.base_url != other.base_url
    }

    pub fn validate_and_normalize(&mut self) -> Result<(), AppError> {
        self.base_url = validate_and_normalize_base_url(&self.base_url)?;

        self.default_tags = Tag::merge_list(
            self.default_tags
                .iter()
                .map(String::as_str)
                .chain(["paperless"]),
            MAX_TAGS,
        )?;
        self.include_tags = Tag::merge_list(&self.include_tags, MAX_TAGS)?;
        Ok(())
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

    pub const fn poll_interval_secs(&self) -> u64 {
        match self {
            Self::Imap(cfg) => cfg.poll_interval_secs,
            Self::Paperless(_) => 300,
        }
    }

    pub fn default_tags(&self) -> &[String] {
        match self {
            Self::Imap(cfg) => &cfg.default_tags,
            Self::Paperless(cfg) => &cfg.default_tags,
        }
    }

    pub fn endpoint_changed(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Imap(a), Self::Imap(b)) => a.endpoint_changed(b),
            (Self::Paperless(a), Self::Paperless(b)) => a.endpoint_changed(b),
            _ => true,
        }
    }

    pub fn to_json_value(&self) -> Result<serde_json::Value, AppError> {
        match self {
            Self::Imap(cfg) => serde_json::to_value(cfg),
            Self::Paperless(cfg) => serde_json::to_value(cfg),
        }
        .map_err(|e| AppError::Internal(e.into()))
    }

    pub fn from_kind_and_json(kind: SourceKind, val: serde_json::Value) -> Result<Self, AppError> {
        match kind {
            SourceKind::Imap => {
                let cfg: ImapSourceConfig = serde_json::from_value(val).map_err(|e| {
                    AppError::Internal(anyhow::anyhow!(
                        "invalid ingest.sources.config IMAP JSON: {e}"
                    ))
                })?;
                Ok(Self::Imap(cfg))
            }
            SourceKind::Paperless => {
                let cfg: PaperlessSourceConfig = serde_json::from_value(val).map_err(|e| {
                    AppError::Internal(anyhow::anyhow!(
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
    pub id: Uuid,
    /// Immutable owner user UUID (`ingest.sources.owner_user_id -> context.users(id)`).
    pub owner_user_id: UserId,
    /// Immutable AES-256-GCM AAD owner identifier (`ingest.sources.aad_owner`):
    /// preserves legacy pre-migration username slugs (e.g. `'alice'`) or `owner_user_id.to_string()`
    /// for newly created sources so ciphertexts decrypt seamlessly across username renames.
    pub aad_owner: String,
    pub name: String,
    pub kind: SourceKind,
    pub config: SourceConfig,
    pub credentials_enc: Vec<u8>,
    pub credentials_nonce: Vec<u8>,
    pub key_version: CredentialKeyVersion,
    pub enabled: bool,
    pub last_sync_at: Option<DateTime<Utc>>,
    pub last_success_at: Option<DateTime<Utc>>,
    pub next_sync_at: Option<DateTime<Utc>>,
    pub last_sync_count: i32,
    pub consecutive_errors: i16,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl SourceRecord {
    pub fn imap_config(&self) -> Option<&ImapSourceConfig> {
        self.config.as_imap()
    }

    pub fn paperless_config(&self) -> Option<&PaperlessSourceConfig> {
        self.config.as_paperless()
    }

    /// Typed IMAP endpoint binding used for v2 AES-256-GCM AAD verification.
    /// Uses `self.aad_owner` verbatim so legacy pre-migration rows decrypt seamlessly.
    pub fn endpoint_binding(&self) -> Option<EndpointBinding<'_>> {
        self.config.as_imap().map(|cfg| EndpointBinding {
            owner_role: self.aad_owner.as_str(),
            source_id: self.id,
            host: &cfg.host,
            port: cfg.port,
            tls_mode: cfg.tls_mode,
        })
    }

    /// Typed Paperless endpoint binding used for v2 AES-256-GCM AAD verification.
    /// Uses `self.aad_owner` verbatim so legacy pre-migration rows decrypt seamlessly.
    pub fn paperless_endpoint_binding(&self) -> Option<PaperlessEndpointBinding<'_>> {
        self.config
            .as_paperless()
            .map(|cfg| PaperlessEndpointBinding {
                owner_role: self.aad_owner.as_str(),
                source_id: self.id,
                base_url: &cfg.base_url,
            })
    }

    /// Verify that this source's stored AES-256-GCM credentials decrypt cleanly using `self.aad_owner`
    /// without returning plaintext secrets (used by offline `users merge` preflight/verification).
    pub fn verify_credentials_decryptable(&self, cipher: &SourceCipher) -> anyhow::Result<()> {
        match self.kind {
            SourceKind::Imap => {
                let binding = self.endpoint_binding().ok_or_else(|| {
                    anyhow::anyhow!("source {} has kind=imap but non-IMAP config", self.id)
                })?;
                let _creds = cipher.decrypt_for_endpoint(
                    &binding,
                    self.key_version,
                    &self.credentials_enc,
                    &self.credentials_nonce,
                )?;
                Ok(())
            }
            SourceKind::Paperless => {
                let binding = self.paperless_endpoint_binding().ok_or_else(|| {
                    anyhow::anyhow!(
                        "source {} has kind=paperless but non-Paperless config",
                        self.id
                    )
                })?;
                let _creds = cipher.decrypt_paperless_for_endpoint(
                    &binding,
                    self.key_version,
                    &self.credentials_enc,
                    &self.credentials_nonce,
                )?;
                Ok(())
            }
        }
    }
}

/// Incremental IMAP watermark row from `ingest.imap_cursors`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImapCursor {
    pub source_id: Uuid,
    pub folder: String,
    pub uidvalidity: u32,
    pub last_uid: u32,
}
