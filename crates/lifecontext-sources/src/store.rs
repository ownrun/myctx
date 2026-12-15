use std::collections::{BTreeSet, HashSet};

use chrono::{DateTime, Utc};
pub use lifecontext_core::audit::{
    AUDIT_ACTOR_CLI, AUDIT_ACTOR_SCHEDULER, AUDIT_ACTOR_UI, AuditEvent, AuditLogRow,
    SourceAuditAction, SourceAuditActor, SourceAuditMeta, insert_audit_event,
    insert_audit_event_in_tx, list_user_audit_log,
};
use lifecontext_core::error::AppError;
use lifecontext_core::validated::{ImapFolder, SourceName, Tag, UserId};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::crypto::{
    CredentialKeyVersion, EncryptedCredentials, EndpointBinding, ImapCredentials,
    PaperlessCredentials, PaperlessEndpointBinding, SourceCipher,
};
use crate::paperless::validate_and_normalize_base_url;

pub const SOURCE_KIND_IMAP: &str = "imap";
pub const SOURCE_KIND_PAPERLESS: &str = "paperless";
pub const MAX_PAPERLESS_DOC_ID: u64 = 999_999_999_999;
pub const MAX_ERROR_BACKOFF_SECS: u64 = 21_600;
const MAX_FOLDERS: usize = 20;
const MAX_TAGS: usize = 20;
const MAX_SENDER_RULES: usize = 50;
/// Advisory xact lock namespace salt for per-user source quota serialization (`"lcsq"`).
const SOURCE_QUOTA_LOCK_SALT: i64 = 0x6c63_7371;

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
    /// Tags added to imported items matching this rule (lowercase).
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
        for raw in &self.folders {
            if raw.trim().is_empty() {
                continue;
            }
            let canonical = ImapFolder::try_new(raw)?.into_inner();
            if seen_folders.insert(canonical.clone()) {
                clean_folders.push(canonical);
            }
        }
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
        let mut default_tags_with_email = self.default_tags.clone();
        default_tags_with_email.push("email".to_string());
        self.default_tags = normalize_tag_list(&default_tags_with_email, MAX_TAGS)?;

        if self.sender_rules.len() > MAX_SENDER_RULES {
            return Err(AppError::BadRequest(format!(
                "At most {MAX_SENDER_RULES} sender rules may be configured per source."
            )));
        }
        let mut clean_rules = Vec::with_capacity(self.sender_rules.len());
        for rule in &self.sender_rules {
            let from = rule.from_contains.trim().to_lowercase();
            let subj = rule
                .subject_contains
                .as_deref()
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty());
            if from.is_empty() && subj.is_none() {
                continue;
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
            let tags = normalize_tag_list(&rule.tags, MAX_TAGS)?;
            clean_rules.push(SenderRule {
                from_contains: from,
                subject_contains: subj,
                tags,
            });
        }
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
        for r in &self.sender_rules {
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
        }
        lines.join("\n")
    }
}

/// Parse user-entered multi-line sender rules (`from_contains[|subject_contains]=tag1,tag2`).
pub fn parse_sender_rules_lines(raw: &str) -> Result<Vec<SenderRule>, AppError> {
    let mut rules = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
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
    }
    Ok(rules)
}

pub fn normalize_tag_list(raw: &[String], max_count: usize) -> Result<Vec<String>, AppError> {
    let mut set = BTreeSet::new();
    for tag in raw {
        if tag.trim().is_empty() {
            continue;
        }
        set.insert(Tag::try_new(tag)?.into_inner());
    }
    if set.len() > max_count {
        return Err(AppError::BadRequest(format!(
            "At most {max_count} tags are allowed."
        )));
    }
    Ok(set.into_iter().collect())
}

pub fn validate_source_name(raw: &str) -> Result<String, AppError> {
    SourceName::try_new(raw)
        .map(SourceName::into_inner)
        .map_err(AppError::from)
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

        let mut default_tags_with_paperless = self.default_tags.clone();
        default_tags_with_paperless.push("paperless".to_string());
        self.default_tags = normalize_tag_list(&default_tags_with_paperless, MAX_TAGS)?;
        self.include_tags = normalize_tag_list(&self.include_tags, MAX_TAGS)?;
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

fn parse_source_row(row: sqlx::postgres::PgRow) -> Result<SourceRecord, AppError> {
    let raw_owner_id: Uuid = row.get("owner_user_id");
    let owner_user_id =
        UserId::from_non_nil(raw_owner_id).map_err(|e| AppError::Internal(e.into()))?;
    let aad_owner: String = row.get("aad_owner");
    let raw_kind: String = row.get("kind");
    let kind = SourceKind::parse(&raw_kind)?;
    let raw_key_version: i16 = row.get("key_version");
    let key_version =
        CredentialKeyVersion::try_from(raw_key_version).map_err(AppError::Internal)?;
    let config_val: serde_json::Value = row.get("config");
    let config = SourceConfig::from_kind_and_json(kind, config_val)?;

    Ok(SourceRecord {
        id: row.get("id"),
        owner_user_id,
        aad_owner,
        name: row.get("name"),
        kind,
        config,
        credentials_enc: row.get("credentials_enc"),
        credentials_nonce: row.get("credentials_nonce"),
        key_version,
        enabled: row.get("enabled"),
        last_sync_at: row.get("last_sync_at"),
        last_success_at: row.get("last_success_at"),
        next_sync_at: row.get("next_sync_at"),
        last_sync_count: row.get("last_sync_count"),
        consecutive_errors: row.get("consecutive_errors"),
        last_error: row.get("last_error"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    })
}

macro_rules! source_select_sql {
    ($rest:expr) => {
        concat!(
            "SELECT s.id, s.owner_user_id, s.aad_owner, s.name, s.kind, s.config, \
             s.credentials_enc, s.credentials_nonce, s.key_version, \
             s.enabled, s.last_sync_at, s.last_success_at, s.next_sync_at, \
             s.last_sync_count, s.consecutive_errors, s.last_error, s.created_at, s.updated_at\n",
            $rest
        )
    };
}

pub async fn list_user_sources(
    pool: &PgPool,
    owner_user_id: UserId,
) -> Result<Vec<SourceRecord>, AppError> {
    let rows = sqlx::query(source_select_sql!(
        "FROM ingest.sources s
         WHERE s.owner_user_id = $1
         ORDER BY s.created_at ASC"
    ))
    .bind(owner_user_id.as_uuid())
    .fetch_all(pool)
    .await
    .map_err(AppError::from_sqlx)?;
    rows.into_iter().map(parse_source_row).collect()
}

pub async fn get_user_source(
    pool: &PgPool,
    owner_user_id: UserId,
    source_id: Uuid,
) -> Result<Option<SourceRecord>, AppError> {
    let row = sqlx::query(source_select_sql!(
        "FROM ingest.sources s
         WHERE s.id = $1 AND s.owner_user_id = $2"
    ))
    .bind(source_id)
    .bind(owner_user_id.as_uuid())
    .fetch_optional(pool)
    .await
    .map_err(AppError::from_sqlx)?;
    row.map(parse_source_row).transpose()
}

/// Fetch a single enabled source for syncing, verifying that both the source and its owner are enabled.
pub async fn get_enabled_source_for_sync(
    pool: &PgPool,
    source_id: Uuid,
) -> Result<Option<SourceRecord>, AppError> {
    let row = sqlx::query(source_select_sql!(
        "FROM ingest.sources s
         JOIN mcp.users_ro u ON u.user_id = s.owner_user_id AND u.enabled = TRUE
         WHERE s.id = $1 AND s.enabled = TRUE"
    ))
    .bind(source_id)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from_sqlx)?;
    row.map(parse_source_row).transpose()
}

fn collect_valid_source_rows(rows: Vec<sqlx::postgres::PgRow>) -> Vec<SourceRecord> {
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let row_id: Option<Uuid> = row.try_get("id").ok();
        match parse_source_row(row) {
            Ok(src) => out.push(src),
            Err(err) => {
                tracing::error!(
                    source_id = ?row_id,
                    error = %err,
                    "skipping malformed ingest.sources row during sweep"
                );
            }
        }
    }
    out
}

/// List all enabled `auto` IMAP sources owned by enabled users in `mcp.users_ro` that are due for background sync.
/// Sources with `config->>'sync_mode' = 'manual'` and non-IMAP sources are excluded from background polling.
pub async fn list_due_sources(pool: &PgPool) -> Result<Vec<SourceRecord>, AppError> {
    let rows = sqlx::query(source_select_sql!(
        "FROM ingest.sources s
         JOIN mcp.users_ro u ON u.user_id = s.owner_user_id AND u.enabled = TRUE
         WHERE s.enabled = TRUE
           AND s.kind = 'imap'
           AND COALESCE(s.config->>'sync_mode', 'auto') <> 'manual'
           AND (s.next_sync_at IS NULL OR s.next_sync_at <= now())
         ORDER BY s.next_sync_at ASC NULLS FIRST, s.created_at ASC"
    ))
    .fetch_all(pool)
    .await
    .map_err(AppError::from_sqlx)?;
    Ok(collect_valid_source_rows(rows))
}

/// List all enabled sources for CLI `sync-sources` (optionally filtered to a single `owner_user_id`).
pub async fn list_all_enabled_sources(
    pool: &PgPool,
    owner_user_id: Option<UserId>,
) -> Result<Vec<SourceRecord>, AppError> {
    let rows = sqlx::query(source_select_sql!(
        "FROM ingest.sources s
         JOIN mcp.users_ro u ON u.user_id = s.owner_user_id AND u.enabled = TRUE
         WHERE s.enabled = TRUE
           AND ($1::uuid IS NULL OR s.owner_user_id = $1)
         ORDER BY u.username ASC, s.created_at ASC"
    ))
    .bind(owner_user_id.map(UserId::into_uuid))
    .fetch_all(pool)
    .await
    .map_err(AppError::from_sqlx)?;
    Ok(collect_valid_source_rows(rows))
}

pub async fn count_user_sources(pool: &PgPool, owner_user_id: UserId) -> Result<i64, AppError> {
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM ingest.sources WHERE owner_user_id = $1")
            .bind(owner_user_id.as_uuid())
            .fetch_one(pool)
            .await
            .map_err(AppError::from_sqlx)?;
    Ok(count)
}

macro_rules! source_returning_cols {
    () => {
        "id, owner_user_id, aad_owner, name, kind, config, \
         credentials_enc, credentials_nonce, key_version, \
         enabled, last_sync_at, last_success_at, next_sync_at, \
         last_sync_count, consecutive_errors, last_error, created_at, updated_at"
    };
}

fn map_source_name_conflict(name: &str, err: sqlx::Error) -> AppError {
    if let sqlx::Error::Database(ref db_err) = err
        && db_err.constraint() == Some("uq_ingest_sources_owner_name")
    {
        return AppError::Conflict(format!(
            "A source named {name:?} already exists for your account."
        ));
    }
    AppError::from_sqlx(err)
}

fn source_audit_details(
    source: &SourceRecord,
    update_flags: Option<(bool, bool)>,
) -> serde_json::Value {
    let mut details = match &source.config {
        SourceConfig::Imap(cfg) => serde_json::json!({
            "name": source.name,
            "kind": source.kind.as_str(),
            "host": cfg.host,
            "port": cfg.port,
            "tls_mode": cfg.tls_mode.as_str(),
            "sync_mode": cfg.sync_mode.as_str(),
            "enabled": source.enabled,
        }),
        SourceConfig::Paperless(cfg) => serde_json::json!({
            "name": source.name,
            "kind": source.kind.as_str(),
            "base_url": cfg.base_url,
            "save_pdf": cfg.save_pdf,
            "sync_mode": cfg.sync_mode.as_str(),
            "enabled": source.enabled,
        }),
    };
    if let (Some((secret_rotated, endpoint_changed)), Some(obj)) =
        (update_flags, details.as_object_mut())
    {
        let rotated_key = match source.config {
            SourceConfig::Imap(_) => "password_rotated",
            SourceConfig::Paperless(_) => "token_rotated",
        };
        obj.insert(rotated_key.to_string(), serde_json::json!(secret_rotated));
        obj.insert(
            "endpoint_changed".to_string(),
            serde_json::json!(endpoint_changed),
        );
    }
    details
}

#[allow(clippy::too_many_arguments)]
async fn insert_source_audit_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    owner_user_id: UserId,
    owner_username: &str,
    source_id: Uuid,
    action: SourceAuditAction,
    audit_meta: SourceAuditMeta<'_>,
    include_enc_key_id: bool,
    details: serde_json::Value,
) -> Result<(), AppError> {
    insert_audit_event_in_tx(
        tx,
        &AuditEvent {
            owner_user_id: Some(owner_user_id),
            owner_role: owner_username,
            source_id: Some(source_id),
            action,
            actor: audit_meta.actor,
            auth_key_id: audit_meta.auth_key_id,
            session_jti: audit_meta.session_jti,
            enc_key_id: if include_enc_key_id {
                audit_meta.enc_key_id
            } else {
                None
            },
            details,
        },
    )
    .await
}

/// Atomically enforce `max_sources_per_user`, insert a new connector source (setting
/// `aad_owner = owner_user_id.to_string()`), and append `source.created` to `ingest.audit_log`
/// inside one transaction serialized per `owner_user_id` via advisory xact lock.
#[allow(clippy::too_many_arguments)]
pub async fn create_source_with_limit(
    pool: &PgPool,
    id: Uuid,
    owner_user_id: UserId,
    owner_username: &str,
    max_sources_per_user: usize,
    name: &str,
    config: &SourceConfig,
    creds: &EncryptedCredentials,
    enabled: bool,
    audit_meta: SourceAuditMeta<'_>,
) -> Result<SourceRecord, AppError> {
    let config_json = config.to_json_value()?;
    let aad_owner = owner_user_id.to_string();
    let mut tx = pool.begin().await.map_err(AppError::from_sqlx)?;

    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, $2::bigint))")
        .bind(owner_user_id.as_uuid())
        .bind(SOURCE_QUOTA_LOCK_SALT)
        .execute(&mut *tx)
        .await
        .map_err(AppError::from_sqlx)?;

    let current_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM ingest.sources WHERE owner_user_id = $1")
            .bind(owner_user_id.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .map_err(AppError::from_sqlx)?;

    if current_count as usize >= max_sources_per_user {
        return Err(AppError::BadRequest(format!(
            "Source limit reached (max {max_sources_per_user} sources per user)."
        )));
    }

    let sql = concat!(
        "INSERT INTO ingest.sources (
           id, owner_user_id, aad_owner, name, kind, config,
           credentials_enc, credentials_nonce, key_version, enabled
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING ",
        source_returning_cols!()
    );
    let row = sqlx::query(sql)
        .bind(id)
        .bind(owner_user_id.as_uuid())
        .bind(&aad_owner)
        .bind(name)
        .bind(config.kind().as_str())
        .bind(config_json)
        .bind(&creds.ciphertext)
        .bind(creds.nonce.as_slice())
        .bind(creds.key_version.as_i16())
        .bind(enabled)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_source_name_conflict(name, e))?;
    let created = parse_source_row(row)?;

    insert_source_audit_in_tx(
        &mut tx,
        owner_user_id,
        owner_username,
        created.id,
        SourceAuditAction::SourceCreated,
        audit_meta,
        true,
        source_audit_details(&created, None),
    )
    .await?;

    tx.commit().await.map_err(AppError::from_sqlx)?;
    Ok(created)
}

/// Atomically lock the source row (`FOR UPDATE`), verify endpoint-swap credential rules against the
/// locked state, re-encrypt credentials when needed (preserving `aad_owner` verbatim), update the
/// row, reset cursors if IMAP endpoint or credentials changed, and record `source.updated` in
/// `ingest.audit_log`.
#[allow(clippy::too_many_arguments)]
pub async fn update_source_tx(
    pool: &PgPool,
    cipher: &SourceCipher,
    owner_user_id: UserId,
    owner_username: &str,
    source_id: Uuid,
    name: &str,
    config: &SourceConfig,
    cred_update: CredentialUpdate,
    enabled: bool,
    audit_meta: SourceAuditMeta<'_>,
) -> Result<Option<(SourceRecord, String)>, AppError> {
    update_source_tx_with_options(
        pool,
        cipher,
        owner_user_id,
        owner_username,
        source_id,
        name,
        config,
        cred_update,
        enabled,
        audit_meta,
        false,
    )
    .await
}

/// Atomically updates an existing source under `FOR UPDATE`. When `preserve_existing_sync_mode`
/// is true (e.g. a `PUT /api/sources/{id}` payload that omitted `sync_mode`), the locked row's
/// existing `sync_mode` is preserved so callers cannot accidentally flip `manual` -> `auto`.
#[allow(clippy::too_many_arguments)]
pub async fn update_source_tx_with_options(
    pool: &PgPool,
    cipher: &SourceCipher,
    owner_user_id: UserId,
    owner_username: &str,
    source_id: Uuid,
    name: &str,
    config: &SourceConfig,
    cred_update: CredentialUpdate,
    enabled: bool,
    audit_meta: SourceAuditMeta<'_>,
    preserve_existing_sync_mode: bool,
) -> Result<Option<(SourceRecord, String)>, AppError> {
    let mut tx = pool.begin().await.map_err(AppError::from_sqlx)?;

    let existing = sqlx::query(
        "SELECT aad_owner, kind, config, credentials_enc, credentials_nonce, key_version
         FROM ingest.sources
         WHERE id = $1 AND owner_user_id = $2
         FOR UPDATE",
    )
    .bind(source_id)
    .bind(owner_user_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let Some(existing_row) = existing else {
        return Ok(None);
    };

    let existing_aad_owner: String = existing_row.get("aad_owner");
    let existing_kind_raw: String = existing_row.get("kind");
    let existing_kind = SourceKind::parse(&existing_kind_raw)?;
    if existing_kind != config.kind() {
        return Err(AppError::BadRequest(
            "Cannot change a source's connector kind.".to_string(),
        ));
    }

    let existing_config_val: serde_json::Value = existing_row.get("config");
    let existing_creds_enc: Vec<u8> = existing_row.get("credentials_enc");
    let existing_creds_nonce: Vec<u8> = existing_row.get("credentials_nonce");
    let existing_key_version_raw: i16 = existing_row.get("key_version");
    let existing_key_version =
        CredentialKeyVersion::try_from(existing_key_version_raw).map_err(AppError::Internal)?;
    let prev_config = SourceConfig::from_kind_and_json(existing_kind, existing_config_val).ok();

    let mut effective_config = config.clone();
    if preserve_existing_sync_mode && let Some(prev) = &prev_config {
        effective_config.set_sync_mode(prev.sync_mode());
    }
    let config_json = effective_config.to_json_value()?;

    let endpoint_changed = match &prev_config {
        Some(prev) => prev.endpoint_changed(&effective_config),
        None => true,
    };

    let (new_creds, final_username, secret_rotated) = match (&effective_config, cred_update) {
        (SourceConfig::Imap(imap_cfg), CredentialUpdate::Replace(creds)) => {
            let new_binding = EndpointBinding {
                owner_role: existing_aad_owner.as_str(),
                source_id,
                host: &imap_cfg.host,
                port: imap_cfg.port,
                tls_mode: imap_cfg.tls_mode,
            };
            let username = creds.username.clone();
            let enc = cipher
                .encrypt_for_endpoint(&new_binding, &creds)
                .map_err(|e| {
                    tracing::error!(error = %e, "failed encrypting updated credentials");
                    AppError::Internal(anyhow::anyhow!("Failed encrypting updated credentials."))
                })?;
            (Some(enc), username, true)
        }
        (SourceConfig::Imap(imap_cfg), CredentialUpdate::KeepExisting { username }) => {
            // Prevent write-only password exfiltration via host/port/TLS swap against locked row.
            if endpoint_changed {
                return Err(AppError::BadRequest(
                    "Password must be re-entered when changing IMAP host, port, or TLS mode."
                        .to_string(),
                ));
            }
            let trimmed_user = username.trim();
            if trimmed_user.is_empty() {
                return Err(AppError::BadRequest(
                    "Username must not be empty.".to_string(),
                ));
            }
            let prev_cfg = prev_config
                .as_ref()
                .and_then(SourceConfig::as_imap)
                .ok_or_else(|| {
                    AppError::BadRequest(
                        "Unable to read existing source configuration; please enter a new password."
                            .to_string(),
                    )
                })?;
            let prev_binding = EndpointBinding {
                owner_role: existing_aad_owner.as_str(),
                source_id,
                host: &prev_cfg.host,
                port: prev_cfg.port,
                tls_mode: prev_cfg.tls_mode,
            };
            let mut prev_creds = cipher
                .decrypt_for_endpoint(
                    &prev_binding,
                    existing_key_version,
                    &existing_creds_enc,
                    &existing_creds_nonce,
                )
                .map_err(|_| {
                    AppError::BadRequest(
                        "Unable to decrypt existing credentials; please enter a new password."
                            .to_string(),
                    )
                })?;

            // Re-encrypt if username changed OR opportunistically upgrade legacy v1 ciphertext to v2.
            if prev_creds.username != trimmed_user
                || existing_key_version == CredentialKeyVersion::V1Legacy
            {
                let new_binding = EndpointBinding {
                    owner_role: existing_aad_owner.as_str(),
                    source_id,
                    host: &imap_cfg.host,
                    port: imap_cfg.port,
                    tls_mode: imap_cfg.tls_mode,
                };
                prev_creds.username = trimmed_user.to_string();
                prev_creds
                    .validate()
                    .map_err(|e| AppError::BadRequest(e.to_string()))?;
                let enc = cipher
                    .encrypt_for_endpoint(&new_binding, &prev_creds)
                    .map_err(|_| {
                        AppError::Internal(anyhow::anyhow!("Failed encrypting updated username."))
                    })?;
                (Some(enc), trimmed_user.to_string(), false)
            } else {
                (None, trimmed_user.to_string(), false)
            }
        }
        (SourceConfig::Paperless(pl_cfg), CredentialUpdate::ReplacePaperless(creds)) => {
            let new_binding = PaperlessEndpointBinding {
                owner_role: existing_aad_owner.as_str(),
                source_id,
                base_url: &pl_cfg.base_url,
            };
            let enc = cipher
                .encrypt_paperless_for_endpoint(&new_binding, &creds)
                .map_err(|e| {
                    tracing::error!(error = %e, "failed encrypting updated Paperless credentials");
                    AppError::Internal(anyhow::anyhow!("Failed encrypting updated credentials."))
                })?;
            (Some(enc), String::new(), true)
        }
        (SourceConfig::Paperless(_), CredentialUpdate::KeepExistingPaperless) => {
            // Prevent write-only API token exfiltration via server URL swap against locked row.
            if endpoint_changed {
                return Err(AppError::BadRequest(
                    "API token must be re-entered when changing Paperless server URL.".to_string(),
                ));
            }
            let prev_cfg = prev_config
                .as_ref()
                .and_then(SourceConfig::as_paperless)
                .ok_or_else(|| {
                    AppError::BadRequest(
                        "Unable to read existing Paperless configuration; please enter a new API token."
                            .to_string(),
                    )
                })?;
            let prev_binding = PaperlessEndpointBinding {
                owner_role: existing_aad_owner.as_str(),
                source_id,
                base_url: &prev_cfg.base_url,
            };
            let _ = cipher
                .decrypt_paperless_for_endpoint(
                    &prev_binding,
                    existing_key_version,
                    &existing_creds_enc,
                    &existing_creds_nonce,
                )
                .map_err(|_| {
                    AppError::BadRequest(
                        "Unable to decrypt existing Paperless credentials; please enter a new API token."
                            .to_string(),
                    )
                })?;
            (None, String::new(), false)
        }
        _ => {
            return Err(AppError::BadRequest(
                "Credential update does not match source connector kind.".to_string(),
            ));
        }
    };

    let creds_changed = new_creds
        .as_ref()
        .is_some_and(|c| c.ciphertext != existing_creds_enc);
    let reset_cursors = existing_kind == SourceKind::Imap && (endpoint_changed || creds_changed);

    let row = sqlx::query(concat!(
        "UPDATE ingest.sources
         SET name = $3, config = $4,
             credentials_enc = COALESCE($5, credentials_enc),
             credentials_nonce = COALESCE($6, credentials_nonce),
             key_version = COALESCE($7, key_version),
             enabled = $8, last_error = NULL, consecutive_errors = 0,
             next_sync_at = NULL, updated_at = now()
         WHERE id = $1 AND owner_user_id = $2
         RETURNING ",
        source_returning_cols!()
    ))
    .bind(source_id)
    .bind(owner_user_id.as_uuid())
    .bind(name)
    .bind(config_json)
    .bind(new_creds.as_ref().map(|c| c.ciphertext.as_slice()))
    .bind(new_creds.as_ref().map(|c| c.nonce.as_slice()))
    .bind(new_creds.as_ref().map(|c| c.key_version.as_i16()))
    .bind(enabled)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| map_source_name_conflict(name, e))?;

    let Some(updated_row) = row else {
        return Ok(None);
    };
    let updated = parse_source_row(updated_row)?;

    if reset_cursors {
        sqlx::query("DELETE FROM ingest.imap_cursors WHERE source_id = $1")
            .bind(source_id)
            .execute(&mut *tx)
            .await
            .map_err(AppError::from_sqlx)?;
    }

    insert_source_audit_in_tx(
        &mut tx,
        owner_user_id,
        owner_username,
        updated.id,
        SourceAuditAction::SourceUpdated,
        audit_meta,
        true,
        source_audit_details(&updated, Some((secret_rotated, endpoint_changed))),
    )
    .await?;

    tx.commit().await.map_err(AppError::from_sqlx)?;
    Ok(Some((updated, final_username)))
}

pub async fn toggle_source_enabled_with_audit(
    pool: &PgPool,
    owner_user_id: UserId,
    owner_username: &str,
    source_id: Uuid,
    audit_meta: SourceAuditMeta<'_>,
) -> Result<Option<bool>, AppError> {
    let mut tx = pool.begin().await.map_err(AppError::from_sqlx)?;
    let enabled: Option<bool> = sqlx::query_scalar(
        "UPDATE ingest.sources
         SET enabled = NOT enabled,
             next_sync_at = CASE WHEN NOT enabled THEN NULL ELSE next_sync_at END,
             updated_at = now()
         WHERE id = $1 AND owner_user_id = $2
         RETURNING enabled",
    )
    .bind(source_id)
    .bind(owner_user_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let Some(new_enabled) = enabled else {
        return Ok(None);
    };

    insert_source_audit_in_tx(
        &mut tx,
        owner_user_id,
        owner_username,
        source_id,
        SourceAuditAction::SourceToggled,
        audit_meta,
        false,
        serde_json::json!({ "enabled": new_enabled }),
    )
    .await?;

    tx.commit().await.map_err(AppError::from_sqlx)?;
    Ok(Some(new_enabled))
}

pub async fn delete_source_with_audit(
    pool: &PgPool,
    owner_user_id: UserId,
    owner_username: &str,
    source_id: Uuid,
    audit_meta: SourceAuditMeta<'_>,
) -> Result<bool, AppError> {
    let mut tx = pool.begin().await.map_err(AppError::from_sqlx)?;
    let res = sqlx::query("DELETE FROM ingest.sources WHERE id = $1 AND owner_user_id = $2")
        .bind(source_id)
        .bind(owner_user_id.as_uuid())
        .execute(&mut *tx)
        .await
        .map_err(AppError::from_sqlx)?;

    if res.rows_affected() == 0 {
        return Ok(false);
    }

    insert_source_audit_in_tx(
        &mut tx,
        owner_user_id,
        owner_username,
        source_id,
        SourceAuditAction::SourceDeleted,
        audit_meta,
        false,
        serde_json::json!({}),
    )
    .await?;

    tx.commit().await.map_err(AppError::from_sqlx)?;
    Ok(true)
}

/// Compute exponential retry backoff (in seconds) after a failed sync attempt:
/// `base_poll_secs * 2^(min(consecutive_errors, 6))`, capped at 6 hours (`21_600` seconds).
pub fn compute_error_backoff_secs(base_poll_secs: u64, consecutive_errors: i16) -> u64 {
    let base = base_poll_secs.clamp(60, 86_400);
    let shift = u32::try_from(consecutive_errors.max(0)).unwrap_or(0).min(6);
    base.saturating_mul(1u64 << shift)
        .min(MAX_ERROR_BACKOFF_SECS)
}

pub async fn record_sync_success(
    pool: &PgPool,
    source_id: Uuid,
    imported_count: u32,
    poll_interval_secs: u64,
) -> Result<(), AppError> {
    let interval_secs = poll_interval_secs.clamp(60, 86_400) as f64;
    sqlx::query(
        "UPDATE ingest.sources
         SET last_sync_at = now(),
             last_success_at = now(),
             next_sync_at = now() + make_interval(secs => $3),
             last_sync_count = $2,
             consecutive_errors = 0,
             last_error = NULL,
             updated_at = now()
         WHERE id = $1",
    )
    .bind(source_id)
    .bind(i32::try_from(imported_count).unwrap_or(i32::MAX))
    .bind(interval_secs)
    .execute(pool)
    .await
    .map_err(AppError::from_sqlx)?;
    Ok(())
}

pub async fn record_sync_error(
    pool: &PgPool,
    source_id: Uuid,
    base_poll_secs: u64,
    prev_consecutive_errors: i16,
    error_message: &str,
) -> Result<(), AppError> {
    let bounded: String = error_message.chars().take(500).collect();
    let backoff_secs = compute_error_backoff_secs(base_poll_secs, prev_consecutive_errors) as f64;
    sqlx::query(
        "UPDATE ingest.sources
         SET last_sync_at = now(),
             next_sync_at = now() + make_interval(secs => $3),
             consecutive_errors = LEAST(32767, consecutive_errors + 1)::smallint,
             last_error = $2,
             updated_at = now()
         WHERE id = $1",
    )
    .bind(source_id)
    .bind(bounded)
    .bind(backoff_secs)
    .execute(pool)
    .await
    .map_err(AppError::from_sqlx)?;
    Ok(())
}

pub async fn get_imap_cursor(
    pool: &PgPool,
    source_id: Uuid,
    folder: &str,
) -> Result<Option<ImapCursor>, AppError> {
    let row = sqlx::query(
        "SELECT source_id, folder, uidvalidity, last_uid
         FROM ingest.imap_cursors
         WHERE source_id = $1 AND folder = $2",
    )
    .bind(source_id)
    .bind(folder)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from_sqlx)?;

    Ok(row.map(|r| {
        let uv: i64 = r.get("uidvalidity");
        let lu: i64 = r.get("last_uid");
        ImapCursor {
            source_id: r.get("source_id"),
            folder: r.get("folder"),
            uidvalidity: u32::try_from(uv).unwrap_or(0),
            last_uid: u32::try_from(lu).unwrap_or(0),
        }
    }))
}

pub async fn upsert_imap_cursor(
    pool: &PgPool,
    source_id: Uuid,
    folder: &str,
    uidvalidity: u32,
    last_uid: u32,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO ingest.imap_cursors (source_id, folder, uidvalidity, last_uid, updated_at)
         VALUES ($1, $2, $3, $4, now())
         ON CONFLICT (source_id, folder)
         DO UPDATE SET
           uidvalidity = EXCLUDED.uidvalidity,
           last_uid = CASE
             WHEN ingest.imap_cursors.uidvalidity = EXCLUDED.uidvalidity
               THEN GREATEST(ingest.imap_cursors.last_uid, EXCLUDED.last_uid)
             ELSE EXCLUDED.last_uid
           END,
           updated_at = now()",
    )
    .bind(source_id)
    .bind(folder)
    .bind(i64::from(uidvalidity))
    .bind(i64::from(last_uid))
    .execute(pool)
    .await
    .map_err(AppError::from_sqlx)?;
    Ok(())
}

/// Exact ASCII byte length of a valid email `external_key`:
/// `"email:"` (6) + 32 lowercase hex source UUID + `":"` (1) + 24 lowercase hex SHA-256 prefix = 63 bytes.
pub const EMAIL_EXTERNAL_KEY_LEN: usize = 63;

const INVALID_EMAIL_KEY_MSG: &str =
    "Invalid `external_key`: expected source-bound `email:<source32>:<hash24>` key.";
const INVALID_PAPERLESS_KEY_MSG: &str =
    "Invalid `external_key`: expected source-bound `paperless:<source32>:<doc_id>` key.";

/// Validate that `external_key` strictly matches `email:<source32>:<hash24>` (exact 63 ASCII bytes,
/// lowercase hex, bound to `source_id`). Rejects raw subjects, cross-source keys, uppercase hex,
/// whitespace, or control characters before any SQL touches `ingest.email_triage`.
pub fn validate_email_external_key(source_id: Uuid, external_key: &str) -> Result<(), AppError> {
    let expected_prefix = format!("email:{}:", source_id.simple());
    let Some(suffix) = external_key.strip_prefix(&expected_prefix) else {
        return Err(AppError::BadRequest(INVALID_EMAIL_KEY_MSG.to_string()));
    };
    if external_key.len() != EMAIL_EXTERNAL_KEY_LEN
        || suffix.len() != 24
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(AppError::BadRequest(INVALID_EMAIL_KEY_MSG.to_string()));
    }
    Ok(())
}

/// Validate a Paperless-ngx document ID (`1..=999_999_999_999`, matching SQL `[0-9]{1,12}`).
pub fn validate_paperless_doc_id(doc_id: u64) -> Result<(), AppError> {
    if doc_id == 0 || doc_id > MAX_PAPERLESS_DOC_ID {
        return Err(AppError::BadRequest(
            "Invalid `doc_id`: must be between 1 and 999999999999.".to_string(),
        ));
    }
    Ok(())
}

/// Format the canonical source-bound Paperless `external_key`: `paperless:<source32>:<doc_id>`.
pub fn format_paperless_external_key(source_id: Uuid, doc_id: u64) -> String {
    format!("paperless:{}:{doc_id}", source_id.simple())
}

/// Format the canonical Paperless `vault.files.external_uri`: `paperless:doc/<doc_id>`.
pub fn format_paperless_external_uri(doc_id: u64) -> String {
    format!("paperless:doc/{doc_id}")
}

/// Validate that `external_key` strictly matches `paperless:<source32>:<doc_id>` (`1..=12` ASCII digits,
/// bound to `source_id`, no leading zeros or control characters).
pub fn validate_paperless_external_key(
    source_id: Uuid,
    external_key: &str,
) -> Result<u64, AppError> {
    let expected_prefix = format!("paperless:{}:", source_id.simple());
    let Some(suffix) = external_key.strip_prefix(&expected_prefix) else {
        return Err(AppError::BadRequest(INVALID_PAPERLESS_KEY_MSG.to_string()));
    };
    if suffix.is_empty()
        || suffix.len() > 12
        || suffix.starts_with('0')
        || !suffix.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(AppError::BadRequest(INVALID_PAPERLESS_KEY_MSG.to_string()));
    }
    let doc_id: u64 = suffix
        .parse()
        .map_err(|_| AppError::BadRequest(INVALID_PAPERLESS_KEY_MSG.to_string()))?;
    validate_paperless_doc_id(doc_id)?;
    Ok(doc_id)
}

/// Validate that `external_key` matches EITHER `email:<source32>:<hash24>` OR `paperless:<source32>:<doc_id>`.
pub fn validate_triage_external_key(source_id: Uuid, external_key: &str) -> Result<(), AppError> {
    if external_key.starts_with("paperless:") {
        validate_paperless_external_key(source_id, external_key)?;
        Ok(())
    } else {
        validate_email_external_key(source_id, external_key)
    }
}

const DISMISS_TRIAGE_SQL: &str =
    "INSERT INTO ingest.email_triage (owner_user_id, source_id, external_key, status)
         VALUES ($1, $2, $3, 'dismissed')
         ON CONFLICT (source_id, external_key) DO NOTHING";

const UNDISMISS_TRIAGE_SQL: &str = "DELETE FROM ingest.email_triage
         WHERE owner_user_id = $1 AND source_id = $2 AND external_key = $3";

/// Idempotently mark an email as `dismissed` in `ingest.email_triage` (`ON CONFLICT DO NOTHING`,
/// requiring only `INSERT` privilege - zero `UPDATE`).
pub async fn dismiss_email(
    pool: &PgPool,
    owner_user_id: UserId,
    source_id: Uuid,
    external_key: &str,
) -> Result<(), AppError> {
    validate_email_external_key(source_id, external_key)?;
    dismiss_triage_key(pool, owner_user_id, source_id, external_key).await
}

/// Idempotently mark any supported feed item (`email:` or `paperless:`) as `dismissed` in `ingest.email_triage`.
pub async fn dismiss_triage_key(
    pool: &PgPool,
    owner_user_id: UserId,
    source_id: Uuid,
    external_key: &str,
) -> Result<(), AppError> {
    validate_triage_external_key(source_id, external_key)?;
    sqlx::query(DISMISS_TRIAGE_SQL)
        .bind(owner_user_id.as_uuid())
        .bind(source_id)
        .bind(external_key)
        .execute(pool)
        .await
        .map_err(AppError::from_sqlx)?;
    Ok(())
}

/// Atomically dismiss an email in `ingest.email_triage` and record `email.dismissed` in
/// `ingest.audit_log` with `{ "external_key": ... }` ONLY (zero subject/sender/body).
pub async fn dismiss_email_with_audit(
    pool: &PgPool,
    owner_user_id: UserId,
    owner_username: &str,
    source_id: Uuid,
    external_key: &str,
    audit_meta: SourceAuditMeta<'_>,
) -> Result<(), AppError> {
    validate_email_external_key(source_id, external_key)?;
    dismiss_triage_key_with_audit(
        pool,
        owner_user_id,
        owner_username,
        source_id,
        external_key,
        audit_meta,
    )
    .await
}

/// Atomically dismiss a supported feed item (`email:` or `paperless:`) in `ingest.email_triage`
/// and append an audit event with `{ "external_key": ... }` ONLY.
pub async fn dismiss_triage_key_with_audit(
    pool: &PgPool,
    owner_user_id: UserId,
    owner_username: &str,
    source_id: Uuid,
    external_key: &str,
    audit_meta: SourceAuditMeta<'_>,
) -> Result<(), AppError> {
    validate_triage_external_key(source_id, external_key)?;
    let mut tx = pool.begin().await.map_err(AppError::from_sqlx)?;
    sqlx::query(DISMISS_TRIAGE_SQL)
        .bind(owner_user_id.as_uuid())
        .bind(source_id)
        .bind(external_key)
        .execute(&mut *tx)
        .await
        .map_err(AppError::from_sqlx)?;

    insert_source_audit_in_tx(
        &mut tx,
        owner_user_id,
        owner_username,
        source_id,
        SourceAuditAction::EmailDismissed,
        audit_meta,
        false,
        serde_json::json!({ "external_key": external_key }),
    )
    .await?;

    tx.commit().await.map_err(AppError::from_sqlx)?;
    Ok(())
}

/// Remove a dismissed email triage entry from `ingest.email_triage` (idempotent; returns whether a row was deleted).
pub async fn undismiss_email(
    pool: &PgPool,
    owner_user_id: UserId,
    source_id: Uuid,
    external_key: &str,
) -> Result<bool, AppError> {
    validate_email_external_key(source_id, external_key)?;
    undismiss_triage_key(pool, owner_user_id, source_id, external_key).await
}

/// Remove any supported dismissed triage entry (`email:` or `paperless:`) from `ingest.email_triage`.
pub async fn undismiss_triage_key(
    pool: &PgPool,
    owner_user_id: UserId,
    source_id: Uuid,
    external_key: &str,
) -> Result<bool, AppError> {
    validate_triage_external_key(source_id, external_key)?;
    let res = sqlx::query(UNDISMISS_TRIAGE_SQL)
        .bind(owner_user_id.as_uuid())
        .bind(source_id)
        .bind(external_key)
        .execute(pool)
        .await
        .map_err(AppError::from_sqlx)?;
    Ok(res.rows_affected() > 0)
}

/// Atomically remove a dismissed email triage entry and record `email.undismissed` in `ingest.audit_log`
/// with `{ "external_key": ... }` ONLY (zero subject/sender/body).
pub async fn undismiss_email_with_audit(
    pool: &PgPool,
    owner_user_id: UserId,
    owner_username: &str,
    source_id: Uuid,
    external_key: &str,
    audit_meta: SourceAuditMeta<'_>,
) -> Result<bool, AppError> {
    validate_email_external_key(source_id, external_key)?;
    undismiss_triage_key_with_audit(
        pool,
        owner_user_id,
        owner_username,
        source_id,
        external_key,
        audit_meta,
    )
    .await
}

/// Atomically remove a supported dismissed triage entry (`email:` or `paperless:`) and record audit.
pub async fn undismiss_triage_key_with_audit(
    pool: &PgPool,
    owner_user_id: UserId,
    owner_username: &str,
    source_id: Uuid,
    external_key: &str,
    audit_meta: SourceAuditMeta<'_>,
) -> Result<bool, AppError> {
    validate_triage_external_key(source_id, external_key)?;
    let mut tx = pool.begin().await.map_err(AppError::from_sqlx)?;
    let res = sqlx::query(UNDISMISS_TRIAGE_SQL)
        .bind(owner_user_id.as_uuid())
        .bind(source_id)
        .bind(external_key)
        .execute(&mut *tx)
        .await
        .map_err(AppError::from_sqlx)?;

    insert_source_audit_in_tx(
        &mut tx,
        owner_user_id,
        owner_username,
        source_id,
        SourceAuditAction::EmailUndismissed,
        audit_meta,
        false,
        serde_json::json!({ "external_key": external_key }),
    )
    .await?;

    tx.commit().await.map_err(AppError::from_sqlx)?;
    Ok(res.rows_affected() > 0)
}

/// Batch-lookup dismissed `external_key` values for one `owner_user_id` in a single indexed query.
pub async fn list_dismissed_keys(
    pool: &PgPool,
    owner_user_id: UserId,
    keys: &[String],
) -> Result<HashSet<String>, AppError> {
    if keys.is_empty() {
        return Ok(HashSet::new());
    }
    let rows = sqlx::query(
        "SELECT external_key
         FROM ingest.email_triage
         WHERE owner_user_id = $1
           AND external_key = ANY($2)
           AND status = 'dismissed'",
    )
    .bind(owner_user_id.as_uuid())
    .bind(keys)
    .fetch_all(pool)
    .await
    .map_err(AppError::from_sqlx)?;

    let mut dismissed = HashSet::with_capacity(rows.len());
    for row in rows {
        dismissed.insert(row.get::<String, _>("external_key"));
    }
    Ok(dismissed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_format_sender_rules_roundtrip() -> anyhow::Result<()> {
        let input = "\
# School newsletters
school-portal.example=school,kids
@school.edu|field trip=school,trip
teacher@school.edu
";
        let rules = parse_sender_rules_lines(input)?;
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].from_contains, "school-portal.example");
        assert_eq!(rules[0].subject_contains, None);
        assert_eq!(rules[0].tags, vec!["school", "kids"]);
        assert_eq!(rules[1].from_contains, "@school.edu");
        assert_eq!(rules[1].subject_contains.as_deref(), Some("field trip"));
        assert_eq!(rules[1].tags, vec!["school", "trip"]);
        assert_eq!(rules[2].from_contains, "teacher@school.edu");
        assert!(rules[2].tags.is_empty());

        let mut cfg = ImapSourceConfig {
            host: "IMAP.GMAIL.COM".to_string(),
            port: 993,
            tls_mode: ImapTlsMode::Implicit,
            folders: vec![" INBOX ".to_string(), "INBOX".to_string()],
            default_tags: vec!["Personal".to_string()],
            sender_rules: rules,
            only_matching_rules: false,
            save_attachments: true,
            max_initial_messages: 999,
            poll_interval_secs: 10,
            sync_mode: SyncMode::Auto,
        };
        cfg.validate_and_normalize(100)?;
        assert_eq!(cfg.host, "imap.gmail.com");
        assert_eq!(cfg.folders, vec!["INBOX"]);
        assert_eq!(cfg.default_tags, vec!["email", "personal"]);
        assert_eq!(cfg.max_initial_messages, 100);
        assert_eq!(cfg.poll_interval_secs, 60);
        assert!(
            cfg.format_rules_lines()
                .contains("school-portal.example=kids,school")
        );
        Ok(())
    }

    #[test]
    fn config_rejects_bad_host_and_empty_matching_rules() {
        let mut bad_host = ImapSourceConfig {
            host: "https://imap.gmail.com".to_string(),
            port: 993,
            tls_mode: ImapTlsMode::Implicit,
            folders: vec![],
            default_tags: vec![],
            sender_rules: vec![],
            only_matching_rules: false,
            save_attachments: true,
            max_initial_messages: 50,
            poll_interval_secs: 300,
            sync_mode: SyncMode::Auto,
        };
        assert!(bad_host.validate_and_normalize(50).is_err());

        let mut bad_only = ImapSourceConfig {
            host: "imap.gmail.com".to_string(),
            port: 993,
            tls_mode: ImapTlsMode::Implicit,
            folders: vec![],
            default_tags: vec![],
            sender_rules: vec![],
            only_matching_rules: true,
            save_attachments: true,
            max_initial_messages: 50,
            poll_interval_secs: 300,
            sync_mode: SyncMode::Auto,
        };
        assert!(bad_only.validate_and_normalize(50).is_err());
    }

    #[test]
    fn config_deduplicates_inbox_case_insensitively_enforces_max_tags_and_folds_unicode()
    -> anyhow::Result<()> {
        // 1. INBOX dedup + Cyrillic Unicode lowercasing
        let mut cfg = ImapSourceConfig {
            host: "imap.example.com".to_string(),
            port: 993,
            tls_mode: ImapTlsMode::Implicit,
            folders: vec![
                "inbox".to_string(),
                "INBOX".to_string(),
                "InBoX".to_string(),
                "Archive".to_string(),
            ],
            default_tags: vec!["Школа".to_string(), "школа".to_string()],
            sender_rules: vec![SenderRule {
                from_contains: "Отправитель".to_string(),
                subject_contains: Some("Расписание".to_string()),
                tags: vec!["Учёба".to_string()],
            }],
            only_matching_rules: false,
            save_attachments: true,
            max_initial_messages: 50,
            poll_interval_secs: 300,
            sync_mode: SyncMode::Auto,
        };
        cfg.validate_and_normalize(50)?;
        assert_eq!(cfg.folders, vec!["INBOX", "Archive"]);
        assert_eq!(cfg.default_tags, vec!["email", "школа"]);
        assert_eq!(cfg.sender_rules[0].from_contains, "отправитель");
        assert_eq!(
            cfg.sender_rules[0].subject_contains.as_deref(),
            Some("расписание")
        );
        assert_eq!(cfg.sender_rules[0].tags, vec!["учёба"]);

        // 2. MAX_TAGS enforced AFTER ensuring "email" is included:
        //    20 distinct non-"email" tags + "email" = 21 -> rejected!
        let mut too_many = cfg.clone();
        too_many.default_tags = (0..MAX_TAGS).map(|i| format!("tag{i}")).collect();
        assert!(too_many.validate_and_normalize(50).is_err());

        //    19 distinct non-"email" tags + "email" = 20 -> accepted!
        let mut exact_max = cfg;
        exact_max.default_tags = (0..(MAX_TAGS - 1)).map(|i| format!("tag{i}")).collect();
        exact_max.validate_and_normalize(50)?;
        assert_eq!(exact_max.default_tags.len(), MAX_TAGS);
        assert!(exact_max.default_tags.contains(&"email".to_string()));
        Ok(())
    }

    #[rstest::rstest]
    // 300s base poll interval doubles up to 2^6 = 64x (19200s <= 21600s)
    #[case::base300_err0(300, 0, 300)]
    #[case::base300_err1(300, 1, 600)]
    #[case::base300_err2(300, 2, 1_200)]
    #[case::base300_err3(300, 3, 2_400)]
    #[case::base300_err4(300, 4, 4_800)]
    #[case::base300_err5(300, 5, 9_600)]
    #[case::base300_err6(300, 6, 19_200)]
    #[case::base300_err10(300, 10, 19_200)]
    #[case::base300_err_max(300, i16::MAX, 19_200)]
    // 600s base hits the 6h (21_600s) cap at 6 consecutive errors
    #[case::base600_err5(600, 5, 19_200)]
    #[case::base600_err6_capped(600, 6, MAX_ERROR_BACKOFF_SECS)]
    #[case::base600_err50_capped(600, 50, MAX_ERROR_BACKOFF_SECS)]
    // Clamps low base (< 60s), defensive negative counts, and high base
    #[case::low_base_clamped(10, 0, 60)]
    #[case::negative_errors_clamped(300, -5, 300)]
    #[case::high_base_capped(86_400, 0, MAX_ERROR_BACKOFF_SECS)]
    fn compute_error_backoff_cases(
        #[case] base_secs: u64,
        #[case] consecutive_errors: i16,
        #[case] expected: u64,
    ) {
        assert_eq!(
            compute_error_backoff_secs(base_secs, consecutive_errors),
            expected
        );
    }

    #[test]
    fn sync_mode_defaults_to_auto_and_roundtrips_manual_json() -> anyhow::Result<()> {
        // Legacy persisted JSON without `sync_mode` deserializes cleanly as `Auto`
        let legacy: ImapSourceConfig = serde_json::from_value(serde_json::json!({
            "host": "imap.gmail.com"
        }))?;
        assert_eq!(legacy.sync_mode, SyncMode::Auto);

        // Explicit `manual` round-trips cleanly
        let manual_json = serde_json::json!({
            "host": "mail.example.net",
            "sync_mode": "manual"
        });
        let manual: ImapSourceConfig = serde_json::from_value(manual_json)?;
        assert_eq!(manual.sync_mode, SyncMode::Manual);
        assert_eq!(
            serde_json::to_value(&manual)?["sync_mode"],
            serde_json::json!("manual")
        );

        assert_eq!(SyncMode::parse("manual")?, SyncMode::Manual);
        assert_eq!(SyncMode::parse("AUTO")?, SyncMode::Auto);
        assert_eq!(SyncMode::parse("")?, SyncMode::Auto);
        assert!(SyncMode::parse("hourly").is_err());
        Ok(())
    }

    #[test]
    fn validate_email_external_key_enforces_exact_source_bound_hash_format() {
        let src_a = Uuid::now_v7();
        let src_b = Uuid::now_v7();
        let valid = format!("email:{}:0123456789abcdef01234567", src_a.simple());
        assert_eq!(valid.len(), EMAIL_EXTERNAL_KEY_LEN);
        assert!(validate_email_external_key(src_a, &valid).is_ok());

        // Cross-source UUID rejected
        assert!(validate_email_external_key(src_b, &valid).is_err());

        // Uppercase hex, wrong length, whitespace, control chars, raw subject rejected
        let bad_cases = [
            format!("email:{}:0123456789ABCDEF01234567", src_a.simple()),
            format!("email:{}:0123456789abcdef0123456", src_a.simple()),
            format!("email:{}:0123456789abcdef012345678", src_a.simple()),
            format!(" email:{}:0123456789abcdef01234567", src_a.simple()),
            format!("email:{}:0123456789abcdef01234567\n", src_a.simple()),
            format!("email:{}:0123456789abcdef0123456g", src_a.simple()),
            "Subject: Bank Statement".to_string(),
            String::new(),
        ];
        for bad in bad_cases {
            assert!(
                validate_email_external_key(src_a, &bad).is_err(),
                "expected invalid key {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn validate_paperless_external_key_and_config_roundtrip() -> anyhow::Result<()> {
        let src_a = Uuid::now_v7();
        let src_b = Uuid::now_v7();
        let valid = format_paperless_external_key(src_a, 418);
        assert_eq!(valid, format!("paperless:{}:418", src_a.simple()));
        assert_eq!(validate_paperless_external_key(src_a, &valid)?, 418);
        assert!(validate_triage_external_key(src_a, &valid).is_ok());

        // Cross-source UUID rejected
        assert!(validate_paperless_external_key(src_b, &valid).is_err());

        // Leading zero, doc_id 0, >12 digits, non-digits rejected
        for bad in [
            format!("paperless:{}:0", src_a.simple()),
            format!("paperless:{}:0418", src_a.simple()),
            format!("paperless:{}:1234567890123", src_a.simple()),
            format!("paperless:{}:418abc", src_a.simple()),
            format!("paperless:{}:", src_a.simple()),
        ] {
            assert!(
                validate_paperless_external_key(src_a, &bad).is_err(),
                "expected invalid paperless key {bad:?} to be rejected"
            );
        }

        // PaperlessSourceConfig validation & JSON roundtrip
        let mut cfg = PaperlessSourceConfig {
            base_url: "https://paperless.example.com///".to_string(),
            default_tags: vec!["Taxes".to_string()],
            include_tags: vec!["Important".to_string(), "important".to_string()],
            save_pdf: true,
            sync_mode: SyncMode::Manual,
        };
        cfg.validate_and_normalize()?;
        assert_eq!(cfg.base_url, "https://paperless.example.com");
        assert_eq!(cfg.default_tags, vec!["paperless", "taxes"]);
        assert_eq!(cfg.include_tags, vec!["important"]);

        let wrapped = SourceConfig::Paperless(cfg.clone());
        let val = wrapped.to_json_value()?;
        assert_eq!(val["base_url"], "https://paperless.example.com");
        let parsed = SourceConfig::from_kind_and_json(SourceKind::Paperless, val)?;
        assert_eq!(parsed, wrapped);
        Ok(())
    }

    #[test]
    fn paperless_triage_migration_sql_defines_both_source_bound_check_patterns() {
        let sql = include_str!("../../../migrations/20261214000002_paperless_triage.up.sql");
        assert!(sql.contains("chk_ingest_sources_kind"));
        assert!(sql.contains("CHECK (kind IN ('imap', 'paperless'))"));
        assert!(sql.contains("chk_ingest_triage_external_key"));
        assert!(sql.contains("^email:[0-9a-f]{32}:[0-9a-f]{24}$"));
        assert!(sql.contains("^paperless:[0-9a-f]{32}:[0-9]{1,12}$"));
        assert!(sql.contains("replace(source_id::text, '-', '')"));
    }

    #[test]
    fn source_record_endpoint_bindings_preserve_legacy_and_uuid_aad_owner() -> anyhow::Result<()> {
        let cipher = SourceCipher::new(&[0x42u8; 32])?;
        let owner_user_id = UserId::from_non_nil(Uuid::now_v7())?;
        let now = Utc::now();

        // 1. Legacy pre-migration IMAP row: owner_user_id is UUIDv7, aad_owner is legacy slug "alice".
        let legacy_id = Uuid::now_v7();
        let imap_cfg = ImapSourceConfig {
            host: "imap.example.com".to_string(),
            port: 993,
            tls_mode: ImapTlsMode::Implicit,
            folders: vec!["INBOX".to_string()],
            default_tags: vec!["email".to_string()],
            sender_rules: Vec::new(),
            only_matching_rules: false,
            save_attachments: true,
            max_initial_messages: 50,
            poll_interval_secs: 300,
            sync_mode: SyncMode::Auto,
        };
        let creds = ImapCredentials {
            username: "alice@example.com".to_string(),
            password: "legacy-app-password".to_string(),
        };
        let enc_legacy = cipher.encrypt_for_endpoint(
            &EndpointBinding {
                owner_role: "alice",
                source_id: legacy_id,
                host: &imap_cfg.host,
                port: imap_cfg.port,
                tls_mode: imap_cfg.tls_mode,
            },
            &creds,
        )?;
        let legacy_rec = SourceRecord {
            id: legacy_id,
            owner_user_id,
            aad_owner: "alice".to_string(),
            name: "Legacy Mailbox".to_string(),
            kind: SourceKind::Imap,
            config: SourceConfig::Imap(imap_cfg),
            credentials_enc: enc_legacy.ciphertext,
            credentials_nonce: enc_legacy.nonce.to_vec(),
            key_version: enc_legacy.key_version,
            enabled: true,
            last_sync_at: None,
            last_success_at: None,
            next_sync_at: None,
            last_sync_count: 0,
            consecutive_errors: 0,
            last_error: None,
            created_at: now,
            updated_at: now,
        };
        let legacy_binding = legacy_rec
            .endpoint_binding()
            .ok_or_else(|| anyhow::anyhow!("missing IMAP binding"))?;
        assert_eq!(legacy_binding.owner_role, "alice");
        let dec_legacy = cipher.decrypt_for_endpoint(
            &legacy_binding,
            legacy_rec.key_version,
            &legacy_rec.credentials_enc,
            &legacy_rec.credentials_nonce,
        )?;
        assert_eq!(dec_legacy.password, "legacy-app-password");

        // 2. Newly created Paperless row: aad_owner = owner_user_id.to_string().
        let new_id = Uuid::now_v7();
        let uuid_aad = owner_user_id.to_string();
        let pl_cfg = PaperlessSourceConfig {
            base_url: "https://paperless.example.com".to_string(),
            default_tags: vec!["paperless".to_string()],
            include_tags: Vec::new(),
            save_pdf: true,
            sync_mode: SyncMode::Manual,
        };
        let pl_creds = PaperlessCredentials {
            api_token: "plx-token-uuid".to_string(),
        };
        let enc_pl = cipher.encrypt_paperless_for_endpoint(
            &PaperlessEndpointBinding {
                owner_role: uuid_aad.as_str(),
                source_id: new_id,
                base_url: &pl_cfg.base_url,
            },
            &pl_creds,
        )?;
        let pl_rec = SourceRecord {
            id: new_id,
            owner_user_id,
            aad_owner: uuid_aad.clone(),
            name: "Home Paperless".to_string(),
            kind: SourceKind::Paperless,
            config: SourceConfig::Paperless(pl_cfg),
            credentials_enc: enc_pl.ciphertext,
            credentials_nonce: enc_pl.nonce.to_vec(),
            key_version: enc_pl.key_version,
            enabled: true,
            last_sync_at: None,
            last_success_at: None,
            next_sync_at: None,
            last_sync_count: 0,
            consecutive_errors: 0,
            last_error: None,
            created_at: now,
            updated_at: now,
        };
        let pl_binding = pl_rec
            .paperless_endpoint_binding()
            .ok_or_else(|| anyhow::anyhow!("missing Paperless binding"))?;
        assert_eq!(pl_binding.owner_role, uuid_aad);
        let dec_pl = cipher.decrypt_paperless_for_endpoint(
            &pl_binding,
            pl_rec.key_version,
            &pl_rec.credentials_enc,
            &pl_rec.credentials_nonce,
        )?;
        assert_eq!(dec_pl.api_token, "plx-token-uuid");

        // 3. Reassigning owner_user_id (e.g. `users merge`) while preserving aad_owner keeps
        // both IMAP and Paperless credentials decryptable, while changing aad_owner fails closed.
        let mut merged_imap = legacy_rec.clone();
        merged_imap.owner_user_id = UserId::from_non_nil(Uuid::now_v7())?;
        merged_imap.verify_credentials_decryptable(&cipher)?;
        let mut tampered_imap = merged_imap;
        tampered_imap.aad_owner = tampered_imap.owner_user_id.to_string();
        assert!(
            tampered_imap
                .verify_credentials_decryptable(&cipher)
                .is_err()
        );

        let mut merged_pl = pl_rec.clone();
        merged_pl.owner_user_id = UserId::from_non_nil(Uuid::now_v7())?;
        merged_pl.verify_credentials_decryptable(&cipher)?;
        let mut tampered_pl = merged_pl;
        tampered_pl.aad_owner = tampered_pl.owner_user_id.to_string();
        assert!(tampered_pl.verify_credentials_decryptable(&cipher).is_err());
        Ok(())
    }
}
