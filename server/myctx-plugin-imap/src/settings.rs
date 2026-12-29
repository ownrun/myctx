use std::collections::BTreeSet;
use std::time::Duration;

use myctx_plugin_api::{MAX_TAGS, PluginError};
use myctx_types::{
    ImapFolder, ImapTlsMode, ImapUid, ImapUidValidity, SourceUuid, SyncMode, Tag, ValidationError,
};
use serde::{Deserialize, Serialize};

const MAX_FOLDERS: usize = 20;
const MAX_SENDER_RULES: usize = 50;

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

mod serde_duration_secs {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(value: &Duration, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u64(value.as_secs())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Duration, D::Error>
    where
        D: Deserializer<'de>,
    {
        u64::deserialize(deserializer).map(Duration::from_secs)
    }
}

/// The settings of one mailbox, without its login. They are saved as JSON, so the names of the fields must stay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImapSourceConfig {
    pub host: String,
    #[serde(default = "default_imap_port")]
    pub port: u16,
    #[serde(default)]
    pub tls_mode: ImapTlsMode,
    #[serde(default = "default_folders")]
    pub folders: Vec<ImapFolder>,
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
    #[serde(
        rename = "poll_interval_secs",
        default = "default_poll_interval",
        with = "serde_duration_secs"
    )]
    pub poll_interval: Duration,
    #[serde(default = "default_sync_mode")]
    pub sync_mode: SyncMode,
}

fn default_imap_port() -> u16 {
    993
}
fn default_folders() -> Vec<ImapFolder> {
    ImapFolder::try_new("INBOX").into_iter().collect()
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
fn default_poll_interval() -> Duration {
    Duration::from_secs(300)
}
fn default_sync_mode() -> SyncMode {
    SyncMode::Auto
}

impl ImapSourceConfig {
    /// Returns true if any IMAP connection endpoint field (`host`, `port`, `tls_mode`) differs.
    pub fn endpoint_changed(&self, other: &Self) -> bool {
        self.host != other.host || self.port != other.port || self.tls_mode != other.tls_mode
    }

    pub fn validate_and_normalize(&mut self, max_initial_cap: u32) -> Result<(), PluginError> {
        self.host = self.host.trim().to_ascii_lowercase();
        if self.host.is_empty()
            || self.host.len() > 253
            || self
                .host
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '@'))
        {
            return Err(PluginError::Invalid(
                "IMAP host must be a valid hostname or IP address without scheme or path."
                    .to_string(),
            ));
        }

        if self.port == 0 {
            return Err(PluginError::Invalid(
                "IMAP port must be between 1 and 65535.".to_string(),
            ));
        }

        let mut seen_folders = BTreeSet::new();
        let mut clean_folders: Vec<ImapFolder> = self
            .folders
            .iter()
            .filter(|folder| seen_folders.insert((*folder).clone()))
            .cloned()
            .collect();
        if clean_folders.is_empty() {
            clean_folders.push(ImapFolder::try_new("INBOX").map_err(ValidationError::from)?);
        }
        if clean_folders.len() > MAX_FOLDERS {
            return Err(PluginError::Invalid(format!(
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
            return Err(PluginError::Invalid(format!(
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
                return Ok::<_, PluginError>(());
            }
            if from.chars().count() > 200 || from.chars().any(char::is_control) {
                return Err(PluginError::Invalid(
                    "Sender rule matcher is invalid or too long.".to_string(),
                ));
            }
            if let Some(ref s) = subj
                && (s.chars().count() > 200 || s.chars().any(char::is_control))
            {
                return Err(PluginError::Invalid(
                    "Subject rule matcher is invalid or too long.".to_string(),
                ));
            }
            let tags = Tag::merge_list(&rule.tags, MAX_TAGS)?;
            clean_rules.push(SenderRule {
                from_contains: from,
                subject_contains: subj,
                tags,
            });
            Ok::<_, PluginError>(())
        })?;
        self.sender_rules = clean_rules;

        if self.only_matching_rules && self.sender_rules.is_empty() {
            return Err(PluginError::Invalid(
                "'Only import matching rules' requires at least one sender/subject rule."
                    .to_string(),
            ));
        }

        let cap = max_initial_cap.clamp(1, 500);
        self.max_initial_messages = self.max_initial_messages.clamp(1, cap);
        self.poll_interval = self
            .poll_interval
            .clamp(Duration::from_secs(60), Duration::from_secs(86_400));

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
pub fn parse_sender_rules_lines(raw: &str) -> Vec<SenderRule> {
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
    rules
}

/// The last message of a folder that was imported. The caller keeps it between two syncs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImapCursor {
    pub source_id: SourceUuid,
    pub folder: ImapFolder,
    pub uidvalidity: Option<ImapUidValidity>,
    pub last_uid: Option<ImapUid>,
}

#[cfg(test)]
mod tests;
