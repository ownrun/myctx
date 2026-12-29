use std::collections::HashSet;
use std::error::Error;
use std::fmt;

use myctx_console_api::plugins::{
    ImapTlsModeWire, PluginDraftView, PluginKindWire, PluginPayload, PluginView, SyncModeWire,
};
use myctx_types::{
    ImapFolder, ImapFolderError, PluginName, PluginNameError, PluginUuid, Tag, TagError,
};
use strum::VariantArray;
use url::Url;

use crate::routes::PluginRouteTarget;
use crate::ui::format_relative_past_ts;

pub(super) fn format_plugin_subtitle(src: &PluginView) -> String {
    if src.is_paperless() {
        let raw_base = src.base_url.as_deref().unwrap_or("").trim();
        let host = if raw_base.is_empty() {
            "Paperless-ngx".to_string()
        } else if let Ok(parsed) = Url::parse(raw_base)
            && let Some(h) = parsed.host_str()
        {
            match parsed.port() {
                Some(p) => format!("{h}:{p}"),
                None => h.to_string(),
            }
        } else {
            raw_base.to_string()
        };
        if !src.enabled {
            return format!("{host} \u{00B7} Paused");
        }
        if let Some(ts) = src.last_sync_at {
            return format!("{host} \u{00B7} Synced {}", format_relative_past_ts(ts));
        }
        let mode = if src.save_pdf == Some(true) {
            "PDF copy"
        } else {
            "Reference only"
        };
        return format!("{host} \u{00B7} {mode}");
    }
    let user = src.username.as_str();
    if !src.has_items() {
        let paused = if src.enabled { "" } else { " \u{00B7} Paused" };
        return format!("{user}{paused}");
    }
    let folder_part = if src.folders.is_empty() {
        None
    } else if src.folders.len() <= 2 {
        Some(src.folders.join(", "))
    } else {
        Some(format!(
            "{}, {} +{}",
            src.folders[0],
            src.folders[1],
            src.folders.len() - 2
        ))
    };
    let mut parts: Vec<String> = Vec::new();
    if !user.is_empty() {
        parts.push(user.to_string());
    }
    if let Some(fp) = folder_part {
        parts.push(fp);
    }
    if !src.enabled {
        parts.push("Paused".to_string());
    } else if src.sync_mode == SyncModeWire::Auto {
        let sync = src
            .last_sync_at
            .map(|ts| format!("Synced {}", format_relative_past_ts(ts)))
            .unwrap_or_else(|| "Auto-import pending".to_string());
        parts.push(sync);
    } else {
        parts.push("Triage in Feed".to_string());
    }
    parts.join(" \u{00B7} ")
}

/// Typed validation errors for plugin forms and setup drafts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginFormError {
    InvalidName(PluginNameError),
    InvalidFolder(ImapFolderError),
    InvalidTag(TagError),
    MissingUsername,
    MissingHost,
    InvalidPort,
    MissingPasswordForCreate,
    MissingPasswordForConnectionChange,
    InvalidMaxInitialMessages,
    InvalidPollInterval,
    RuleMissingMatcher,
    MissingBaseUrl,
    InvalidBaseUrlSyntax,
    InvalidBaseUrlScheme,
    InvalidBaseUrlHostOrCredentials,
    MissingApiTokenForCreate,
    MissingApiTokenForUrlChange,
    DraftPluginNotFound(PluginUuid),
    DraftKindMismatch {
        expected: PluginKindWire,
        actual: PluginKindWire,
    },
}

impl fmt::Display for PluginFormError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName(err) => write!(f, "{err}"),
            Self::InvalidFolder(err) => write!(f, "{err}"),
            Self::InvalidTag(err) => write!(f, "{err}"),
            Self::MissingUsername => write!(f, "Email address is required."),
            Self::MissingHost => write!(f, "IMAP host is required."),
            Self::InvalidPort => write!(f, "Port must be a whole number between 1 and 65535."),
            Self::MissingPasswordForCreate => write!(f, "Password or App Password is required."),
            Self::MissingPasswordForConnectionChange => {
                write!(
                    f,
                    "Password is required when changing host, port, or TLS mode."
                )
            }
            Self::InvalidMaxInitialMessages => {
                write!(f, "Initial sync limit must be at least 1.")
            }
            Self::InvalidPollInterval => {
                write!(f, "Poll interval must be between 60 and 86400 seconds.")
            }
            Self::RuleMissingMatcher => {
                write!(f, "Each sender rule needs a sender or subject filter.")
            }
            Self::MissingBaseUrl => write!(f, "Server URL is required."),
            Self::InvalidBaseUrlSyntax => write!(
                f,
                "Enter a valid Paperless-ngx URL (e.g. https://paperless.example.com)."
            ),
            Self::InvalidBaseUrlScheme => {
                write!(f, "Server URL must start with https:// or http://.")
            }
            Self::InvalidBaseUrlHostOrCredentials => write!(
                f,
                "Enter a valid Paperless-ngx host URL without embedded credentials."
            ),
            Self::MissingApiTokenForCreate => write!(f, "API token is required."),
            Self::MissingApiTokenForUrlChange => {
                write!(f, "Re-enter your API token when changing the server URL.")
            }
            Self::DraftPluginNotFound(_) => {
                write!(f, "Setup link refers to a plugin that no longer exists.")
            }
            Self::DraftKindMismatch { .. } => {
                write!(
                    f,
                    "Setup link plugin type does not match the target plugin."
                )
            }
        }
    }
}

impl Error for PluginFormError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidName(err) => Some(err),
            Self::InvalidFolder(err) => Some(err),
            Self::InvalidTag(err) => Some(err),
            _ => None,
        }
    }
}

/// Setup draft bound strictly to its intended editor route target and plugin kind so it
/// can never populate an unrelated plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundPluginDraft {
    pub target: PluginRouteTarget,
    pub kind: PluginKindWire,
    pub draft: PluginDraftView,
}

pub fn bind_plugin_draft(
    draft: PluginDraftView,
    plugins: &[PluginView],
) -> Result<BoundPluginDraft, PluginFormError> {
    if let Some(plugin_id) = draft.plugin_id {
        let Some(existing) = plugins.iter().find(|s| s.id == plugin_id) else {
            return Err(PluginFormError::DraftPluginNotFound(plugin_id));
        };
        let actual_kind = existing.plugin_kind();
        if let Some(requested_kind) = draft.kind
            && requested_kind != actual_kind
        {
            return Err(PluginFormError::DraftKindMismatch {
                expected: requested_kind,
                actual: actual_kind,
            });
        }
        return Ok(BoundPluginDraft {
            target: PluginRouteTarget::Edit(plugin_id),
            kind: actual_kind,
            draft,
        });
    }
    let kind = draft.kind.unwrap_or(PluginKindWire::Imap);
    Ok(BoundPluginDraft {
        target: PluginRouteTarget::New,
        kind,
        draft,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, VariantArray)]
pub enum ImapPreset {
    Gmail,
    Fastmail,
    Icloud,
    Custom,
}

impl ImapPreset {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Gmail => "Gmail / Workspace",
            Self::Fastmail => "Fastmail",
            Self::Icloud => "iCloud",
            Self::Custom => "Custom IMAP",
        }
    }

    pub const fn host(self) -> &'static str {
        match self {
            Self::Gmail => "imap.gmail.com",
            Self::Fastmail => "imap.fastmail.com",
            Self::Icloud => "imap.mail.me.com",
            Self::Custom => "",
        }
    }

    pub const fn port(self) -> u16 {
        993
    }

    pub const fn tls_mode(self) -> ImapTlsModeWire {
        ImapTlsModeWire::Implicit
    }

    pub const fn suggested_name(self) -> &'static str {
        match self {
            Self::Gmail => "Personal Gmail",
            Self::Fastmail => "Fastmail",
            Self::Icloud => "iCloud Mail",
            Self::Custom => "",
        }
    }

    pub const fn hint(self) -> &'static str {
        match self {
            Self::Gmail => "Use a 16-character Google App Password.",
            Self::Fastmail => "Use a Fastmail IMAP App Password.",
            Self::Icloud => "Use an Apple App-Specific Password.",
            Self::Custom => "IMAP or app-specific password.",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleRow {
    pub id: u32,
    pub from: String,
    pub subject: String,
    pub tags: String,
}

pub fn parse_csv_list(raw: &str, lowercase: bool) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    raw.split(',').for_each(|part| {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            return;
        }
        let val = if lowercase {
            trimmed.to_ascii_lowercase()
        } else {
            trimmed.to_string()
        };
        let dedup_key = val.to_ascii_lowercase();
        if seen.insert(dedup_key) {
            out.push(val);
        }
    });
    out
}

pub fn detect_preset_from_email(email: &str) -> Option<ImapPreset> {
    let (_, domain) = email.rsplit_once('@')?;
    match domain.trim().to_ascii_lowercase().as_str() {
        "gmail.com" | "googlemail.com" => Some(ImapPreset::Gmail),
        "icloud.com" | "me.com" | "mac.com" => Some(ImapPreset::Icloud),
        "fastmail.com" | "fastmail.fm" => Some(ImapPreset::Fastmail),
        _ => None,
    }
}

pub fn detect_preset_from_host(host: &str) -> ImapPreset {
    match host.trim().to_ascii_lowercase().as_str() {
        "imap.gmail.com" => ImapPreset::Gmail,
        "imap.fastmail.com" => ImapPreset::Fastmail,
        "imap.mail.me.com" => ImapPreset::Icloud,
        _ => ImapPreset::Custom,
    }
}

pub fn suggest_name_from_email(email: &str, preset: ImapPreset) -> String {
    let trimmed = email.trim();
    if let Some((local, domain)) = trimmed.rsplit_once('@')
        && !local.is_empty()
        && !domain.is_empty()
    {
        let lower = domain.to_ascii_lowercase();
        match lower.as_str() {
            "gmail.com" | "googlemail.com" => return "Personal Gmail".to_string(),
            "icloud.com" | "me.com" | "mac.com" => return "iCloud Mail".to_string(),
            "fastmail.com" | "fastmail.fm" => return "Fastmail".to_string(),
            _ => {
                if let Some(first_label) = lower.split('.').next()
                    && let Some(first_char) = first_label.chars().next()
                {
                    let mut out = String::new();
                    first_char.to_uppercase().for_each(|ch| {
                        out.push(ch);
                    });
                    out.push_str(&first_label[first_char.len_utf8()..]);
                    out.push_str(" Mail");
                    return out;
                }
            }
        }
    }
    preset.suggested_name().to_string()
}

/// Parse multi-line sender rules matching server `parse_sender_rules_lines`:
/// supports `from=tag1,tag2`, `from|subject=tag1`, `|subject=tag1`, and matcher-only lines
/// without `=` (e.g. `from`, `from|subject`, `|subject`).
pub fn parse_rules_text_to_rows(text: &str) -> Vec<RuleRow> {
    let mut rows = Vec::new();
    let mut next_id = 1u32;
    text.lines().for_each(|raw| {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            return;
        }
        let (matcher, tags) = match line.split_once('=') {
            Some((m, t)) => (m.trim(), t.trim()),
            None => (line, ""),
        };
        let (from, subject) = match matcher.split_once('|') {
            Some((f, s)) => (f.trim().to_string(), s.trim().to_string()),
            None => (matcher.trim().to_string(), String::new()),
        };
        if from.is_empty() && subject.is_empty() && tags.is_empty() {
            return;
        }
        rows.push(RuleRow {
            id: next_id,
            from,
            subject,
            tags: tags.to_string(),
        });
        next_id = next_id.saturating_add(1);
    });
    rows
}

/// Serialize rule rows matching server `ImapPluginConfig::format_rules_lines` verbatim:
/// matcher-only rules emit without `=`, subject-only rules emit `|subject`.
pub fn serialize_rule_rows(rows: &[RuleRow]) -> String {
    let mut lines = Vec::new();
    rows.iter().for_each(|row| {
        let from = row.from.trim();
        let subject = row.subject.trim();
        let tags = parse_csv_list(&row.tags, true).join(",");
        if from.is_empty() && subject.is_empty() && tags.is_empty() {
            return;
        }
        let matcher = match (from.is_empty(), subject.is_empty()) {
            (false, false) => format!("{from}|{subject}"),
            (true, false) => format!("|{subject}"),
            (false, true) => from.to_string(),
            (true, true) => String::new(),
        };
        if tags.is_empty() {
            lines.push(matcher);
        } else {
            lines.push(format!("{matcher}={tags}"));
        }
    });
    lines.join("\n")
}

pub fn validate_paperless_url(raw: &str) -> Result<String, PluginFormError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(PluginFormError::MissingBaseUrl);
    }
    let parsed = Url::parse(trimmed).map_err(|_not_a_url| PluginFormError::InvalidBaseUrlSyntax)?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(PluginFormError::InvalidBaseUrlScheme);
    }
    if parsed.host_str().is_none() || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(PluginFormError::InvalidBaseUrlHostOrCredentials);
    }
    Ok(trimmed.to_string())
}

pub fn noisy_selected_folders(folders_csv: &str) -> Vec<String> {
    const NOISY: [&str; 4] = ["junk", "spam", "trash", "drafts"];
    parse_csv_list(folders_csv, false)
        .into_iter()
        .filter(|folder| {
            let lower = folder.to_ascii_lowercase();
            NOISY.iter().any(|pat| lower.contains(pat))
        })
        .collect()
}

#[derive(Clone)]
pub struct ImapFormInput {
    pub is_edit: bool,
    pub connection_changed: bool,
    pub preset: ImapPreset,
    pub name: String,
    pub host: String,
    pub port_raw: String,
    pub tls_mode: ImapTlsModeWire,
    pub username: String,
    pub password: String,
    pub folders_csv: String,
    pub default_tags_csv: String,
    pub rules: Vec<RuleRow>,
    pub only_matching_rules: bool,
    pub save_attachments: bool,
    pub max_initial_raw: String,
    pub poll_interval_raw: String,
    pub sync_mode: SyncModeWire,
    pub enabled: bool,
}

impl fmt::Debug for ImapFormInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImapFormInput")
            .field("is_edit", &self.is_edit)
            .field("connection_changed", &self.connection_changed)
            .field("preset", &self.preset)
            .field("name", &self.name)
            .field("host", &self.host)
            .field("port_raw", &self.port_raw)
            .field("tls_mode", &self.tls_mode)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("folders_csv", &self.folders_csv)
            .field("default_tags_csv", &self.default_tags_csv)
            .field("rules", &self.rules)
            .field("only_matching_rules", &self.only_matching_rules)
            .field("save_attachments", &self.save_attachments)
            .field("max_initial_raw", &self.max_initial_raw)
            .field("poll_interval_raw", &self.poll_interval_raw)
            .field("sync_mode", &self.sync_mode)
            .field("enabled", &self.enabled)
            .finish()
    }
}

pub fn build_imap_payload(input: &ImapFormInput) -> Result<PluginPayload, PluginFormError> {
    let username = input.username.trim();
    if username.is_empty() {
        return Err(PluginFormError::MissingUsername);
    }
    let host = input.host.trim();
    if host.is_empty() {
        return Err(PluginFormError::MissingHost);
    }
    let port: u16 = input
        .port_raw
        .trim()
        .parse()
        .ok()
        .filter(|&p| p >= 1)
        .ok_or(PluginFormError::InvalidPort)?;

    let raw_name = if !input.name.trim().is_empty() {
        input.name.trim().to_string()
    } else {
        let suggested = suggest_name_from_email(username, input.preset);
        if !suggested.is_empty() {
            suggested
        } else {
            username.to_string()
        }
    };
    let name = PluginName::try_new(raw_name).map_err(PluginFormError::InvalidName)?;

    let password_required = !input.is_edit || input.connection_changed;
    if password_required && input.password.is_empty() {
        return Err(if input.is_edit {
            PluginFormError::MissingPasswordForConnectionChange
        } else {
            PluginFormError::MissingPasswordForCreate
        });
    }

    let max_initial: u32 = input
        .max_initial_raw
        .trim()
        .parse()
        .ok()
        .filter(|&v| v >= 1)
        .ok_or(PluginFormError::InvalidMaxInitialMessages)?;

    let poll_interval: u64 = input
        .poll_interval_raw
        .trim()
        .parse()
        .ok()
        .filter(|&v| (60..=86400).contains(&v))
        .ok_or(PluginFormError::InvalidPollInterval)?;

    input.rules.iter().try_for_each(|row| {
        let has_matcher = !row.from.trim().is_empty() || !row.subject.trim().is_empty();
        let has_tags = !parse_csv_list(&row.tags, true).is_empty();
        // Matcher-only rules (without tags) are valid filtering rules on the server; only
        // tag-only rows without a matcher are invalid.
        if !has_matcher && has_tags {
            return Err(PluginFormError::RuleMissingMatcher);
        }
        Ok(())
    })?;

    let mut folders: Vec<ImapFolder> = parse_csv_list(&input.folders_csv, false)
        .into_iter()
        .map(ImapFolder::try_new)
        .collect::<Result<_, _>>()
        .map_err(PluginFormError::InvalidFolder)?;
    if folders.is_empty() {
        folders.push(ImapFolder::try_new("INBOX").map_err(PluginFormError::InvalidFolder)?);
    }
    let default_tags: Vec<Tag> = parse_csv_list(&input.default_tags_csv, true)
        .into_iter()
        .map(Tag::try_new)
        .collect::<Result<_, _>>()
        .map_err(PluginFormError::InvalidTag)?;
    let sender_rules_text = serialize_rule_rows(&input.rules);

    let mut payload = PluginPayload::new(name);
    payload.kind = Some(PluginKindWire::Imap);
    payload.host = host.to_string();
    payload.port = port;
    payload.tls_mode = input.tls_mode;
    payload.username = username.to_string();
    payload.password = input.password.clone();
    payload.folders = folders;
    payload.default_tags = default_tags;
    payload.sender_rules_text = sender_rules_text;
    payload.only_matching_rules = input.only_matching_rules;
    payload.save_attachments = input.save_attachments;
    payload.max_initial_messages = Some(max_initial);
    payload.poll_interval = Some(std::time::Duration::from_secs(poll_interval));
    payload.sync_mode = Some(input.sync_mode);
    payload.enabled = input.enabled;
    Ok(payload)
}

#[derive(Clone)]
pub struct PaperlessFormInput {
    pub is_edit: bool,
    pub existing_base_url: Option<String>,
    pub name: String,
    pub base_url: String,
    pub api_token: String,
    pub default_tags_csv: String,
    pub include_tags_csv: String,
    pub save_pdf: bool,
    pub enabled: bool,
}

impl fmt::Debug for PaperlessFormInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PaperlessFormInput")
            .field("is_edit", &self.is_edit)
            .field("existing_base_url", &self.existing_base_url)
            .field("name", &self.name)
            .field("base_url", &self.base_url)
            .field("api_token", &"[REDACTED]")
            .field("default_tags_csv", &self.default_tags_csv)
            .field("include_tags_csv", &self.include_tags_csv)
            .field("save_pdf", &self.save_pdf)
            .field("enabled", &self.enabled)
            .finish()
    }
}

pub fn build_paperless_payload(
    input: &PaperlessFormInput,
) -> Result<PluginPayload, PluginFormError> {
    let name = PluginName::try_new(input.name.trim()).map_err(PluginFormError::InvalidName)?;
    let base_url = validate_paperless_url(&input.base_url)?;
    let api_token = input.api_token.trim();

    let url_changed = input.is_edit
        && input
            .existing_base_url
            .as_deref()
            .unwrap_or("")
            .trim()
            .trim_end_matches('/')
            != base_url;

    if (!input.is_edit || url_changed) && api_token.is_empty() {
        return Err(if url_changed {
            PluginFormError::MissingApiTokenForUrlChange
        } else {
            PluginFormError::MissingApiTokenForCreate
        });
    }

    let default_tags: Vec<Tag> = parse_csv_list(&input.default_tags_csv, true)
        .into_iter()
        .map(Tag::try_new)
        .collect::<Result<_, _>>()
        .map_err(PluginFormError::InvalidTag)?;
    let include_tags: Vec<Tag> = parse_csv_list(&input.include_tags_csv, true)
        .into_iter()
        .map(Tag::try_new)
        .collect::<Result<_, _>>()
        .map_err(PluginFormError::InvalidTag)?;

    let mut payload = PluginPayload::new(name);
    payload.kind = Some(PluginKindWire::Paperless);
    payload.base_url = base_url;
    payload.api_token = api_token.to_string();
    payload.default_tags = default_tags;
    payload.include_tags = include_tags;
    payload.save_pdf = input.save_pdf;
    payload.sync_mode = Some(SyncModeWire::Manual);
    payload.enabled = input.enabled;
    Ok(payload)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BusyAction {
    Save,
    Test,
    Sync,
    Toggle,
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ActiveEditorView {
    List,
    Picker,
    Add(PluginKindWire),
    Edit(PluginUuid, PluginKindWire),
    MissingEdit(PluginUuid),
}
