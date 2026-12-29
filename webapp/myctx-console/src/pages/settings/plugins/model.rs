use std::collections::HashSet;
use std::error::Error;
use std::fmt;
use std::time::Duration;

use myctx_console_api::plugins::{
    ImapTlsModeWire, PluginDraftView, PluginForm, PluginKindWire, PluginPayload, PluginView,
    SyncModeWire,
};
use myctx_types::{
    ImapFolder, ImapFolderError, MailLogin, MailSettings, PaperlessLogin, PaperlessSettings,
    PluginName, PluginNameError, PluginSettings, PluginUuid, SenderRule, Tag, TagError,
};
use strum::VariantArray;
use url::Url;

use crate::routes::PluginRouteTarget;
use crate::ui::format_relative_past_ts;

pub(super) fn format_plugin_subtitle(src: &PluginView) -> String {
    match &src.settings {
        PluginSettings::Imap(mail) => mail_subtitle(src, mail),
        PluginSettings::Paperless(server) => paperless_subtitle(src, server),
        PluginSettings::Bitwarden(_) => {
            let paused = if src.enabled { "" } else { " \u{00B7} Paused" };
            format!("{}{paused}", src.username)
        }
    }
}

fn paperless_subtitle(src: &PluginView, server: &PaperlessSettings) -> String {
    let raw_base = server.base_url.trim();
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
    let mode = if server.save_pdf {
        "PDF copy"
    } else {
        "Reference only"
    };
    format!("{host} \u{00B7} {mode}")
}

fn mail_subtitle(src: &PluginView, mail: &MailSettings) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !src.username.is_empty() {
        parts.push(src.username.clone());
    }
    match mail.folders.as_slice() {
        [] => {}
        [one] => parts.push(one.to_string()),
        [one, two] => parts.push(format!("{one}, {two}")),
        [one, two, more @ ..] => parts.push(format!("{one}, {two} +{}", more.len())),
    }
    if !src.enabled {
        parts.push("Paused".to_string());
    } else if mail.sync_mode == SyncModeWire::Auto {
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
        let actual_kind = existing.kind();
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

/// The rules of a mailbox as the rows of the form.
pub fn rows_of(rules: &[SenderRule]) -> Vec<RuleRow> {
    (1..)
        .zip(rules)
        .map(|(id, rule)| RuleRow {
            id,
            from: rule.from_contains.clone(),
            subject: rule.subject_contains.clone().unwrap_or_default(),
            tags: rule.tags.join(", "),
        })
        .collect()
}

/// The rows that a person filled in. A row without a sender and a subject is left out.
pub fn rules_of(rows: &[RuleRow]) -> Vec<SenderRule> {
    rows.iter()
        .map(|row| SenderRule {
            from_contains: row.from.trim().to_owned(),
            subject_contains: Some(row.subject.trim())
                .filter(|subject| !subject.is_empty())
                .map(str::to_owned),
            tags: parse_csv_list(&row.tags, true),
        })
        .filter(|rule| !rule.from_contains.is_empty() || rule.subject_contains.is_some())
        .collect()
}

/// The tags of a field, checked before they are sent.
fn tags_of(csv: &str) -> Result<Vec<String>, PluginFormError> {
    parse_csv_list(csv, true)
        .into_iter()
        .map(|tag| Tag::try_new(tag).map(Tag::into_inner))
        .collect::<Result<_, _>>()
        .map_err(PluginFormError::InvalidTag)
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
    Ok(PluginPayload {
        name,
        enabled: input.enabled,
        system: PluginForm::Imap {
            settings: MailSettings {
                host: host.to_string(),
                port,
                tls_mode: input.tls_mode,
                folders,
                default_tags: tags_of(&input.default_tags_csv)?,
                sender_rules: rules_of(&input.rules),
                only_matching_rules: input.only_matching_rules,
                save_attachments: input.save_attachments,
                max_initial_messages: max_initial,
                poll_interval: Duration::from_secs(poll_interval),
                sync_mode: input.sync_mode,
            },
            login: MailLogin {
                username: username.to_string(),
                password: input.password.clone(),
            },
        },
    })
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

    Ok(PluginPayload {
        name,
        enabled: input.enabled,
        system: PluginForm::Paperless {
            settings: PaperlessSettings {
                base_url,
                default_tags: tags_of(&input.default_tags_csv)?,
                include_tags: tags_of(&input.include_tags_csv)?,
                save_pdf: input.save_pdf,
                sync_mode: SyncModeWire::Manual,
            },
            login: PaperlessLogin {
                api_token: api_token.to_string(),
            },
        },
    })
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
