use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fmt;
use std::sync::atomic::Ordering;

use leptos::ev;
use leptos::prelude::*;
use leptos::task::spawn_local;
use myctx_http_client::{ApiClientError, ConsoleApi};
use myctx_types::{SourceName, SourceNameError};
use myctx_ui::{
    AliveGuard, ConfirmDialogSpec, ConfirmModal, GenCounter, Icon, IconName, IconSize,
    format_relative_past,
};
use myctx_wire::sources::{
    ImapTlsModeWire, SourceDefaultsView, SourceDraftView, SourceKindWire, SourcePayload,
    SourceView, SyncModeWire,
};
use strum::VariantArray;
use url::Url;
use uuid::Uuid;
use wasm_bindgen::JsCast;

use crate::routes::{SettingsRoute, SourceRouteTarget, is_auth_redirect_error};

/// Typed validation errors for external source connector forms and setup drafts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceFormError {
    InvalidName(SourceNameError),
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
    DraftSourceNotFound(Uuid),
    DraftKindMismatch {
        expected: SourceKindWire,
        actual: SourceKindWire,
    },
}

impl fmt::Display for SourceFormError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName(err) => write!(f, "{err}"),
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
            Self::DraftSourceNotFound(_) => {
                write!(f, "Setup link refers to a connector that no longer exists.")
            }
            Self::DraftKindMismatch { .. } => {
                write!(
                    f,
                    "Setup link connector type does not match the target connector."
                )
            }
        }
    }
}

impl Error for SourceFormError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidName(err) => Some(err),
            _ => None,
        }
    }
}

/// Setup draft bound strictly to its intended editor route target and connector kind so it
/// can never populate an unrelated connector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundSourceDraft {
    pub target: SourceRouteTarget,
    pub kind: SourceKindWire,
    pub draft: SourceDraftView,
}

pub fn bind_source_draft(
    draft: SourceDraftView,
    sources: &[SourceView],
) -> Result<BoundSourceDraft, SourceFormError> {
    if let Some(source_id) = draft.source_id {
        let Some(existing) = sources.iter().find(|s| s.id == source_id) else {
            return Err(SourceFormError::DraftSourceNotFound(source_id));
        };
        let actual_kind = existing.source_kind();
        if let Some(requested_kind) = draft.kind
            && requested_kind != actual_kind
        {
            return Err(SourceFormError::DraftKindMismatch {
                expected: requested_kind,
                actual: actual_kind,
            });
        }
        return Ok(BoundSourceDraft {
            target: SourceRouteTarget::Edit(source_id),
            kind: actual_kind,
            draft,
        });
    }
    let kind = draft.kind.unwrap_or(SourceKindWire::Imap);
    Ok(BoundSourceDraft {
        target: SourceRouteTarget::New,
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
            Self::Gmail => {
                "Gmail requires a 16-character App Password (Google Account -> Security -> App passwords)."
            }
            Self::Fastmail => {
                "Create an IMAP App Password in Fastmail Settings -> Privacy & Security -> Third-party apps."
            }
            Self::Icloud => {
                "Generate an App-Specific Password at account.apple.com -> Sign-In and Security."
            }
            Self::Custom => "Use your IMAP password or an app-specific password if 2FA is enabled.",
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
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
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
    }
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
                    for ch in first_char.to_uppercase() {
                        out.push(ch);
                    }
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
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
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
            continue;
        }
        rows.push(RuleRow {
            id: next_id,
            from,
            subject,
            tags: tags.to_string(),
        });
        next_id = next_id.saturating_add(1);
    }
    rows
}

/// Serialize rule rows matching server `ImapSourceConfig::format_rules_lines` verbatim:
/// matcher-only rules emit without `=`, subject-only rules emit `|subject`.
pub fn serialize_rule_rows(rows: &[RuleRow]) -> String {
    let mut lines = Vec::new();
    for row in rows {
        let from = row.from.trim();
        let subject = row.subject.trim();
        let tags = parse_csv_list(&row.tags, true).join(",");
        if from.is_empty() && subject.is_empty() && tags.is_empty() {
            continue;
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
    }
    lines.join("\n")
}

pub fn validate_paperless_url(raw: &str) -> Result<String, SourceFormError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(SourceFormError::MissingBaseUrl);
    }
    let parsed = Url::parse(trimmed).map_err(|_| SourceFormError::InvalidBaseUrlSyntax)?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(SourceFormError::InvalidBaseUrlScheme);
    }
    if parsed.host_str().is_none() || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SourceFormError::InvalidBaseUrlHostOrCredentials);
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

pub fn build_imap_payload(input: &ImapFormInput) -> Result<SourcePayload, SourceFormError> {
    let username = input.username.trim();
    if username.is_empty() {
        return Err(SourceFormError::MissingUsername);
    }
    let host = input.host.trim();
    if host.is_empty() {
        return Err(SourceFormError::MissingHost);
    }
    let port: u16 = input
        .port_raw
        .trim()
        .parse()
        .ok()
        .filter(|&p| p >= 1)
        .ok_or(SourceFormError::InvalidPort)?;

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
    let name = SourceName::try_new(raw_name)
        .map_err(SourceFormError::InvalidName)?
        .into_inner();

    let password_required = !input.is_edit || input.connection_changed;
    if password_required && input.password.is_empty() {
        return Err(if input.is_edit {
            SourceFormError::MissingPasswordForConnectionChange
        } else {
            SourceFormError::MissingPasswordForCreate
        });
    }

    let max_initial: u32 = input
        .max_initial_raw
        .trim()
        .parse()
        .ok()
        .filter(|&v| v >= 1)
        .ok_or(SourceFormError::InvalidMaxInitialMessages)?;

    let poll_interval: u64 = input
        .poll_interval_raw
        .trim()
        .parse()
        .ok()
        .filter(|&v| (60..=86400).contains(&v))
        .ok_or(SourceFormError::InvalidPollInterval)?;

    for row in &input.rules {
        let has_matcher = !row.from.trim().is_empty() || !row.subject.trim().is_empty();
        let has_tags = !parse_csv_list(&row.tags, true).is_empty();
        // Matcher-only rules (without tags) are valid filtering rules on the server; only
        // tag-only rows without a matcher are invalid.
        if !has_matcher && has_tags {
            return Err(SourceFormError::RuleMissingMatcher);
        }
    }

    let mut folders = parse_csv_list(&input.folders_csv, false);
    if folders.is_empty() {
        folders.push("INBOX".to_string());
    }
    let default_tags = parse_csv_list(&input.default_tags_csv, true);
    let sender_rules_text = serialize_rule_rows(&input.rules);

    let mut payload = SourcePayload::default();
    payload.kind = Some(SourceKindWire::Imap.as_str().to_string());
    payload.name = name;
    payload.host = host.to_string();
    payload.port = port;
    payload.tls_mode = input.tls_mode.as_str().to_string();
    payload.username = username.to_string();
    payload.password = input.password.clone();
    payload.folders = folders;
    payload.default_tags = default_tags;
    payload.sender_rules_text = sender_rules_text;
    payload.only_matching_rules = input.only_matching_rules;
    payload.save_attachments = input.save_attachments;
    payload.max_initial_messages = Some(max_initial);
    payload.poll_interval_secs = Some(poll_interval);
    payload.sync_mode = Some(input.sync_mode.as_str().to_string());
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
) -> Result<SourcePayload, SourceFormError> {
    let name = SourceName::try_new(input.name.trim())
        .map_err(SourceFormError::InvalidName)?
        .into_inner();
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
            SourceFormError::MissingApiTokenForUrlChange
        } else {
            SourceFormError::MissingApiTokenForCreate
        });
    }

    let mut payload = SourcePayload::default();
    payload.kind = Some(SourceKindWire::Paperless.as_str().to_string());
    payload.name = name;
    payload.base_url = base_url;
    payload.api_token = api_token.to_string();
    payload.default_tags = parse_csv_list(&input.default_tags_csv, true);
    payload.include_tags = parse_csv_list(&input.include_tags_csv, true);
    payload.save_pdf = input.save_pdf;
    payload.sync_mode = Some(SyncModeWire::Manual.as_str().to_string());
    payload.enabled = input.enabled;
    Ok(payload)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BusyAction {
    Save,
    Test,
    Sync,
    Toggle,
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveEditorView {
    List,
    Picker,
    Add(SourceKindWire),
    Edit(Uuid, SourceKindWire),
    MissingEdit(Uuid),
}

#[component]
pub fn SourcesSettingsView(
    api: ConsoleApi,
    sources: ReadSignal<Vec<SourceView>>,
    set_sources: WriteSignal<Vec<SourceView>>,
    defaults: SourceDefaultsView,
    target_space: String,
    pending_draft: ReadSignal<Option<BoundSourceDraft>>,
    set_pending_draft: WriteSignal<Option<BoundSourceDraft>>,
    route: Signal<SettingsRoute>,
    on_select_route: Callback<SettingsRoute>,
    on_replace_route: Callback<SettingsRoute>,
    on_open_feed_source: Callback<Option<Uuid>>,
    on_sources_synced: Callback<()>,
    on_flash: impl Fn(String) + Copy + Send + Sync + 'static,
    on_auth_err: impl Fn(ApiClientError) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let alive = AliveGuard::new();
    let editor_gen = GenCounter::new();
    let api_store = StoredValue::new_local(api);
    let target_space_store = StoredValue::new_local(target_space);

    let (add_kind, set_add_kind) = signal(Option::<SourceKindWire>::None);
    let (focus_secret_target, set_focus_secret_target) = signal(Option::<Uuid>::None);
    let (busy_by_source, set_busy_by_source) = signal(HashMap::<Uuid, BusyAction>::new());
    let (discovered_folders, set_discovered_folders) = signal(HashMap::<Uuid, Vec<String>>::new());
    let (discovered_tags, set_discovered_tags) = signal(HashMap::<Uuid, Vec<String>>::new());
    let (confirm_delete, set_confirm_delete) = signal(Option::<SourceView>::None);
    let (saving, set_saving) = signal(false);
    let (editor_error, set_editor_error) = signal(Option::<String>::None);
    let (clear_secret_nonce, set_clear_secret_nonce) = signal(0u64);

    let route_target = Memo::new(move |_| route.get().source);

    // Memoize the active editor view identity so unrelated mutations to other sources (or
    // toggle/sync updates on the active source) do NOT unmount/recreate dirty form inputs.
    let active_editor = Memo::new(move |_| match route_target.get() {
        None => ActiveEditorView::List,
        Some(SourceRouteTarget::New) => {
            let draft_kind = pending_draft
                .get()
                .filter(|b| b.target == SourceRouteTarget::New)
                .map(|b| b.kind);
            match add_kind.get().or(draft_kind) {
                Some(kind) => ActiveEditorView::Add(kind),
                None => ActiveEditorView::Picker,
            }
        }
        Some(SourceRouteTarget::Edit(edit_id)) => {
            match sources.get().iter().find(|s| s.id == edit_id) {
                Some(src) => ActiveEditorView::Edit(edit_id, src.source_kind()),
                None => ActiveEditorView::MissingEdit(edit_id),
            }
        }
    });

    // Bump editor generation and reset transient editor flags whenever the active editor changes.
    Effect::new(move || {
        let cur = active_editor.get();
        let _ = editor_gen.next_token();
        if !matches!(cur, ActiveEditorView::Picker | ActiveEditorView::Add(_)) {
            set_add_kind.set(None);
        }
        if !matches!(cur, ActiveEditorView::Edit(..)) {
            set_focus_secret_target.set(None);
        }
        set_editor_error.set(None);
        set_saving.set(false);
    });

    let set_busy = move |id: Uuid, action: Option<BusyAction>| {
        let _ = set_busy_by_source.try_update(|map| match action {
            Some(act) => {
                map.insert(id, act);
            }
            None => {
                map.remove(&id);
            }
        });
    };

    let run_test = Callback::new(move |src: SourceView| {
        let id = src.id;
        if busy_by_source.get_untracked().contains_key(&id) {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let name = src.name.clone();
        let is_paperless = src.is_paperless();
        set_busy(id, Some(BusyAction::Test));
        spawn_local(async move {
            let res = client.test_source(id).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            set_busy(id, None);
            match res {
                Ok(test_res) => {
                    if is_paperless {
                        let (count, tags) = match test_res.paperless() {
                            Some(p) => (p.document_count, p.tags.clone()),
                            None => (0, Vec::new()),
                        };
                        let tag_len = tags.len();
                        let _ = set_discovered_tags.try_update(|m| {
                            m.insert(id, tags);
                        });
                        let doc_word = if count == 1 { "document" } else { "documents" };
                        let tag_word = if tag_len == 1 { "tag" } else { "tags" };
                        on_flash(format!(
                            "Connected to \"{name}\" - {count} {doc_word} accessible ({tag_len} {tag_word})."
                        ));
                    } else {
                        let folders = test_res
                            .folders()
                            .map(<[String]>::to_vec)
                            .unwrap_or_default();
                        let folder_len = folders.len();
                        let _ = set_discovered_folders.try_update(|m| {
                            m.insert(id, folders);
                        });
                        let folder_word = if folder_len == 1 { "folder" } else { "folders" };
                        on_flash(format!(
                            "Connected to \"{name}\" - found {folder_len} {folder_word}."
                        ));
                    }
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        on_flash(format!(
                            "Connection test failed for \"{name}\": {}",
                            err.message
                        ));
                    }
                }
            }
        });
    });

    let run_sync = Callback::new(move |src: SourceView| {
        let id = src.id;
        if busy_by_source.get_untracked().contains_key(&id) {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let name = src.name;
        set_busy(id, Some(BusyAction::Sync));
        spawn_local(async move {
            let res = client.sync_source(id).await;
            if !alive_tok.load(Ordering::Acquire) {
                return;
            }
            set_busy(id, None);
            match res {
                Ok(sync_res) => {
                    let updated = sync_res.source;
                    let _ = set_sources.try_update(|list| {
                        if let Some(slot) = list.iter_mut().find(|s| s.id == updated.id) {
                            *slot = updated;
                        }
                    });
                    let o = sync_res.outcome;
                    if o.imported_documents > 0 {
                        let _ = on_sources_synced.try_run(());
                    }
                    let mut parts = vec![
                        format!("{} fetched", o.fetched_messages),
                        format!("{} imported", o.imported_documents),
                    ];
                    if o.attached_files > 0 {
                        let w = if o.attached_files == 1 {
                            "attachment"
                        } else {
                            "attachments"
                        };
                        parts.push(format!("{} {w}", o.attached_files));
                    }
                    if o.skipped_filtered > 0 {
                        parts.push(format!("{} filtered", o.skipped_filtered));
                    }
                    if o.skipped_oversized > 0 {
                        parts.push(format!("{} oversized", o.skipped_oversized));
                    }
                    on_flash(format!(
                        "Synced \"{}\": {}.",
                        o.source_name,
                        parts.join(", ")
                    ));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        on_flash(format!("Sync failed for \"{name}\": {}", err.message));
                    }
                }
            }
        });
    });

    let run_toggle = Callback::new(move |src: SourceView| {
        let id = src.id;
        if busy_by_source.get_untracked().contains_key(&id) {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let name = src.name;
        set_busy(id, Some(BusyAction::Toggle));
        spawn_local(async move {
            let res = client.toggle_source(id).await;
            if !alive_tok.load(Ordering::Acquire) {
                if let Err(err) = res {
                    on_flash(format!("Could not update \"{name}\": {}", err.message));
                }
                return;
            }
            set_busy(id, None);
            match res {
                Ok(toggle_res) => {
                    let _ = set_sources.try_update(|list| {
                        if let Some(slot) = list.iter_mut().find(|s| s.id == id) {
                            slot.enabled = toggle_res.enabled;
                        }
                    });
                    on_flash(format!(
                        "\"{name}\" {}.",
                        if toggle_res.enabled {
                            "resumed"
                        } else {
                            "paused"
                        }
                    ));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        on_flash(format!("Could not update \"{name}\": {}", err.message));
                    }
                }
            }
        });
    });

    let execute_delete = move |src: SourceView| {
        let id = src.id;
        if busy_by_source.get_untracked().contains_key(&id) {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let name = src.name;
        set_confirm_delete.set(None);
        set_busy(id, Some(BusyAction::Delete));
        spawn_local(async move {
            let res = client.delete_source(id).await;
            if !alive_tok.load(Ordering::Acquire) {
                if let Err(err) = res {
                    on_flash(format!("Failed to delete \"{name}\": {}", err.message));
                }
                return;
            }
            set_busy(id, None);
            match res {
                Ok(_) => {
                    let _ = set_sources.try_update(|list| list.retain(|s| s.id != id));
                    let _ = set_discovered_folders.try_update(|m| {
                        m.remove(&id);
                    });
                    let _ = set_discovered_tags.try_update(|m| {
                        m.remove(&id);
                    });
                    if pending_draft
                        .get_untracked()
                        .is_some_and(|b| b.target == SourceRouteTarget::Edit(id))
                    {
                        let _ = set_pending_draft.try_set(None);
                    }
                    if route_target.get_untracked() == Some(SourceRouteTarget::Edit(id)) {
                        let _ = on_select_route.try_run(SettingsRoute::sources(None));
                    }
                    on_flash(format!("Deleted \"{name}\"."));
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else {
                        on_flash(format!("Failed to delete \"{name}\": {}", err.message));
                    }
                }
            }
        });
    };

    let submit_payload = Callback::new(move |(edit_id, payload): (Option<Uuid>, SourcePayload)| {
        if saving.get_untracked() {
            return;
        }
        if let Some(id) = edit_id
            && busy_by_source.get_untracked().contains_key(&id)
        {
            return;
        }
        let Some(client) = api_store.try_get_value() else {
            return;
        };
        let Some(alive_tok) = alive.token() else {
            return;
        };
        let Some((save_seq, editor_arc)) = editor_gen.current_token() else {
            return;
        };
        set_editor_error.set(None);
        set_saving.set(true);
        if let Some(id) = edit_id {
            set_busy(id, Some(BusyAction::Save));
        }
        spawn_local(async move {
            let res = match edit_id {
                Some(id) => client.update_source(id, &payload).await,
                None => client.create_source(&payload).await,
            };
            if !alive_tok.load(Ordering::Acquire) {
                if let Err(err) = res {
                    on_flash(format!("Failed to save connector: {}", err.message));
                }
                return;
            }
            if let Some(id) = edit_id {
                set_busy(id, None);
            }
            let same_editor = editor_arc.load(Ordering::Acquire) == save_seq;
            if same_editor {
                let _ = set_saving.try_set(false);
            }
            match res {
                Ok(env) => {
                    let saved = env.source;
                    if let Some(id) = edit_id {
                        let _ = set_sources.try_update(|list| {
                            if let Some(slot) = list.iter_mut().find(|s| s.id == id) {
                                *slot = saved.clone();
                            }
                        });
                        if same_editor {
                            let _ = set_clear_secret_nonce.try_update(|n| *n = n.saturating_add(1));
                            let _ = set_pending_draft.try_set(None);
                            let _ = on_select_route.try_run(SettingsRoute::sources(None));
                        }
                        if saved.is_paperless() {
                            on_flash(format!("Saved changes to \"{}\".", saved.name));
                        } else if saved.sync_mode == SyncModeWire::Auto {
                            on_flash(format!(
                                "Saved \"{}\" (Auto-import to Documents).",
                                saved.name
                            ));
                        } else {
                            on_flash(format!("Saved \"{}\" (Triage in Feed).", saved.name));
                        }
                    } else {
                        let created_id = saved.id;
                        let created_for_test = saved.clone();
                        let _ = set_sources.try_update(|list| list.push(saved));
                        if same_editor {
                            let _ = set_clear_secret_nonce.try_update(|n| *n = n.saturating_add(1));
                            let _ = set_pending_draft.try_set(None);
                            let _ = on_replace_route.try_run(SettingsRoute::sources(Some(
                                SourceRouteTarget::Edit(created_id),
                            )));
                        }
                        let _ = run_test.try_run(created_for_test);
                    }
                }
                Err(err) => {
                    if is_auth_redirect_error(&err) {
                        on_auth_err(err);
                    } else if same_editor {
                        let _ = set_editor_error.try_set(Some(err.message));
                    } else {
                        on_flash(format!("Failed to save connector: {}", err.message));
                    }
                }
            }
        });
    });

    let back_to_list = Callback::new(move |()| {
        set_pending_draft.set(None);
        set_add_kind.set(None);
        set_editor_error.set(None);
        let _ = on_select_route.try_run(SettingsRoute::sources(None));
    });

    let request_delete = Callback::new(move |src: SourceView| {
        set_confirm_delete.set(Some(src));
    });

    view! {
        <div>
            {move || match active_editor.get() {
                ActiveEditorView::List => view! {
                    <div class="section-card">
                        <div class="filter-bar u-justify-between u-mb-14">
                            <div>
                                <h2 class="u-m-0">"Connectors"</h2>
                                <p class="muted u-mt-4-only">
                                    "Connect read-only IMAP mailboxes or Paperless-ngx instances for selective import in Feed."
                                </p>
                            </div>
                            <div class="btn-row">
                                {move || (!sources.get().is_empty()).then(|| view! {
                                    <button
                                        type="button"
                                        class="btn btn-sm"
                                        on:click=move |_| {
                                            let _ = on_open_feed_source.try_run(None);
                                        }
                                    >
                                        "Open Feed"
                                    </button>
                                })}
                                <button
                                    type="button"
                                    class="btn btn-primary btn-sm"
                                    on:click=move |_| {
                                        set_pending_draft.set(None);
                                        set_add_kind.set(None);
                                        let _ = on_select_route.try_run(SettingsRoute::sources(Some(SourceRouteTarget::New)));
                                    }
                                >
                                    "Add connector"
                                </button>
                            </div>
                        </div>

                        {move || {
                            let all_sources = sources.get();
                            if all_sources.is_empty() {
                                return view! {
                                    <div class="empty-state u-py-20">
                                        <p class="muted u-mt-0">
                                            "No external sources connected yet."
                                        </p>
                                        <div class="btn-row">
                                            <button
                                                type="button"
                                                class="btn btn-primary btn-sm"
                                                on:click=move |_| {
                                                    set_pending_draft.set(None);
                                                    set_add_kind.set(Some(SourceKindWire::Imap));
                                                    let _ = on_select_route.try_run(SettingsRoute::sources(Some(SourceRouteTarget::New)));
                                                }
                                            >
                                                "Add Email (IMAP)"
                                            </button>
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                on:click=move |_| {
                                                    set_pending_draft.set(None);
                                                    set_add_kind.set(Some(SourceKindWire::Paperless));
                                                    let _ = on_select_route.try_run(SettingsRoute::sources(Some(SourceRouteTarget::New)));
                                                }
                                            >
                                                "Add Paperless-ngx"
                                            </button>
                                        </div>
                                    </div>
                                }.into_any();
                            }
                            view! {
                                <div class="u-flex u-flex-col u-gap-10">
                                    {all_sources.into_iter().map(|src| {
                                        let src_id = src.id;
                                        let is_paperless = src.is_paperless();
                                        let is_auto = !is_paperless && src.sync_mode == SyncModeWire::Auto;
                                        let subtitle = if is_paperless {
                                            src.base_url.clone().unwrap_or_default()
                                        } else {
                                            format!("{} ({}:{})", src.username, src.host, src.port)
                                        };
                                        let mode_label = if is_paperless {
                                            if src.save_pdf == Some(true) {
                                                "Reference + Vault PDF"
                                            } else {
                                                "Zero-copy reference"
                                            }
                                        } else if is_auto {
                                            "Auto-import"
                                        } else {
                                            "Triage in Feed"
                                        };
                                        let last_err = src.last_error.clone();
                                        let src_for_test = src.clone();
                                        let src_for_sync = src.clone();
                                        let src_for_toggle = src.clone();
                                        let src_for_delete = src.clone();
                                        let enabled = src.enabled;
                                        view! {
                                            <div class="section-card u-p-14">
                                                <div class="filter-bar u-justify-between u-items-start u-gap-10">
                                                    <div>
                                                        <div class="u-flex u-items-center u-gap-8 u-flex-wrap">
                                                            <strong>{src.name.clone()}</strong>
                                                            <span class="badge">
                                                                {if is_paperless { "Paperless-ngx" } else { "IMAP" }}
                                                            </span>
                                                            <span class="badge">{mode_label}</span>
                                                            <span class="badge">
                                                                {if enabled { "Active" } else { "Paused" }}
                                                            </span>
                                                        </div>
                                                        <div class="muted u-text-13 u-mt-4">
                                                            <code>{subtitle}</code>
                                                            {src.last_sync_at.as_deref().map(|ts| format!(" | Last sync: {}", format_relative_past(Some(ts), "Never")))}
                                                        </div>
                                                        {last_err.as_ref().map(|e| view! {
                                                            <div class="field-error u-mt-6">
                                                                {format!("Last error: {e}")}
                                                            </div>
                                                        })}
                                                    </div>
                                                    <div class="btn-row">
                                                        {last_err.is_some().then(|| view! {
                                                            <button
                                                                type="button"
                                                                class="btn btn-danger btn-sm"
                                                                on:click=move |_| {
                                                                    set_pending_draft.set(None);
                                                                    set_focus_secret_target.set(Some(src_id));
                                                                    let _ = on_select_route.try_run(SettingsRoute::sources(Some(SourceRouteTarget::Edit(src_id))));
                                                                }
                                                            >
                                                                "Fix"
                                                            </button>
                                                        })}
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm"
                                                            on:click=move |_| {
                                                                let _ = on_open_feed_source.try_run(Some(src_id));
                                                            }
                                                        >
                                                            "Feed"
                                                        </button>
                                                        {is_auto.then(|| {
                                                            let s = src_for_sync.clone();
                                                            view! {
                                                                <button
                                                                    type="button"
                                                                    class="btn btn-sm"
                                                                    disabled=move || busy_by_source.get().contains_key(&src_id)
                                                                    on:click=move |_| {
                                                                        let _ = run_sync.try_run(s.clone());
                                                                    }
                                                                >
                                                                    {move || if busy_by_source.get().get(&src_id) == Some(&BusyAction::Sync) { "Syncing..." } else { "Sync now" }}
                                                                </button>
                                                            }
                                                        })}
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm"
                                                            disabled=move || busy_by_source.get().contains_key(&src_id)
                                                            on:click=move |_| {
                                                                let _ = run_test.try_run(src_for_test.clone());
                                                            }
                                                        >
                                                            {move || if busy_by_source.get().get(&src_id) == Some(&BusyAction::Test) { "Testing..." } else { "Test" }}
                                                        </button>
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm"
                                                            disabled=move || busy_by_source.get().contains_key(&src_id)
                                                            on:click=move |_| {
                                                                let _ = run_toggle.try_run(src_for_toggle.clone());
                                                            }
                                                        >
                                                            {move || if busy_by_source.get().get(&src_id) == Some(&BusyAction::Toggle) {
                                                                "Updating..."
                                                            } else if enabled {
                                                                "Pause"
                                                            } else {
                                                                "Resume"
                                                            }}
                                                        </button>
                                                        <button
                                                            type="button"
                                                            class="btn btn-sm"
                                                            on:click=move |_| {
                                                                set_pending_draft.set(None);
                                                                set_focus_secret_target.set(None);
                                                                let _ = on_select_route.try_run(SettingsRoute::sources(Some(SourceRouteTarget::Edit(src_id))));
                                                            }
                                                        >
                                                            "Edit"
                                                        </button>
                                                        <button
                                                            type="button"
                                                            class="btn btn-danger btn-sm"
                                                            disabled=move || busy_by_source.get().contains_key(&src_id)
                                                            on:click=move |_| {
                                                                let _ = request_delete.try_run(src_for_delete.clone());
                                                            }
                                                        >
                                                            "Delete"
                                                        </button>
                                                    </div>
                                                </div>
                                            </div>
                                        }
                                    }).collect_view()}
                                </div>
                            }.into_any()
                        }}
                    </div>
                }.into_any(),
                ActiveEditorView::Picker => view! {
                    <div class="section-card">
                        <div class="filter-bar u-justify-between u-mb-14">
                            <div>
                                <h2 class="u-m-0">"Add connector"</h2>
                                <p class="muted u-mt-4-only">
                                    "Choose an external source for selective import into your spaces."
                                </p>
                            </div>
                            <button
                                type="button"
                                class="btn btn-sm"
                                on:click=move |_| {
                                    let _ = back_to_list.try_run(());
                                }
                            >
                                "Back to Connectors"
                            </button>
                        </div>
                        <div class="u-grid u-grid-auto-260 u-gap-12">
                            <button
                                type="button"
                                class="section-card u-text-left u-pointer"
                                on:click=move |_| set_add_kind.set(Some(SourceKindWire::Imap))
                            >
                                <strong>"Email (IMAP)"</strong>
                                <p class="muted u-mt-6-only u-text-13">
                                    "Triage mailboxes and import selected messages + attachments."
                                </p>
                            </button>
                            <button
                                type="button"
                                class="section-card u-text-left u-pointer"
                                on:click=move |_| set_add_kind.set(Some(SourceKindWire::Paperless))
                            >
                                <strong>"Paperless-ngx"</strong>
                                <p class="muted u-mt-6-only u-text-13">
                                    "Browse OCR documents and import with zero-copy paperless:doc/<id> references."
                                </p>
                            </button>
                        </div>
                    </div>
                }.into_any(),
                ActiveEditorView::Add(kind) => {
                    let matching_draft = pending_draft
                        .get_untracked()
                        .filter(|b| b.target == SourceRouteTarget::New && b.kind == kind)
                        .map(|b| b.draft);
                    let show_draft_banner = Signal::derive(move || {
                        pending_draft
                            .get()
                            .is_some_and(|b| b.target == SourceRouteTarget::New && b.kind == kind)
                    });
                    match kind {
                        SourceKindWire::Paperless => view! {
                            <PaperlessSourceEditor
                                initial_source=None
                                live_source=Signal::derive(|| None)
                                draft=matching_draft
                                show_draft_banner=show_draft_banner
                                clear_secret_nonce=clear_secret_nonce
                                focus_secret=false
                                saving=saving
                                server_error=editor_error
                                busy=Signal::derive(|| None)
                                discovered_tags=Signal::derive(|| None)
                                on_back=back_to_list
                                on_submit=submit_payload
                                on_test=run_test
                                on_toggle=run_toggle
                                on_delete=request_delete
                                on_dismiss_draft=Callback::new(move |()| set_pending_draft.set(None))
                            />
                        }.into_any(),
                        SourceKindWire::Imap => view! {
                            <ImapSourceEditor
                                initial_source=None
                                live_source=Signal::derive(|| None)
                                draft=matching_draft
                                show_draft_banner=show_draft_banner
                                clear_secret_nonce=clear_secret_nonce
                                focus_secret=false
                                defaults=defaults.clone()
                                target_space=target_space_store.try_get_value().unwrap_or_default()
                                saving=saving
                                server_error=editor_error
                                busy=Signal::derive(|| None)
                                discovered_folders=Signal::derive(|| None)
                                on_back=back_to_list
                                on_submit=submit_payload
                                on_test=run_test
                                on_sync=run_sync
                                on_toggle=run_toggle
                                on_delete=request_delete
                                on_dismiss_draft=Callback::new(move |()| set_pending_draft.set(None))
                            />
                        }.into_any(),
                    }
                }
                ActiveEditorView::Edit(edit_id, kind) => {
                    let initial_source = sources
                        .get_untracked()
                        .into_iter()
                        .find(|s| s.id == edit_id);
                    let live_source = Signal::derive(move || {
                        sources.get().into_iter().find(|s| s.id == edit_id)
                    });
                    let matching_draft = pending_draft
                        .get_untracked()
                        .filter(|b| b.target == SourceRouteTarget::Edit(edit_id) && b.kind == kind)
                        .map(|b| b.draft);
                    let show_draft_banner = Signal::derive(move || {
                        pending_draft
                            .get()
                            .is_some_and(|b| b.target == SourceRouteTarget::Edit(edit_id) && b.kind == kind)
                    });
                    let busy_sig = Signal::derive(move || busy_by_source.get().get(&edit_id).copied());
                    let should_focus_secret = focus_secret_target.get_untracked() == Some(edit_id);
                    match kind {
                        SourceKindWire::Paperless => {
                            let tags_sig = Signal::derive(move || {
                                discovered_tags.get().get(&edit_id).cloned()
                            });
                            view! {
                                <PaperlessSourceEditor
                                    initial_source=initial_source
                                    live_source=live_source
                                    draft=matching_draft
                                    show_draft_banner=show_draft_banner
                                    clear_secret_nonce=clear_secret_nonce
                                    focus_secret=should_focus_secret
                                    saving=saving
                                    server_error=editor_error
                                    busy=busy_sig
                                    discovered_tags=tags_sig
                                    on_back=back_to_list
                                    on_submit=submit_payload
                                    on_test=run_test
                                    on_toggle=run_toggle
                                    on_delete=request_delete
                                    on_dismiss_draft=Callback::new(move |()| set_pending_draft.set(None))
                                />
                            }.into_any()
                        }
                        SourceKindWire::Imap => {
                            let folders_sig = Signal::derive(move || {
                                discovered_folders.get().get(&edit_id).cloned()
                            });
                            view! {
                                <ImapSourceEditor
                                    initial_source=initial_source
                                    live_source=live_source
                                    draft=matching_draft
                                    show_draft_banner=show_draft_banner
                                    clear_secret_nonce=clear_secret_nonce
                                    focus_secret=should_focus_secret
                                    defaults=defaults.clone()
                                    target_space=target_space_store.try_get_value().unwrap_or_default()
                                    saving=saving
                                    server_error=editor_error
                                    busy=busy_sig
                                    discovered_folders=folders_sig
                                    on_back=back_to_list
                                    on_submit=submit_payload
                                    on_test=run_test
                                    on_sync=run_sync
                                    on_toggle=run_toggle
                                    on_delete=request_delete
                                    on_dismiss_draft=Callback::new(move |()| set_pending_draft.set(None))
                                />
                            }.into_any()
                        }
                    }
                }
                ActiveEditorView::MissingEdit(_) => view! {
                    <div class="section-card">
                        <h3 class="u-mt-0">"Connector not found"</h3>
                        <p class="muted">"This connector no longer exists or belongs to another account."</p>
                        <button
                            type="button"
                            class="btn btn-sm"
                            on:click=move |_| {
                                let _ = back_to_list.try_run(());
                            }
                        >
                            "Back to Connectors"
                        </button>
                    </div>
                }.into_any(),
            }}

            {move || confirm_delete.get().map(|src| {
                let del_id = src.id;
                let spec = ConfirmDialogSpec {
                    title: format!("Delete \"{}\"?", src.name),
                    body: "This removes the connector and its saved credentials. Already-imported documents stay in your spaces.".to_string(),
                    confirm_label: "Delete connector".to_string(),
                    danger: true,
                };
                let busy_sig = Signal::derive(move || busy_by_source.get().contains_key(&del_id));
                view! {
                    <ConfirmModal
                        spec=spec
                        busy=busy_sig
                        on_confirm=Callback::new(move |()| execute_delete(src.clone()))
                        on_cancel=Callback::new(move |()| set_confirm_delete.set(None))
                    />
                }
            })}
        </div>
    }
}

#[component]
fn PaperlessSourceEditor(
    initial_source: Option<SourceView>,
    live_source: Signal<Option<SourceView>>,
    draft: Option<SourceDraftView>,
    show_draft_banner: Signal<bool>,
    clear_secret_nonce: ReadSignal<u64>,
    focus_secret: bool,
    saving: ReadSignal<bool>,
    server_error: ReadSignal<Option<String>>,
    busy: Signal<Option<BusyAction>>,
    discovered_tags: Signal<Option<Vec<String>>>,
    on_back: Callback<()>,
    on_submit: Callback<(Option<Uuid>, SourcePayload)>,
    on_test: Callback<SourceView>,
    on_toggle: Callback<SourceView>,
    on_delete: Callback<SourceView>,
    on_dismiss_draft: Callback<()>,
) -> impl IntoView {
    let is_edit = initial_source.is_some();
    let edit_id = initial_source.as_ref().map(|s| s.id);
    let existing_base_url = initial_source.as_ref().and_then(|s| s.base_url.clone());

    let mut init_name = initial_source
        .as_ref()
        .map(|s| s.name.clone())
        .unwrap_or_else(|| "Home Paperless".to_string());
    let mut init_base_url = existing_base_url.clone().unwrap_or_default();
    let mut init_default_tags = initial_source
        .as_ref()
        .map(|s| s.default_tags.join(", "))
        .unwrap_or_else(|| "paperless".to_string());
    let mut init_include_tags = initial_source
        .as_ref()
        .and_then(|s| s.include_tags.as_ref())
        .map(|v| v.join(", "))
        .unwrap_or_default();
    let mut init_save_pdf = initial_source
        .as_ref()
        .and_then(|s| s.save_pdf)
        .unwrap_or(false);
    let mut init_enabled = initial_source.as_ref().map(|s| s.enabled).unwrap_or(true);

    if let Some(d) = &draft {
        if let Some(n) = d.name.as_ref().filter(|n| !n.trim().is_empty()) {
            init_name = n.clone();
        }
        // Only apply endpoint URL from creation drafts (edit setup links cannot change endpoints).
        if !is_edit && let Some(u) = &d.base_url {
            init_base_url = u.clone();
        }
        if let Some(t) = &d.default_tags {
            init_default_tags = t.join(", ");
        }
        if let Some(inc) = &d.include_tags {
            init_include_tags = inc.join(", ");
        }
        if let Some(sp) = d.save_pdf {
            init_save_pdf = sp;
        }
        if let Some(en) = d.enabled {
            init_enabled = en;
        }
    }

    let (name, set_name) = signal(init_name);
    let (base_url, set_base_url) = signal(init_base_url);
    let (api_token, set_api_token) = signal(String::new());
    let (default_tags, set_default_tags) = signal(init_default_tags);
    let (include_tags, set_include_tags) = signal(init_include_tags);
    let (save_pdf, set_save_pdf) = signal(init_save_pdf);
    let (enabled, set_enabled) = signal(init_enabled);
    let (validation_error, set_validation_error) = signal(Option::<String>::None);
    let token_input_ref = NodeRef::<leptos::html::Input>::new();

    Effect::new(move || {
        if focus_secret && let Some(el) = token_input_ref.get() {
            myctx_ui::hooks::try_focus(&el);
        }
    });

    // Sync enabled flag when toggled from action bar without discarding dirty inputs.
    Effect::new(move || {
        if let Some(src) = live_source.get() {
            set_enabled.set(src.enabled);
        }
    });

    // Clear secret input signal after a successful save.
    let mut last_clear_nonce = clear_secret_nonce.get_untracked();
    Effect::new(move || {
        let next = clear_secret_nonce.get();
        if next != last_clear_nonce {
            last_clear_nonce = next;
            set_api_token.set(String::new());
        }
    });

    let toggle_discovered_tag = move |tag: String| {
        let lower = tag.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return;
        }
        let mut current = parse_csv_list(&include_tags.get_untracked(), true);
        if let Some(pos) = current.iter().position(|t| t == &lower) {
            current.remove(pos);
        } else {
            current.push(lower);
        }
        set_include_tags.set(current.join(", "));
    };

    let existing_url_store = StoredValue::new_local(existing_base_url);
    let is_busy = move || saving.get() || busy.get().is_some();

    let handle_submit = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        set_validation_error.set(None);
        let input = PaperlessFormInput {
            is_edit,
            existing_base_url: existing_url_store.try_get_value().flatten(),
            name: name.get(),
            base_url: base_url.get(),
            api_token: api_token.get(),
            default_tags_csv: default_tags.get(),
            include_tags_csv: include_tags.get(),
            save_pdf: save_pdf.get(),
            enabled: enabled.get(),
        };
        match build_paperless_payload(&input) {
            Ok(payload) => {
                let _ = on_submit.try_run((edit_id, payload));
            }
            Err(err) => set_validation_error.set(Some(err.to_string())),
        }
    };

    view! {
        <div class="section-card">
            <div class="filter-bar u-justify-between u-mb-14">
                <div>
                    <h2 class="u-m-0">
                        {move || live_source.get().map(|s| s.name).unwrap_or_else(|| "Add Paperless-ngx".to_string())}
                    </h2>
                    <p class="muted u-mt-4-only u-text-13">
                        "Browse OCR documents from Paperless-ngx and import with zero-copy paperless:doc/<id> references."
                    </p>
                </div>
                <button
                    type="button"
                    class="btn btn-sm"
                    disabled=move || saving.get()
                    on:click=move |_| {
                        let _ = on_back.try_run(());
                    }
                >
                    "Back to Connectors"
                </button>
            </div>

            {move || show_draft_banner.get().then(|| view! {
                <div class="banner u-mb-12">
                    <span>"Pre-filled by your AI agent - review settings and enter your API token to save."</span>
                    <button
                        type="button"
                        class="btn btn-sm"
                        on:click=move |_| {
                            let _ = on_dismiss_draft.try_run(());
                        }
                    >
                        "Dismiss"
                    </button>
                </div>
            })}

            {move || live_source.get().and_then(|s| s.last_error).map(|e| view! {
                <div class="banner banner-err u-mb-12">
                    <span>{format!("Last connection error: {e}")}</span>
                </div>
            })}

            {move || validation_error.get().or_else(|| server_error.get()).map(|err| view! {
                <div class="banner banner-err u-mb-12" role="alert">
                    <span>{err}</span>
                </div>
            })}

            <form on:submit=handle_submit class="u-flex u-flex-col u-gap-12">
                <div class="u-grid u-grid-auto-220 u-gap-12">
                    <div>
                        <label class="field-label" for="pl-name">"Name"</label>
                        <input
                            id="pl-name"
                            type="text"
                            class="text-input u-w-full"
                            placeholder="Home Paperless"
                            disabled=is_busy
                            prop:value=move || name.get()
                            on:input=move |ev| set_name.set(event_target_value(&ev))
                        />
                    </div>
                    <div>
                        <label class="field-label" for="pl-url">"Server URL"</label>
                        <input
                            id="pl-url"
                            type="text"
                            class="text-input u-w-full"
                            placeholder="https://paperless.example.com"
                            disabled=is_busy
                            prop:value=move || base_url.get()
                            on:input=move |ev| set_base_url.set(event_target_value(&ev))
                        />
                    </div>
                </div>

                <div>
                    <label class="field-label" for="pl-token">"API Token"</label>
                    <input
                        id="pl-token"
                        node_ref=token_input_ref
                        type="password"
                        class="text-input u-w-full"
                        placeholder=if is_edit {
                            "Leave blank to keep existing token"
                        } else {
                            "Paste token from Paperless-ngx My Profile"
                        }
                        autocomplete="off"
                        disabled=is_busy
                        prop:value=move || api_token.get()
                        on:input=move |ev| set_api_token.set(event_target_value(&ev))
                    />
                    <div class="muted u-text-12 u-mt-4">
                        "Encrypted at rest and never readable by AI agents."
                    </div>
                </div>

                <div class="u-grid u-grid-auto-220 u-gap-12">
                    <div>
                        <label class="field-label" for="pl-default-tags">"Default tags"</label>
                        <input
                            id="pl-default-tags"
                            type="text"
                            class="text-input u-w-full"
                            placeholder="paperless"
                            disabled=is_busy
                            prop:value=move || default_tags.get()
                            on:input=move |ev| set_default_tags.set(event_target_value(&ev))
                        />
                    </div>
                    <div>
                        <label class="field-label" for="pl-include-tags">"Include Paperless tags (optional)"</label>
                        <input
                            id="pl-include-tags"
                            type="text"
                            class="text-input u-w-full"
                            placeholder="Leave blank to show all documents"
                            disabled=is_busy
                            prop:value=move || include_tags.get()
                            on:input=move |ev| set_include_tags.set(event_target_value(&ev))
                        />
                    </div>
                </div>

                {move || {
                    let Some(tags) = discovered_tags.get() else {
                        return ().into_any();
                    };
                    let active = parse_csv_list(&include_tags.get(), true);
                    view! {
                        <div>
                            <div class="muted u-text-12 u-mb-6">
                                {format!("Discovered Paperless tags ({}) - click to filter:", tags.len())}
                            </div>
                            {if tags.is_empty() {
                                view! { <div class="muted u-text-12">"No Paperless tags returned."</div> }.into_any()
                            } else {
                                view! {
                                    <div class="pill-group">
                                        {tags.into_iter().map(|tag| {
                                            let lower = tag.to_ascii_lowercase();
                                            let is_active = active.contains(&lower);
                                            let t_click = tag.clone();
                                            view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    class:btn-primary=is_active
                                                    on:click=move |_| toggle_discovered_tag(t_click.clone())
                                                >
                                                    {format!("#{tag}")}
                                                </button>
                                            }
                                        }).collect_view()}
                                    </div>
                                }.into_any()
                            }}
                        </div>
                    }.into_any()
                }}

                <div class="section-card u-p-12">
                    <div class="field-label u-mb-8">"Attachment storage"</div>
                    <label class="u-flex u-items-start u-gap-8 u-mb-8 u-pointer">
                        <input
                            type="radio"
                            name="paperless-storage"
                            prop:checked=move || !save_pdf.get()
                            disabled=is_busy
                            on:change=move |_| set_save_pdf.set(false)
                        />
                        <span>
                            <strong>"Reference only (paperless:doc/<id>)"</strong>
                            <div class="muted u-text-12">
                                "Keep the PDF in Paperless and index OCR text in myctx."
                            </div>
                        </span>
                    </label>
                    <label class="u-flex u-items-start u-gap-8 u-pointer">
                        <input
                            type="radio"
                            name="paperless-storage"
                            prop:checked=move || save_pdf.get()
                            disabled=is_busy
                            on:change=move |_| set_save_pdf.set(true)
                        />
                        <span>
                            <strong>"Also save PDF copy to vault"</strong>
                            <div class="muted u-text-12">
                                "Stores an encrypted copy of the PDF inside myctx vault."
                            </div>
                        </span>
                    </label>
                </div>

                <div class="btn-row u-justify-end">
                    <button
                        type="button"
                        class="btn btn-sm"
                        disabled=move || saving.get()
                        on:click=move |_| {
                            let _ = on_back.try_run(());
                        }
                    >
                        "Cancel"
                    </button>
                    <button type="submit" class="btn btn-primary btn-sm" disabled=is_busy>
                        {move || if saving.get() {
                            "Saving..."
                        } else if is_edit {
                            "Save changes"
                        } else {
                            "Connect Paperless-ngx"
                        }}
                    </button>
                </div>
            </form>

            {move || live_source.get().map(|src| {
                let src_test = src.clone();
                let src_toggle = src.clone();
                let src_delete = src.clone();
                let is_enabled = src.enabled;
                view! {
                    <div class="u-mt-16 u-pt-14 u-border-t u-flex u-flex-wrap u-gap-8 u-justify-between u-items-center">
                        <div class="btn-row">
                            <button
                                type="button"
                                class="btn btn-sm"
                                disabled=is_busy
                                on:click=move |_| {
                                    let _ = on_test.try_run(src_test.clone());
                                }
                            >
                                {move || if busy.get() == Some(BusyAction::Test) { "Testing..." } else { "Test connection" }}
                            </button>
                            <button
                                type="button"
                                class="btn btn-sm"
                                disabled=is_busy
                                on:click=move |_| {
                                    let _ = on_toggle.try_run(src_toggle.clone());
                                }
                            >
                                {move || if busy.get() == Some(BusyAction::Toggle) {
                                    "Updating..."
                                } else if is_enabled {
                                    "Pause"
                                } else {
                                    "Resume"
                                }}
                            </button>
                        </div>
                        <button
                            type="button"
                            class="btn btn-danger btn-sm"
                            disabled=is_busy
                            on:click=move |_| {
                                let _ = on_delete.try_run(src_delete.clone());
                            }
                        >
                            "Delete connector"
                        </button>
                    </div>
                }
            })}
        </div>
    }
}

#[component]
fn ImapSourceEditor(
    initial_source: Option<SourceView>,
    live_source: Signal<Option<SourceView>>,
    draft: Option<SourceDraftView>,
    show_draft_banner: Signal<bool>,
    clear_secret_nonce: ReadSignal<u64>,
    focus_secret: bool,
    defaults: SourceDefaultsView,
    target_space: String,
    saving: ReadSignal<bool>,
    server_error: ReadSignal<Option<String>>,
    busy: Signal<Option<BusyAction>>,
    discovered_folders: Signal<Option<Vec<String>>>,
    on_back: Callback<()>,
    on_submit: Callback<(Option<Uuid>, SourcePayload)>,
    on_test: Callback<SourceView>,
    on_sync: Callback<SourceView>,
    on_toggle: Callback<SourceView>,
    on_delete: Callback<SourceView>,
    on_dismiss_draft: Callback<()>,
) -> impl IntoView {
    let is_edit = initial_source.is_some();
    let edit_id = initial_source.as_ref().map(|s| s.id);

    let orig_host = initial_source
        .as_ref()
        .map(|s| s.host.clone())
        .unwrap_or_default();
    let orig_port = initial_source.as_ref().map(|s| s.port).unwrap_or(993);
    let orig_tls = initial_source
        .as_ref()
        .map(|s| s.tls_mode)
        .unwrap_or(ImapTlsModeWire::Implicit);

    let mut init_name = initial_source
        .as_ref()
        .map(|s| s.name.clone())
        .unwrap_or_else(|| ImapPreset::Gmail.suggested_name().to_string());
    let mut init_host = initial_source
        .as_ref()
        .map(|s| s.host.clone())
        .unwrap_or_else(|| ImapPreset::Gmail.host().to_string());
    let mut init_port = orig_port;
    let mut init_tls = orig_tls;
    let mut init_username = initial_source
        .as_ref()
        .map(|s| s.username.clone())
        .unwrap_or_default();
    let mut init_folders = initial_source
        .as_ref()
        .map(|s| s.folders.join(", "))
        .unwrap_or_else(|| "INBOX".to_string());
    let mut init_tags = initial_source
        .as_ref()
        .map(|s| s.default_tags.join(", "))
        .unwrap_or_else(|| "email".to_string());
    let mut init_rules = initial_source
        .as_ref()
        .map(|s| parse_rules_text_to_rows(&s.sender_rules_text))
        .unwrap_or_default();
    let mut init_only_matching = initial_source
        .as_ref()
        .map(|s| s.only_matching_rules)
        .unwrap_or(false);
    let mut init_save_attachments = initial_source
        .as_ref()
        .map(|s| s.save_attachments)
        .unwrap_or(true);
    let mut init_max_initial = initial_source
        .as_ref()
        .map(|s| s.max_initial_messages)
        .unwrap_or(defaults.max_initial_messages);
    let mut init_poll_interval = initial_source
        .as_ref()
        .map(|s| s.poll_interval_secs)
        .unwrap_or(defaults.poll_interval_secs);
    let mut init_sync_mode = initial_source
        .as_ref()
        .map(|s| s.sync_mode)
        .unwrap_or(SyncModeWire::Manual);
    let mut init_enabled = initial_source.as_ref().map(|s| s.enabled).unwrap_or(true);
    let mut init_name_touched = is_edit;

    if let Some(d) = &draft {
        if let Some(n) = d.name.as_ref().filter(|n| !n.trim().is_empty()) {
            init_name = n.clone();
            init_name_touched = true;
        }
        // Only apply endpoint connection fields from creation drafts (edit setup links cannot
        // modify server endpoints).
        if !is_edit {
            if let Some(h) = &d.host {
                init_host = h.clone();
            }
            if let Some(p) = d.port {
                init_port = p;
            }
            if let Some(t) = d.tls_mode {
                init_tls = t;
            }
        }
        if let Some(u) = &d.username {
            init_username = u.clone();
        }
        if let Some(f) = &d.folders {
            init_folders = f.join(", ");
        }
        if let Some(t) = &d.default_tags {
            init_tags = t.join(", ");
        }
        if let Some(rt) = &d.sender_rules_text {
            init_rules = parse_rules_text_to_rows(rt);
        }
        if let Some(om) = d.only_matching_rules {
            init_only_matching = om;
        }
        if let Some(sa) = d.save_attachments {
            init_save_attachments = sa;
        }
        if let Some(mi) = d.max_initial_messages {
            init_max_initial = mi;
        }
        if let Some(pi) = d.poll_interval_secs {
            init_poll_interval = pi;
        }
        if let Some(sm) = d.sync_mode {
            init_sync_mode = sm;
        }
        if let Some(en) = d.enabled {
            init_enabled = en;
        }
    }

    let init_preset = detect_preset_from_host(&init_host);
    let init_advanced = !init_rules.is_empty()
        || init_only_matching
        || !init_save_attachments
        || init_sync_mode == SyncModeWire::Auto
        || init_max_initial != defaults.max_initial_messages
        || init_poll_interval != defaults.poll_interval_secs;
    let next_rule_seed = init_rules.iter().map(|r| r.id).max().unwrap_or(0) + 1;

    let (preset, set_preset) = signal(init_preset);
    let (manual_preset, set_manual_preset) = signal(false);
    let (name_touched, set_name_touched) = signal(init_name_touched);
    let (name, set_name) = signal(init_name);
    let (host, set_host) = signal(init_host);
    let (port_raw, set_port_raw) = signal(init_port.to_string());
    let (tls_mode, set_tls_mode) = signal(init_tls);
    let (username, set_username) = signal(init_username);
    let (password, set_password) = signal(String::new());
    let (folders_csv, set_folders_csv) = signal(init_folders);
    let (default_tags_csv, set_default_tags_csv) = signal(init_tags);
    let (rules, set_rules) = signal(init_rules);
    let (next_rule_id, set_next_rule_id) = signal(next_rule_seed);
    let (only_matching, set_only_matching) = signal(init_only_matching);
    let (save_attachments, set_save_attachments) = signal(init_save_attachments);
    let (max_initial_raw, set_max_initial_raw) = signal(init_max_initial.to_string());
    let (poll_interval_raw, set_poll_interval_raw) = signal(init_poll_interval.to_string());
    let (sync_mode, set_sync_mode) = signal(init_sync_mode);
    let (enabled, set_enabled) = signal(init_enabled);
    let (advanced_open, set_advanced_open) = signal(init_advanced);
    let (validation_error, set_validation_error) = signal(Option::<String>::None);

    let orig_host_store = StoredValue::new_local(orig_host);
    let max_initial_bound = defaults.max_initial_messages.max(init_max_initial).max(1);
    let default_max_initial = defaults.max_initial_messages;
    let default_poll_secs = defaults.poll_interval_secs;
    let password_input_ref = NodeRef::<leptos::html::Input>::new();
    let is_busy = move || saving.get() || busy.get().is_some();

    let live_connection_changed = Memo::new(move |_| {
        if !is_edit {
            return false;
        }
        let orig_h = orig_host_store.try_get_value().unwrap_or_default();
        let cur_port = port_raw.get().trim().parse::<u16>().unwrap_or(0);
        host.get().trim() != orig_h || cur_port != orig_port || tls_mode.get() != orig_tls
    });

    Effect::new(move || {
        if focus_secret && let Some(el) = password_input_ref.get() {
            myctx_ui::hooks::try_focus(&el);
        }
    });

    Effect::new(move || {
        if let Some(src) = live_source.get() {
            set_enabled.set(src.enabled);
        }
    });

    let mut last_clear_nonce = clear_secret_nonce.get_untracked();
    Effect::new(move || {
        let next = clear_secret_nonce.get();
        if next != last_clear_nonce {
            last_clear_nonce = next;
            set_password.set(String::new());
        }
    });

    let apply_preset = move |next: ImapPreset, from_user: bool| {
        set_preset.set(next);
        if from_user {
            set_manual_preset.set(true);
        }
        if next != ImapPreset::Custom {
            set_host.set(next.host().to_string());
            set_port_raw.set(next.port().to_string());
            set_tls_mode.set(next.tls_mode());
        } else if !is_edit {
            let cur = host.get_untracked();
            if ImapPreset::VARIANTS
                .iter()
                .filter(|p| **p != ImapPreset::Custom)
                .any(|p| p.host() == cur.trim())
            {
                set_host.set(String::new());
            }
        }
        if !is_edit && !name_touched.get_untracked() {
            set_name.set(suggest_name_from_email(&username.get_untracked(), next));
        }
    };

    let toggle_folder = move |folder: String| {
        let mut current = parse_csv_list(&folders_csv.get_untracked(), false);
        if let Some(pos) = current.iter().position(|f| f == &folder) {
            current.remove(pos);
        } else {
            current.push(folder);
        }
        set_folders_csv.set(current.join(", "));
    };

    let handle_submit = move |ev: ev::SubmitEvent| {
        ev.prevent_default();
        set_validation_error.set(None);
        let cur_host = host.get();
        let cur_port = port_raw.get().trim().parse::<u16>().unwrap_or(0);
        let orig_h = orig_host_store.try_get_value().unwrap_or_default();
        let connection_changed = is_edit
            && (cur_host.trim() != orig_h || cur_port != orig_port || tls_mode.get() != orig_tls);

        let input = ImapFormInput {
            is_edit,
            connection_changed,
            preset: preset.get(),
            name: name.get(),
            host: cur_host,
            port_raw: port_raw.get(),
            tls_mode: tls_mode.get(),
            username: username.get(),
            password: password.get(),
            folders_csv: folders_csv.get(),
            default_tags_csv: default_tags_csv.get(),
            rules: rules.get(),
            only_matching_rules: only_matching.get(),
            save_attachments: save_attachments.get(),
            max_initial_raw: max_initial_raw.get(),
            poll_interval_raw: poll_interval_raw.get(),
            sync_mode: sync_mode.get(),
            enabled: enabled.get(),
        };
        match build_imap_payload(&input) {
            Ok(payload) => {
                let _ = on_submit.try_run((edit_id, payload));
            }
            Err(err) => set_validation_error.set(Some(err.to_string())),
        }
    };

    view! {
        <div class="section-card">
            <div class="filter-bar u-justify-between u-mb-14">
                <div>
                    <h2 class="u-m-0">
                        {move || live_source.get().map(|s| s.name).unwrap_or_else(|| "Connect email (IMAP)".to_string())}
                    </h2>
                    <p class="muted u-mt-4-only u-text-13">
                        {format!("Read-only mailbox connector for selective import into {target_space}.")}
                    </p>
                </div>
                <button
                    type="button"
                    class="btn btn-sm"
                    disabled=move || saving.get()
                    on:click=move |_| {
                        let _ = on_back.try_run(());
                    }
                >
                    "Back to Connectors"
                </button>
            </div>

            {move || show_draft_banner.get().then(|| view! {
                <div class="banner u-mb-12">
                    <span>"Pre-filled by your AI agent - review settings and enter your password to save."</span>
                    <button
                        type="button"
                        class="btn btn-sm"
                        on:click=move |_| {
                            let _ = on_dismiss_draft.try_run(());
                        }
                    >
                        "Dismiss"
                    </button>
                </div>
            })}

            {move || live_source.get().and_then(|s| s.last_error).map(|e| view! {
                <div class="banner banner-err u-mb-12">
                    <span>{format!("Last connection error: {e}")}</span>
                </div>
            })}

            {move || validation_error.get().or_else(|| server_error.get()).map(|err| view! {
                <div class="banner banner-err u-mb-12" role="alert">
                    <span>{err}</span>
                </div>
            })}

            <form on:submit=handle_submit class="u-flex u-flex-col u-gap-12">
                <div>
                    <div class="field-label u-mb-6">"Email provider"</div>
                    <div class="pill-group">
                        {ImapPreset::VARIANTS.iter().copied().map(|p| {
                            view! {
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    class:btn-primary=move || preset.get() == p
                                    disabled=is_busy
                                    on:click=move |_| apply_preset(p, true)
                                >
                                    {p.label()}
                                </button>
                            }
                        }).collect_view()}
                    </div>
                    <div class="muted u-text-12 u-mt-6">
                        {move || preset.get().hint()}
                    </div>
                </div>

                <div class="u-grid u-grid-auto-220 u-gap-12">
                    <div>
                        <label class="field-label" for="imap-username">"Email / Username"</label>
                        <input
                            id="imap-username"
                            type="text"
                            class="text-input u-w-full"
                            placeholder="alice@example.com"
                            disabled=is_busy
                            prop:value=move || username.get()
                            on:input=move |ev| {
                                let val = event_target_value(&ev);
                                set_username.set(val.clone());
                                if !is_edit {
                                    if let Some(det) = detect_preset_from_email(&val)
                                        && !manual_preset.get_untracked()
                                    {
                                        apply_preset(det, false);
                                    } else if !name_touched.get_untracked() {
                                        let suggestion = suggest_name_from_email(&val, preset.get_untracked());
                                        if !suggestion.is_empty() {
                                            set_name.set(suggestion);
                                        }
                                    }
                                }
                            }
                        />
                    </div>
                    <div>
                        <label class="field-label" for="imap-password">"Password / App Password"</label>
                        <input
                            id="imap-password"
                            node_ref=password_input_ref
                            type="password"
                            class="text-input u-w-full"
                            placeholder=move || if is_edit {
                                if live_connection_changed.get() {
                                    "Required because server settings changed"
                                } else {
                                    "Leave blank to keep existing password"
                                }
                            } else {
                                "App Password"
                            }
                            autocomplete="off"
                            disabled=is_busy
                            prop:value=move || password.get()
                            on:input=move |ev| set_password.set(event_target_value(&ev))
                        />
                        {move || (live_connection_changed.get() && password.get().is_empty()).then(|| view! {
                            <div class="field-error u-text-12 u-mt-4">
                                "Re-enter password because host, port, or TLS mode changed."
                            </div>
                        })}
                    </div>
                </div>

                <div class="u-grid u-grid-auto-200 u-gap-12">
                    <div>
                        <label class="field-label" for="imap-name">"Display Name"</label>
                        <input
                            id="imap-name"
                            type="text"
                            class="text-input u-w-full"
                            placeholder="Personal Gmail"
                            disabled=is_busy
                            prop:value=move || name.get()
                            on:input=move |ev| {
                                set_name_touched.set(true);
                                set_name.set(event_target_value(&ev));
                            }
                        />
                    </div>
                    <div>
                        <label class="field-label" for="imap-host">"IMAP Host"</label>
                        <input
                            id="imap-host"
                            type="text"
                            class="text-input u-w-full"
                            placeholder="imap.example.com"
                            disabled=is_busy
                            prop:value=move || host.get()
                            on:input=move |ev| set_host.set(event_target_value(&ev))
                        />
                    </div>
                    <div>
                        <label class="field-label" for="imap-port">"Port"</label>
                        <input
                            id="imap-port"
                            type="number"
                            class="text-input u-w-full"
                            min="1"
                            max="65535"
                            disabled=is_busy
                            prop:value=move || port_raw.get()
                            on:input=move |ev| set_port_raw.set(event_target_value(&ev))
                        />
                    </div>
                    <div>
                        <label class="field-label" for="imap-tls">"TLS Mode"</label>
                        <select
                            id="imap-tls"
                            class="text-input u-w-full"
                            disabled=is_busy
                            prop:value=move || tls_mode.get().as_str()
                            on:change=move |ev| {
                                let v = event_target_value(&ev);
                                if v == "starttls" {
                                    set_tls_mode.set(ImapTlsModeWire::StartTls);
                                    if port_raw.get_untracked().trim() == "993" {
                                        set_port_raw.set("143".to_string());
                                    }
                                } else {
                                    set_tls_mode.set(ImapTlsModeWire::Implicit);
                                    if port_raw.get_untracked().trim() == "143" {
                                        set_port_raw.set("993".to_string());
                                    }
                                }
                            }
                        >
                            <option value="implicit">"Implicit TLS (993)"</option>
                            <option value="starttls">"STARTTLS (143)"</option>
                        </select>
                    </div>
                </div>

                <div class="u-grid u-grid-auto-220 u-gap-12">
                    <div>
                        <label class="field-label" for="imap-folders">"Folders"</label>
                        <input
                            id="imap-folders"
                            type="text"
                            class="text-input u-w-full"
                            placeholder="INBOX"
                            disabled=is_busy
                            prop:value=move || folders_csv.get()
                            on:input=move |ev| set_folders_csv.set(event_target_value(&ev))
                        />
                        {move || {
                            let noisy = noisy_selected_folders(&folders_csv.get());
                            (!noisy.is_empty()).then(|| view! {
                                <div class="muted u-text-12 u-mt-4">
                                    {format!("Note: selected noisy folder(s): {}", noisy.join(", "))}
                                </div>
                            })
                        }}
                    </div>
                    <div>
                        <label class="field-label" for="imap-tags">"Default tags"</label>
                        <input
                            id="imap-tags"
                            type="text"
                            class="text-input u-w-full"
                            placeholder="email"
                            disabled=is_busy
                            prop:value=move || default_tags_csv.get()
                            on:input=move |ev| set_default_tags_csv.set(event_target_value(&ev))
                        />
                    </div>
                </div>

                <div class="muted u-text-12 u-flex u-items-center u-gap-6">
                    <Icon name=IconName::Lock size=IconSize::Sm />
                    <span>
                        "Encrypted with AES-256-GCM and never readable by AI agents. Syncs read-only (IMAP EXAMINE)."
                    </span>
                </div>

                {move || {
                    let Some(folders) = discovered_folders.get() else {
                        return ().into_any();
                    };
                    let selected: HashSet<String> = parse_csv_list(&folders_csv.get(), false).into_iter().collect();
                    view! {
                        <div>
                            <div class="muted u-text-12 u-mb-6">
                                {format!("Discovered mailbox folders ({}) - click to toggle:", folders.len())}
                            </div>
                            {if folders.is_empty() {
                                view! { <div class="muted u-text-12">"No selectable IMAP folders returned."</div> }.into_any()
                            } else {
                                view! {
                                    <div class="pill-group">
                                        {folders.into_iter().map(|folder| {
                                            let active = selected.contains(&folder);
                                            let f_click = folder.clone();
                                            view! {
                                                <button
                                                    type="button"
                                                    class="btn btn-sm"
                                                    class:btn-primary=active
                                                    on:click=move |_| toggle_folder(f_click.clone())
                                                >
                                                    {folder}
                                                </button>
                                            }
                                        }).collect_view()}
                                    </div>
                                }.into_any()
                            }}
                        </div>
                    }.into_any()
                }}

                <div class="u-grid u-grid-auto-220 u-gap-12 u-items-center">
                    <div>
                        <label class="field-label" for="imap-sync-mode">"Import mode"</label>
                        <select
                            id="imap-sync-mode"
                            class="text-input u-w-full"
                            disabled=is_busy
                            prop:value=move || sync_mode.get().as_str()
                            on:change=move |ev| {
                                let v = event_target_value(&ev);
                                if v == "auto" {
                                    set_sync_mode.set(SyncModeWire::Auto);
                                    set_advanced_open.set(true);
                                } else {
                                    set_sync_mode.set(SyncModeWire::Manual);
                                }
                            }
                        >
                            <option value="manual">"Triage in Feed (recommended)"</option>
                            <option value="auto">"Auto-import to Documents"</option>
                        </select>
                    </div>
                    <div class="u-flex u-flex-col u-gap-6 u-mt-12">
                        <label class="u-flex u-items-center u-gap-8 u-pointer">
                            <input
                                type="checkbox"
                                prop:checked=move || save_attachments.get()
                                disabled=is_busy
                                on:change=move |ev| {
                                    if let Some(target) = ev.target()
                                        && let Ok(inp) = target.dyn_into::<web_sys::HtmlInputElement>()
                                    {
                                        set_save_attachments.set(inp.checked());
                                    }
                                }
                            />
                            <span>"Save PDF and image attachments"</span>
                        </label>
                        <label class="u-flex u-items-center u-gap-8 u-pointer">
                            <input
                                type="checkbox"
                                prop:checked=move || enabled.get()
                                disabled=is_busy
                                on:change=move |ev| {
                                    if let Some(target) = ev.target()
                                        && let Ok(inp) = target.dyn_into::<web_sys::HtmlInputElement>()
                                    {
                                        set_enabled.set(inp.checked());
                                    }
                                }
                            />
                            <span>"Enabled (allow on-demand AI search and syncing)"</span>
                        </label>
                    </div>
                </div>

                <div>
                    <button
                        type="button"
                        class="btn btn-sm"
                        on:click=move |_| set_advanced_open.update(|v| *v = !*v)
                    >
                        {move || if advanced_open.get() { "Hide advanced rules & sync limits" } else { "Show advanced rules & sync limits" }}
                    </button>
                </div>

                {move || advanced_open.get().then(|| view! {
                    <div class="section-card u-p-12 u-flex u-flex-col u-gap-12">
                        <div class="u-grid u-grid-auto-200 u-gap-12">
                            <div>
                                <label class="field-label" for="imap-max-initial">"Initial sync limit"</label>
                                <input
                                    id="imap-max-initial"
                                    type="number"
                                    class="text-input u-w-full"
                                    min="1"
                                    max=max_initial_bound.to_string()
                                    disabled=is_busy
                                    prop:value=move || max_initial_raw.get()
                                    on:input=move |ev| set_max_initial_raw.set(event_target_value(&ev))
                                />
                                <div class="muted u-text-12 u-mt-4">
                                    {format!("Max {default_max_initial} messages per folder.")}
                                </div>
                            </div>
                            <div>
                                <label class="field-label" for="imap-poll">"Poll interval (seconds)"</label>
                                <input
                                    id="imap-poll"
                                    type="number"
                                    class="text-input u-w-full"
                                    min="60"
                                    max="86400"
                                    disabled=is_busy
                                    prop:value=move || poll_interval_raw.get()
                                    on:input=move |ev| set_poll_interval_raw.set(event_target_value(&ev))
                                />
                                <div class="muted u-text-12 u-mt-4">
                                    {format!("Default {default_poll_secs}s.")}
                                </div>
                            </div>
                        </div>

                        <label class="u-flex u-items-center u-gap-8 u-pointer">
                            <input
                                type="checkbox"
                                prop:checked=move || only_matching.get()
                                disabled=is_busy
                                on:change=move |ev| {
                                    if let Some(target) = ev.target()
                                        && let Ok(inp) = target.dyn_into::<web_sys::HtmlInputElement>()
                                    {
                                        set_only_matching.set(inp.checked());
                                    }
                                }
                            />
                            <span>"Only auto-import emails matching a sender rule"</span>
                        </label>

                        <div>
                            <div class="filter-bar u-justify-between u-mb-8">
                                <span class="field-label u-m-0">"Sender tagging rules"</span>
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    disabled=is_busy
                                    on:click=move |_| {
                                        let id = next_rule_id.get_untracked();
                                        set_next_rule_id.set(id.saturating_add(1));
                                        set_rules.update(|list| {
                                            list.push(RuleRow {
                                                id,
                                                from: String::new(),
                                                subject: String::new(),
                                                tags: String::new(),
                                            });
                                        });
                                    }
                                >
                                    "Add rule"
                                </button>
                            </div>
                            <For
                                each=move || rules.get()
                                key=|row| row.id
                                children=move |row| {
                                    let row_id = row.id;
                                    view! {
                                        <div class="u-grid u-grid-3-auto u-gap-8 u-mb-8">
                                            <input
                                                type="text"
                                                class="text-input"
                                                placeholder="From (e.g. billing@example.com)"
                                                prop:value=row.from
                                                on:input=move |ev| {
                                                    let v = event_target_value(&ev);
                                                    set_rules.update(|list| {
                                                        if let Some(r) = list.iter_mut().find(|r| r.id == row_id) {
                                                            r.from = v;
                                                        }
                                                    });
                                                }
                                            />
                                            <input
                                                type="text"
                                                class="text-input"
                                                placeholder="Subject contains (optional)"
                                                prop:value=row.subject
                                                on:input=move |ev| {
                                                    let v = event_target_value(&ev);
                                                    set_rules.update(|list| {
                                                        if let Some(r) = list.iter_mut().find(|r| r.id == row_id) {
                                                            r.subject = v;
                                                        }
                                                    });
                                                }
                                            />
                                            <input
                                                type="text"
                                                class="text-input"
                                                placeholder="Tags (optional, e.g. finance)"
                                                prop:value=row.tags
                                                on:input=move |ev| {
                                                    let v = event_target_value(&ev);
                                                    set_rules.update(|list| {
                                                        if let Some(r) = list.iter_mut().find(|r| r.id == row_id) {
                                                            r.tags = v;
                                                        }
                                                    });
                                                }
                                            />
                                            <button
                                                type="button"
                                                class="btn btn-sm"
                                                on:click=move |_| {
                                                    set_rules.update(|list| list.retain(|r| r.id != row_id));
                                                }
                                            >
                                                "Remove"
                                            </button>
                                        </div>
                                    }
                                }
                            />
                        </div>
                    </div>
                })}

                <div class="btn-row u-justify-end">
                    <button
                        type="button"
                        class="btn btn-sm"
                        disabled=move || saving.get()
                        on:click=move |_| {
                            let _ = on_back.try_run(());
                        }
                    >
                        "Cancel"
                    </button>
                    <button type="submit" class="btn btn-primary btn-sm" disabled=is_busy>
                        {move || if saving.get() {
                            "Saving..."
                        } else if is_edit {
                            "Save changes"
                        } else {
                            "Connect mailbox"
                        }}
                    </button>
                </div>
            </form>

            {move || live_source.get().map(|src| {
                let src_test = src.clone();
                let src_sync = src.clone();
                let src_toggle = src.clone();
                let src_delete = src.clone();
                let is_enabled = src.enabled;
                let is_auto = src.sync_mode == SyncModeWire::Auto;
                view! {
                    <div class="u-mt-16 u-pt-14 u-border-t u-flex u-flex-wrap u-gap-8 u-justify-between u-items-center">
                        <div class="btn-row">
                            {is_auto.then(|| view! {
                                <button
                                    type="button"
                                    class="btn btn-sm"
                                    disabled=is_busy
                                    on:click=move |_| {
                                        let _ = on_sync.try_run(src_sync.clone());
                                    }
                                >
                                    {move || if busy.get() == Some(BusyAction::Sync) { "Syncing..." } else { "Sync now" }}
                                </button>
                            })}
                            <button
                                type="button"
                                class="btn btn-sm"
                                disabled=is_busy
                                on:click=move |_| {
                                    let _ = on_test.try_run(src_test.clone());
                                }
                            >
                                {move || if busy.get() == Some(BusyAction::Test) { "Testing..." } else { "Test connection" }}
                            </button>
                            <button
                                type="button"
                                class="btn btn-sm"
                                disabled=is_busy
                                on:click=move |_| {
                                    let _ = on_toggle.try_run(src_toggle.clone());
                                }
                            >
                                {move || if busy.get() == Some(BusyAction::Toggle) {
                                    "Updating..."
                                } else if is_enabled {
                                    "Pause"
                                } else {
                                    "Resume"
                                }}
                            </button>
                        </div>
                        <button
                            type="button"
                            class="btn btn-danger btn-sm"
                            disabled=is_busy
                            on:click=move |_| {
                                let _ = on_delete.try_run(src_delete.clone());
                            }
                        >
                            "Delete connector"
                        </button>
                    </div>
                }
            })}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_source(id: Uuid, kind: SourceKindWire) -> SourceView {
        SourceView {
            id,
            kind: kind.as_str().to_string(),
            name: "Existing".to_string(),
            host: "imap.example.com".to_string(),
            port: 993,
            tls_mode: ImapTlsModeWire::Implicit,
            username: "alice@example.com".to_string(),
            folders: vec!["INBOX".to_string()],
            default_tags: vec!["email".to_string()],
            sender_rules_text: String::new(),
            only_matching_rules: false,
            save_attachments: true,
            max_initial_messages: 50,
            poll_interval_secs: 300,
            sync_mode: SyncModeWire::Manual,
            base_url: (kind == SourceKindWire::Paperless)
                .then(|| "https://paperless.example.com".to_string()),
            include_tags: (kind == SourceKindWire::Paperless).then(Vec::new),
            save_pdf: (kind == SourceKindWire::Paperless).then_some(false),
            enabled: true,
            last_sync_at: None,
            last_success_at: None,
            next_sync_at: None,
            last_sync_count: 0,
            consecutive_errors: 0,
            last_error: None,
        }
    }

    #[test]
    fn csv_presets_rules_and_url_helpers_work_cleanly() {
        assert_eq!(
            parse_csv_list(" Tax, medical, tax ,  ", true),
            vec!["tax".to_string(), "medical".to_string()]
        );
        assert_eq!(
            parse_csv_list("INBOX, Archive, inbox", false),
            vec!["INBOX".to_string(), "Archive".to_string()]
        );

        assert_eq!(
            detect_preset_from_email("alice@gmail.com"),
            Some(ImapPreset::Gmail)
        );
        assert_eq!(
            detect_preset_from_email("bob@fastmail.fm"),
            Some(ImapPreset::Fastmail)
        );
        assert_eq!(
            detect_preset_from_email("lee@icloud.com"),
            Some(ImapPreset::Icloud)
        );
        assert_eq!(detect_preset_from_email("harvey@example.com"), None);

        assert_eq!(
            suggest_name_from_email("harvey@example.com", ImapPreset::Custom),
            "Example Mail"
        );
        assert_eq!(
            detect_preset_from_host("IMAP.FASTMAIL.COM"),
            ImapPreset::Fastmail
        );

        // Round-trip server rule formats including matcher-only and subject-only lines.
        let rules_text = "# comment\n\
            billing@example.com=finance,receipts\n\
            clinic@example.com|Lab=medical\n\
            alerts@example.com\n\
            |Invoice\n\
            bank@example.com|Statement";
        let rows = parse_rules_text_to_rows(rules_text);
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[2].from, "alerts@example.com");
        assert_eq!(rows[2].tags, "");
        assert_eq!(rows[3].from, "");
        assert_eq!(rows[3].subject, "Invoice");
        assert_eq!(
            serialize_rule_rows(&rows),
            "billing@example.com=finance,receipts\n\
             clinic@example.com|Lab=medical\n\
             alerts@example.com\n\
             |Invoice\n\
             bank@example.com|Statement"
        );

        assert_eq!(
            validate_paperless_url("https://paperless.example.com///"),
            Ok("https://paperless.example.com".to_string())
        );
        assert_eq!(
            validate_paperless_url("ftp://paperless.example.com"),
            Err(SourceFormError::InvalidBaseUrlScheme)
        );
        assert_eq!(
            validate_paperless_url("https://user:pass@paperless.example.com"),
            Err(SourceFormError::InvalidBaseUrlHostOrCredentials)
        );
        assert_eq!(
            validate_paperless_url("not a url"),
            Err(SourceFormError::InvalidBaseUrlSyntax)
        );

        assert_eq!(
            noisy_selected_folders("INBOX, Junk Mail, Work, Trash"),
            vec!["Junk Mail".to_string(), "Trash".to_string()]
        );
    }

    #[test]
    fn draft_binding_enforces_target_isolation_and_missing_source_errors() {
        let existing_id = Uuid::from_u128(10);
        let missing_id = Uuid::from_u128(99);
        let sources = vec![sample_source(existing_id, SourceKindWire::Imap)];

        // Creation draft binds to New.
        let create_draft = SourceDraftView {
            kind: Some(SourceKindWire::Paperless),
            ..SourceDraftView::default()
        };
        let bound_new = bind_source_draft(create_draft, &sources);
        assert!(bound_new.is_ok());
        if let Ok(b) = bound_new {
            assert_eq!(b.target, SourceRouteTarget::New);
            assert_eq!(b.kind, SourceKindWire::Paperless);
        }

        // Edit draft for missing source must fail instead of falling back to creation.
        let missing_draft = SourceDraftView {
            source_id: Some(missing_id),
            ..SourceDraftView::default()
        };
        assert_eq!(
            bind_source_draft(missing_draft, &sources),
            Err(SourceFormError::DraftSourceNotFound(missing_id))
        );

        // Edit draft with mismatched connector kind fails closed.
        let mismatch_draft = SourceDraftView {
            source_id: Some(existing_id),
            kind: Some(SourceKindWire::Paperless),
            ..SourceDraftView::default()
        };
        assert_eq!(
            bind_source_draft(mismatch_draft, &sources),
            Err(SourceFormError::DraftKindMismatch {
                expected: SourceKindWire::Paperless,
                actual: SourceKindWire::Imap,
            })
        );
    }

    #[test]
    fn imap_and_paperless_payload_builders_enforce_rules_and_redact_debug() {
        let valid_imap = ImapFormInput {
            is_edit: false,
            connection_changed: false,
            preset: ImapPreset::Gmail,
            name: String::new(),
            host: "imap.gmail.com".to_string(),
            port_raw: "993".to_string(),
            tls_mode: ImapTlsModeWire::Implicit,
            username: "alice@gmail.com".to_string(),
            password: "super-secret-app-password".to_string(),
            folders_csv: String::new(),
            default_tags_csv: "Email, Work".to_string(),
            rules: vec![
                RuleRow {
                    id: 1,
                    from: "bank@example.com".to_string(),
                    subject: "Statement".to_string(),
                    tags: "Finance".to_string(),
                },
                RuleRow {
                    id: 2,
                    from: "alerts@example.com".to_string(),
                    subject: String::new(),
                    tags: String::new(),
                },
            ],
            only_matching_rules: true,
            save_attachments: true,
            max_initial_raw: "50".to_string(),
            poll_interval_raw: "300".to_string(),
            sync_mode: SyncModeWire::Manual,
            enabled: true,
        };
        let imap_dbg = format!("{valid_imap:?}");
        assert!(!imap_dbg.contains("super-secret-app-password"));
        assert!(imap_dbg.contains("[REDACTED]"));

        let payload = build_imap_payload(&valid_imap);
        assert!(payload.is_ok());
        if let Ok(p) = payload {
            assert_eq!(p.name, "Personal Gmail");
            assert_eq!(p.folders, vec!["INBOX".to_string()]);
            assert_eq!(
                p.default_tags,
                vec!["email".to_string(), "work".to_string()]
            );
            assert_eq!(
                p.sender_rules_text,
                "bank@example.com|Statement=finance\nalerts@example.com"
            );
        }

        // Tag-only rule without matcher is rejected.
        let mut tag_only = valid_imap.clone();
        tag_only.rules.push(RuleRow {
            id: 3,
            from: String::new(),
            subject: String::new(),
            tags: "orphan".to_string(),
        });
        assert_eq!(
            build_imap_payload(&tag_only).err(),
            Some(SourceFormError::RuleMissingMatcher)
        );

        let mut missing_pw = valid_imap;
        missing_pw.password = String::new();
        assert_eq!(
            build_imap_payload(&missing_pw).err(),
            Some(SourceFormError::MissingPasswordForCreate)
        );

        // Edit without connection change permits blank password.
        let mut edit_keep_pw = missing_pw;
        edit_keep_pw.is_edit = true;
        assert!(build_imap_payload(&edit_keep_pw).is_ok());

        // Edit WITH connection change requires password.
        let mut edit_host_changed = edit_keep_pw;
        edit_host_changed.connection_changed = true;
        assert_eq!(
            build_imap_payload(&edit_host_changed).err(),
            Some(SourceFormError::MissingPasswordForConnectionChange)
        );

        let valid_pl = PaperlessFormInput {
            is_edit: false,
            existing_base_url: None,
            name: "Home Paperless".to_string(),
            base_url: "https://paperless.example.com/".to_string(),
            api_token: "super-secret-pl-token".to_string(),
            default_tags_csv: "Paperless".to_string(),
            include_tags_csv: "Tax, Medical".to_string(),
            save_pdf: true,
            enabled: true,
        };
        let pl_dbg = format!("{valid_pl:?}");
        assert!(!pl_dbg.contains("super-secret-pl-token"));
        assert!(pl_dbg.contains("[REDACTED]"));

        let pl = build_paperless_payload(&valid_pl);
        assert!(pl.is_ok());
        if let Ok(p) = pl {
            assert_eq!(p.kind.as_deref(), Some("paperless"));
            assert_eq!(p.base_url, "https://paperless.example.com");
            assert_eq!(
                p.include_tags,
                vec!["tax".to_string(), "medical".to_string()]
            );
            assert!(p.save_pdf);
        }

        // Paperless edit with URL change requires re-entering API token.
        let pl_url_changed = PaperlessFormInput {
            is_edit: true,
            existing_base_url: Some("https://old.example.com".to_string()),
            api_token: String::new(),
            ..valid_pl
        };
        assert_eq!(
            build_paperless_payload(&pl_url_changed).err(),
            Some(SourceFormError::MissingApiTokenForUrlChange)
        );
    }
}
