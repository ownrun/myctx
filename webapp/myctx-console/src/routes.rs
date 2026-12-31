use myctx_console_api::auth::ConsoleFlashError;
use myctx_types::{
    AgentId, ArchivedFilter, CircleName, ConnectedAccountPrefix, ConnectedAccountUuid,
    DocumentSortOrder, FileKind, LinkRelation, LinkRelationError, OidcProviderId, OriginFilter,
    QuestionUuid, RecordKind, RecordPrefix, RecordUuid, SpaceName, Tag,
};
use strum::{AsRefStr, EnumString, IntoStaticStr, VariantArray};
use url::{Url, form_urlencoded};

use crate::api::ApiClientError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CircleRouteTarget {
    New,
    Detail(CircleName),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectedAccountRouteTarget {
    New,
    Edit(ConnectedAccountUuid),
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, AsRefStr, IntoStaticStr, EnumString, VariantArray,
)]
#[strum(serialize_all = "lowercase", ascii_case_insensitive)]
pub enum FeedStatusFilter {
    #[default]
    New,
    Imported,
    Dismissed,
    All,
}

impl FeedStatusFilter {
    pub const fn label(self) -> &'static str {
        match self {
            Self::New => "New",
            Self::Imported => "Imported",
            Self::Dismissed => "Skipped",
            Self::All => "All",
        }
    }

    pub fn query_value(self) -> Option<&'static str> {
        match self {
            Self::New => None,
            other => Some(other.into()),
        }
    }

    pub fn from_query(raw: Option<&str>) -> Self {
        raw.and_then(|s| s.trim().parse().ok()).unwrap_or_default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsTab {
    Account,
    ConnectedAccounts,
    Agents,
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, AsRefStr, IntoStaticStr, EnumString, VariantArray,
)]
#[strum(serialize_all = "lowercase", ascii_case_insensitive)]
pub enum AuditFilter {
    #[default]
    All,
    #[strum(serialize = "sessions", serialize = "session", serialize = "auth")]
    Sessions,
    #[strum(serialize = "identities", serialize = "identity")]
    Identities,
}

impl AuditFilter {
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Sessions => "Sessions",
            Self::Identities => "Identities",
        }
    }

    pub fn query_value(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::Sessions => Some("sessions"),
            Self::Identities => Some("identities"),
        }
    }

    pub fn from_query(raw: Option<&str>) -> Self {
        raw.and_then(|s| s.trim().parse().ok()).unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsRoute {
    pub tab: SettingsTab,
    pub connected_account: Option<ConnectedAccountRouteTarget>,
    pub agent: Option<AgentId>,
    /// All approvals of the agent instead of its page.
    pub approvals: bool,
    pub audit_filter: AuditFilter,
}

impl SettingsRoute {
    pub fn account() -> Self {
        Self::account_with_audit(AuditFilter::All)
    }

    pub fn account_with_audit(audit_filter: AuditFilter) -> Self {
        Self {
            tab: SettingsTab::Account,
            connected_account: None,
            agent: None,
            approvals: false,
            audit_filter,
        }
    }

    pub fn connected_accounts(connected_account: Option<ConnectedAccountRouteTarget>) -> Self {
        Self {
            tab: SettingsTab::ConnectedAccounts,
            connected_account,
            agent: None,
            approvals: false,
            audit_filter: AuditFilter::All,
        }
    }

    pub fn agents(agent: Option<AgentId>) -> Self {
        Self {
            tab: SettingsTab::Agents,
            connected_account: None,
            agent,
            approvals: false,
            audit_filter: AuditFilter::All,
        }
    }

    pub fn agent_approvals(agent: AgentId) -> Self {
        Self {
            approvals: true,
            ..Self::agents(Some(agent))
        }
    }
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, AsRefStr, IntoStaticStr, EnumString, VariantArray,
)]
#[strum(serialize_all = "snake_case", ascii_case_insensitive)]
pub enum LinkRelationPreset {
    #[default]
    RelatedTo,
    PartOf,
    EvidenceFor,
    Supersedes,
}

impl LinkRelationPreset {
    pub const FEED_ORDER: &'static [Self] = &[
        Self::EvidenceFor,
        Self::PartOf,
        Self::RelatedTo,
        Self::Supersedes,
    ];

    pub fn as_str(self) -> &'static str {
        self.into()
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::RelatedTo => "related to",
            Self::PartOf => "part of",
            Self::EvidenceFor => "evidence for",
            Self::Supersedes => "supersedes",
        }
    }

    pub const fn title_label(self) -> &'static str {
        match self {
            Self::RelatedTo => "Related to",
            Self::PartOf => "Part of",
            Self::EvidenceFor => "Evidence for",
            Self::Supersedes => "Supersedes",
        }
    }

    pub const fn hint(self) -> &'static str {
        match self {
            Self::RelatedTo => "General link",
            Self::PartOf => "Belongs to a parent",
            Self::EvidenceFor => "Supports a claim or filing",
            Self::Supersedes => "Replaces an older document",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        raw.trim().parse().ok()
    }

    pub fn to_link_relation(self) -> Result<LinkRelation, LinkRelationError> {
        LinkRelation::try_new(self.as_str())
    }
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, AsRefStr, IntoStaticStr, EnumString, VariantArray,
)]
#[strum(serialize_all = "lowercase")]
pub enum ThemeMode {
    #[default]
    System,
    Light,
    Dark,
}

impl ThemeMode {
    pub fn as_str(self) -> &'static str {
        self.into()
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Light => "Light",
            Self::Dark => "Dark",
        }
    }

    pub fn from_str_lossy(raw: &str) -> Self {
        raw.parse().unwrap_or_default()
    }
}

/// What the list of documents and files shows, as in the address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListFilter {
    pub kind: Option<RecordKind>,
    /// Only with `RecordKind::File`.
    pub file_type: Option<FileKind>,
    /// Files on no document that the person can see. Only with `RecordKind::File`.
    pub unattached: bool,
    pub sensitive: bool,
    pub space: Option<SpaceName>,
    pub prefix: Option<RecordPrefix>,
    pub query: Option<String>,
    pub tags: Vec<String>,
    /// Finds only documents, so not with `RecordKind::File`.
    pub origin: Option<OriginFilter>,
    pub connected_account_prefix: Option<ConnectedAccountPrefix>,
    pub sort: Option<DocumentSortOrder>,
    pub expiring: bool,
    pub archived: ArchivedFilter,
}

impl ListFilter {
    /// The same list of another kind, without the filters that find nothing there.
    pub fn with_kind(self, kind: Option<RecordKind>) -> Self {
        let files = kind == Some(RecordKind::File);
        Self {
            kind,
            file_type: self.file_type.filter(|_| files),
            unattached: self.unattached && files,
            origin: self.origin.filter(|_| !files),
            ..self
        }
    }

    /// The same list in another space, which has other prefixes.
    pub fn with_space(self, space: Option<SpaceName>) -> Self {
        Self {
            space,
            prefix: None,
            ..self
        }
    }
}

/// What the page of a document or file shows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DocPanel {
    #[default]
    Reader,
    History,
    /// The files on a document, or the documents that a file is on.
    Files,
    /// Only for a document.
    Relations,
    Access,
}

impl DocPanel {
    pub fn from_view_query(raw: Option<&str>, kind: RecordKind) -> Self {
        let raw = raw.map(|s| s.trim().to_ascii_lowercase());
        match (raw.as_deref(), kind) {
            (Some("history"), _) => Self::History,
            (Some("links" | "relations"), RecordKind::Document) => Self::Relations,
            (Some("files"), RecordKind::Document) | (Some("documents"), RecordKind::File) => {
                Self::Files
            }
            (Some("access"), _) => Self::Access,
            _ => Self::Reader,
        }
    }

    pub const fn as_view_query(self, kind: RecordKind) -> Option<&'static str> {
        match (self, kind) {
            (Self::Reader, _) => None,
            (Self::History, _) => Some("history"),
            (Self::Relations, _) => Some("links"),
            (Self::Files, RecordKind::Document) => Some("files"),
            (Self::Files, RecordKind::File) => Some("documents"),
            (Self::Access, _) => Some("access"),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum HistoryMode {
    #[default]
    Diff,
    Snapshot,
}

impl HistoryMode {
    pub fn from_query(raw: Option<&str>) -> Self {
        if raw.is_some_and(|s| s.trim().eq_ignore_ascii_case("snapshot")) {
            Self::Snapshot
        } else {
            Self::Diff
        }
    }

    pub const fn as_query(self) -> Option<&'static str> {
        match self {
            Self::Diff => None,
            Self::Snapshot => Some("snapshot"),
        }
    }
}

/// Strongly typed SPA route synchronized with `window.location.search`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsoleRoute {
    Records(ListFilter),
    /// The page of one document or file.
    Record {
        id: RecordUuid,
        kind: RecordKind,
        view: DocPanel,
        hmode: HistoryMode,
        version: Option<i32>,
        compare_from: Option<i32>,
    },
    Trash,
    /// What others share with me, or what one person or circle can see.
    Shared {
        with: Option<SpaceName>,
    },
    /// What the assistants of the person changed.
    Actions {
        assistant: Option<AgentId>,
        access_only: bool,
    },
    /// The question of an agent. The server redirects `/a/{id}` here.
    Question {
        id: QuestionUuid,
    },
    Feed {
        connected_account: Option<ConnectedAccountUuid>,
        status: FeedStatusFilter,
        query: Option<String>,
        link: Option<RecordUuid>,
    },
    Circles {
        circle: Option<CircleRouteTarget>,
    },
    Settings(SettingsRoute),
}

const MAX_HISTORY_VERSION: i32 = 100_000;
/// The address holds no more words, so nobody can type more.
pub const MAX_QUERY_LEN: usize = 200;
const MAX_RETURN_TO_LEN: usize = 1024;

fn is_on(raw: &str) -> bool {
    let raw = raw.trim();
    raw == "1" || raw.eq_ignore_ascii_case("true")
}

fn normalize_connected_account_prefix(raw: Option<&str>) -> Option<ConnectedAccountPrefix> {
    ConnectedAccountPrefix::try_new(raw?).ok()
}

impl ConsoleRoute {
    pub fn all_records() -> Self {
        Self::Records(ListFilter::default())
    }

    pub fn records_in(space: Option<SpaceName>, prefix: Option<RecordPrefix>) -> Self {
        Self::Records(ListFilter {
            space,
            prefix,
            ..ListFilter::default()
        })
    }

    pub const fn document(id: RecordUuid) -> Self {
        Self::record(id, RecordKind::Document)
    }

    pub const fn file(id: RecordUuid) -> Self {
        Self::record(id, RecordKind::File)
    }

    pub const fn record(id: RecordUuid, kind: RecordKind) -> Self {
        Self::record_view(id, kind, DocPanel::Reader)
    }

    pub const fn record_view(id: RecordUuid, kind: RecordKind, view: DocPanel) -> Self {
        Self::Record {
            id,
            kind,
            view,
            hmode: HistoryMode::Diff,
            version: None,
            compare_from: None,
        }
    }

    pub fn to_href(&self) -> String {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        match self {
            Self::Records(ListFilter {
                kind,
                file_type,
                unattached,
                sensitive,
                space,
                prefix,
                query,
                tags,
                origin,
                connected_account_prefix,
                sort,
                expiring,
                archived,
            }) => {
                if let Some(kind) = kind {
                    ser.append_pair("kind", kind.as_str());
                }
                if let Some(file_type) = file_type {
                    ser.append_pair("type", file_type.as_str());
                }
                if *unattached {
                    ser.append_pair("attached", "0");
                }
                if *sensitive {
                    ser.append_pair("sensitive", "1");
                }
                if let Some(sp) = space {
                    ser.append_pair("space", sp.as_str());
                }
                if let Some(prefix) = prefix {
                    ser.append_pair("prefix", prefix.as_str());
                }
                let trimmed_q = query.as_deref().map(str::trim).filter(|q| !q.is_empty());
                if let Some(q) = trimmed_q {
                    let capped: String = q.chars().take(MAX_QUERY_LEN).collect();
                    ser.append_pair("q", &capped);
                }
                let clean_tags: Vec<&str> = tags
                    .iter()
                    .map(|t| t.trim())
                    .filter(|t| !t.is_empty())
                    .take(Tag::MAX_PER_DOCUMENT)
                    .collect();
                if clean_tags.len() == 1 {
                    ser.append_pair("tag", clean_tags[0]);
                } else if clean_tags.len() > 1 {
                    // A tag can have a comma.
                    ser.append_pair("tags", &clean_tags.join("\n"));
                }
                if let Some(orig) = origin {
                    ser.append_pair("origin", orig.as_str());
                }
                if let Some(src) = connected_account_prefix {
                    ser.append_pair("src", src.as_str());
                }
                if let Some(s) = sort {
                    ser.append_pair("sort", s.as_str());
                }
                if *expiring && trimmed_q.is_none() {
                    ser.append_pair("expiring", "1");
                } else if *archived != ArchivedFilter::Exclude {
                    ser.append_pair("archived", archived.as_str());
                }
            }
            Self::Record {
                id,
                kind,
                view,
                hmode,
                version,
                compare_from,
            } => {
                ser.append_pair(kind.as_str(), &id.to_string());
                if let Some(v) = view.as_view_query(*kind) {
                    ser.append_pair("view", v);
                    if *view == DocPanel::History {
                        if let Some(hm) = hmode.as_query() {
                            ser.append_pair("hmode", hm);
                        }
                        if let Some(ver) = version.filter(|n| (1..=MAX_HISTORY_VERSION).contains(n))
                        {
                            ser.append_pair("v", &ver.to_string());
                        }
                        if *hmode != HistoryMode::Snapshot
                            && let Some(cmp) =
                                compare_from.filter(|n| (1..=MAX_HISTORY_VERSION).contains(n))
                        {
                            ser.append_pair("cmp", &cmp.to_string());
                        }
                    }
                }
            }
            Self::Trash => {
                ser.append_pair("tab", "trash");
            }
            Self::Shared { with } => {
                ser.append_pair("tab", "shared");
                if let Some(with) = with {
                    ser.append_pair("with", with.as_str());
                }
            }
            Self::Actions {
                assistant,
                access_only,
            } => {
                ser.append_pair("tab", "actions");
                if let Some(assistant) = assistant {
                    ser.append_pair("agent", assistant.as_str());
                }
                if *access_only {
                    ser.append_pair("show", "access");
                }
            }
            Self::Question { id } => {
                ser.append_pair("question", &id.to_string());
            }
            Self::Feed {
                connected_account,
                status,
                query,
                link,
            } => {
                ser.append_pair("tab", "feed");
                if let Some(src_id) = connected_account {
                    ser.append_pair("connected_account", &src_id.to_string());
                }
                if let Some(st) = status.query_value() {
                    ser.append_pair("status", st);
                }
                if let Some(q) = query.as_deref().map(str::trim).filter(|q| !q.is_empty()) {
                    ser.append_pair("q", q);
                }
                if let Some(link_id) = link {
                    ser.append_pair("link", &link_id.to_string());
                }
            }
            Self::Circles { circle } => {
                ser.append_pair("tab", "circles");
                match circle {
                    Some(CircleRouteTarget::New) => {
                        ser.append_pair("action", "new");
                    }
                    Some(CircleRouteTarget::Detail(name)) => {
                        ser.append_pair("circle", name.as_str());
                    }
                    None => {}
                }
            }
            Self::Settings(settings) => match settings.tab {
                SettingsTab::Account => {
                    ser.append_pair("tab", "auth");
                    if let Some(audit) = settings.audit_filter.query_value() {
                        ser.append_pair("audit", audit);
                    }
                }
                SettingsTab::ConnectedAccounts => {
                    ser.append_pair("tab", "connected-accounts");
                    match settings.connected_account {
                        Some(ConnectedAccountRouteTarget::New) => {
                            ser.append_pair("connected_account", "new");
                        }
                        Some(ConnectedAccountRouteTarget::Edit(id)) => {
                            ser.append_pair("connected_account", &id.to_string());
                        }
                        None => {}
                    }
                }
                SettingsTab::Agents => {
                    ser.append_pair("tab", "agents");
                    if let Some(agent) = &settings.agent {
                        ser.append_pair("agent", agent.as_str());
                        if settings.approvals {
                            ser.append_pair("view", "approvals");
                        }
                    }
                }
            },
        }
        let encoded = ser.finish();
        if encoded.is_empty() {
            "/".to_string()
        } else {
            format!("/?{encoded}")
        }
    }

    pub fn from_search(search: &str) -> Self {
        Self::from_search_and_hash(search, "")
    }

    pub fn from_search_and_hash(search: &str, hash: &str) -> Self {
        let raw = search.strip_prefix('?').unwrap_or(search);
        let mut tab: Option<String> = None;
        let mut document: Option<String> = None;
        let mut file: Option<String> = None;
        let mut question: Option<String> = None;
        let mut with: Option<String> = None;
        let mut prefix: Option<String> = None;
        let mut legacy_item: Option<String> = None;
        let mut space: Option<String> = None;
        let mut query: Option<String> = None;
        let mut kind: Option<String> = None;
        let mut file_type: Option<String> = None;
        let mut unattached = false;
        let mut sensitive = false;
        let mut show: Option<String> = None;
        let mut circle: Option<String> = None;
        let mut action: Option<String> = None;
        let mut agent: Option<String> = None;
        let mut selected: Option<String> = None;
        let mut view: Option<String> = None;
        let mut approval: Option<String> = None;
        let mut audit: Option<String> = None;
        let mut connected_account: Option<String> = None;
        let mut status: Option<String> = None;
        let mut link: Option<String> = None;
        let mut tag: Option<String> = None;
        let mut tag_list: Option<String> = None;
        let mut origin: Option<String> = None;
        let mut src_prefix: Option<String> = None;
        let mut sort: Option<String> = None;
        let mut hmode: Option<String> = None;
        let mut ver_param: Option<String> = None;
        let mut cmp_param: Option<String> = None;
        let mut expiring = false;
        let mut archived = ArchivedFilter::Exclude;

        form_urlencoded::parse(raw.as_bytes()).for_each(|(k, v)| match k.as_ref() {
            "tab" => tab = Some(v.into_owned()),
            "document" => document = Some(v.into_owned()),
            "file" => file = Some(v.into_owned()),
            "question" => question = Some(v.into_owned()),
            "with" => with = Some(v.into_owned()),
            "prefix" => prefix = Some(v.into_owned()),
            "item" => legacy_item = Some(v.into_owned()),
            "space" => space = Some(v.into_owned()),
            "q" => query = Some(v.into_owned()),
            "tag" => tag = Some(v.into_owned()),
            "tags" => tag_list = Some(v.into_owned()),
            "origin" => origin = Some(v.into_owned()),
            "src" => src_prefix = Some(v.into_owned()),
            "sort" => sort = Some(v.into_owned()),
            "hmode" => hmode = Some(v.into_owned()),
            "v" => ver_param = Some(v.into_owned()),
            "cmp" => cmp_param = Some(v.into_owned()),
            "expiring" => expiring = is_on(&v),
            "sensitive" => sensitive = is_on(&v),
            "attached" => unattached = v.trim() == "0",
            // Older links had `1`.
            "archived" if is_on(&v) => archived = ArchivedFilter::Include,
            "archived" => archived = v.trim().parse().unwrap_or_default(),
            "type" => file_type = Some(v.into_owned()),
            "kind" => kind = Some(v.into_owned()),
            "show" => show = Some(v.into_owned()),
            "circle" => circle = Some(v.into_owned()),
            "action" => action = Some(v.into_owned()),
            "agent" => agent = Some(v.into_owned()),
            "selected" => selected = Some(v.into_owned()),
            "view" => view = Some(v.into_owned()),
            "approval" => approval = Some(v.into_owned()),
            "audit" => audit = Some(v.into_owned()),
            // Older links say plugin or source.
            "connected_account" | "plugin" | "source" => connected_account = Some(v.into_owned()),
            "status" => status = Some(v.into_owned()),
            "link" => link = Some(v.into_owned()),
            _ => {}
        });

        let parse_id = |raw: Option<String>| raw.and_then(|s| RecordUuid::parse(s.trim()).ok());
        let record = parse_id(document.or(legacy_item))
            .map(|id| (id, RecordKind::Document))
            .or_else(|| parse_id(file).map(|id| (id, RecordKind::File)));
        if let Some((id, kind)) = record {
            let doc_view = DocPanel::from_view_query(view.as_deref(), kind);
            let is_hist = doc_view == DocPanel::History;
            let norm_hmode = if is_hist {
                HistoryMode::from_query(hmode.as_deref())
            } else {
                HistoryMode::Diff
            };
            let is_snapshot = norm_hmode == HistoryMode::Snapshot;
            return Self::Record {
                id,
                kind,
                view: doc_view,
                hmode: norm_hmode,
                version: if is_hist {
                    ver_param
                        .as_deref()
                        .and_then(|s| s.trim().parse::<i32>().ok())
                        .filter(|n| (1..=MAX_HISTORY_VERSION).contains(n))
                } else {
                    None
                },
                compare_from: if is_hist && !is_snapshot {
                    cmp_param
                        .as_deref()
                        .and_then(|s| s.trim().parse::<i32>().ok())
                        .filter(|n| (1..=MAX_HISTORY_VERSION).contains(n))
                } else {
                    None
                },
            };
        }

        // Older links to a question had it in the hash or as an approval.
        if let Some(id) = question
            .as_deref()
            .or_else(|| hash.trim().strip_prefix("#approval-"))
            .or(approval.as_deref())
            .and_then(|s| QuestionUuid::parse(s.trim()).ok())
        {
            return Self::Question { id };
        }

        let validated_prefix = prefix
            .and_then(|s| RecordPrefix::try_new(s).ok())
            .filter(|p| !p.as_str().is_empty());
        let validated_space = space.and_then(|s| SpaceName::try_new(s).ok());
        let cleaned_query = query
            .map(|q| q.trim().chars().take(MAX_QUERY_LEN).collect::<String>())
            .filter(|q| !q.is_empty());

        let norm_tab = tab.as_deref().map(|t| t.trim().to_ascii_lowercase());
        match norm_tab.as_deref() {
            Some("trash") => Self::Trash,
            Some("shared") => Self::Shared {
                with: with.and_then(|s| SpaceName::try_new(s.trim()).ok()),
            },
            Some("actions") => Self::Actions {
                assistant: agent.and_then(|raw| AgentId::try_new(raw.trim()).ok()),
                access_only: show.as_deref() == Some("access"),
            },
            Some("feed") => Self::Feed {
                connected_account: connected_account
                    .and_then(|s| ConnectedAccountUuid::parse(s.trim()).ok()),
                status: FeedStatusFilter::from_query(status.as_deref()),
                query: cleaned_query,
                link: link.and_then(|s| RecordUuid::parse(s.trim()).ok()),
            },
            Some("connected-accounts" | "plugins" | "sources") => {
                let parsed_connected_account = connected_account.and_then(|raw| {
                    let trimmed = raw.trim();
                    if trimmed.eq_ignore_ascii_case("new") {
                        Some(ConnectedAccountRouteTarget::New)
                    } else {
                        ConnectedAccountUuid::parse(trimmed)
                            .ok()
                            .map(ConnectedAccountRouteTarget::Edit)
                    }
                });
                Self::Settings(SettingsRoute::connected_accounts(parsed_connected_account))
            }
            Some("circles") => {
                let parsed_circle = if action
                    .as_deref()
                    .is_some_and(|a| a.trim().eq_ignore_ascii_case("new"))
                {
                    Some(CircleRouteTarget::New)
                } else {
                    circle.and_then(|raw| {
                        let norm = raw.trim().to_ascii_lowercase();
                        CircleName::try_new(norm)
                            .ok()
                            .map(CircleRouteTarget::Detail)
                    })
                };
                Self::Circles {
                    circle: parsed_circle,
                }
            }
            // Links to the page of secret fields lead to the agents, where approvals are now.
            Some("agents" | "secrets") => {
                let is_agents = norm_tab.as_deref() == Some("agents");
                let agent = agent
                    .or(selected.filter(|_| is_agents))
                    .and_then(|s| AgentId::try_new(s.trim()).ok());
                Self::Settings(SettingsRoute {
                    approvals: agent.is_some() && view.as_deref() == Some("approvals"),
                    ..SettingsRoute::agents(agent)
                })
            }
            Some("auth" | "settings" | "ai" | "activity") => Self::Settings(
                SettingsRoute::account_with_audit(AuditFilter::from_query(audit.as_deref())),
            ),
            None if hash.trim().starts_with("#shared-") => {
                Self::Settings(SettingsRoute::agents(None))
            }
            _ => {
                let mut parsed_tags: Vec<String> = Vec::new();
                if let Some(list) = tag_list {
                    // Older links had commas.
                    let end = if list.contains('\n') { '\n' } else { ',' };
                    list.split(end).for_each(|part| {
                        if parsed_tags.len() < Tag::MAX_PER_DOCUMENT
                            && let Ok(valid) = Tag::try_new(part)
                        {
                            let inner = valid.into_inner();
                            if !parsed_tags.contains(&inner) {
                                parsed_tags.push(inner);
                            }
                        }
                    });
                }
                if let Some(single) = tag
                    && parsed_tags.len() < Tag::MAX_PER_DOCUMENT
                    && let Ok(valid) = Tag::try_new(single)
                {
                    let inner = valid.into_inner();
                    if !parsed_tags.contains(&inner) {
                        parsed_tags.push(inner);
                    }
                }
                let has_query = cleaned_query.is_some();
                // Older links to the list of files.
                let old_files = norm_tab.as_deref() == Some("files");
                if old_files {
                    file_type = kind.take();
                    match show.as_deref() {
                        Some("unattached") => unattached = true,
                        Some("sensitive") => sensitive = true,
                        Some("archived") => archived = ArchivedFilter::Only,
                        _ => {}
                    }
                }
                let file_type = file_type
                    .as_deref()
                    .and_then(FileKind::parse_case_insensitive);
                let expiring = expiring && !has_query;
                let kind = if old_files || file_type.is_some() || unattached {
                    Some(RecordKind::File)
                } else {
                    kind.and_then(|kind| kind.trim().parse().ok())
                };
                let filter = ListFilter {
                    kind,
                    file_type,
                    unattached,
                    sensitive,
                    space: validated_space,
                    prefix: validated_prefix,
                    query: cleaned_query,
                    tags: parsed_tags,
                    origin: origin
                        .as_deref()
                        .and_then(OriginFilter::parse_case_insensitive),
                    connected_account_prefix: normalize_connected_account_prefix(
                        src_prefix.as_deref(),
                    ),
                    sort: sort
                        .as_deref()
                        .and_then(DocumentSortOrder::parse_case_insensitive),
                    expiring,
                    archived: if expiring {
                        ArchivedFilter::Exclude
                    } else {
                        archived
                    },
                };
                Self::Records(filter.with_kind(kind))
            }
        }
    }

    /// Canonicalize an untrusted internal query string (`?...` or raw query) to a safe Console
    /// permalink, returning `None` if it resolves only to `/` (e.g. invalid UUID, unknown params,
    /// or stripped `?draft=` tokens).
    pub fn canonicalize_search(search: &str) -> Option<String> {
        let href = Self::from_search(search).to_href();
        (href != "/").then_some(href)
    }

    /// True when the route belongs to the dedicated Settings sidebar rail (Account, Connected accounts, Circles).
    pub const fn is_settings_rail_route(&self) -> bool {
        matches!(
            self,
            Self::Circles { .. }
                | Self::Settings(SettingsRoute {
                    tab: SettingsTab::Account | SettingsTab::ConnectedAccounts,
                    ..
                })
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashKind {
    Ok,
    Err,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlashMessage {
    pub kind: FlashKind,
    pub text: String,
}

impl FlashMessage {
    pub fn ok(text: impl Into<String>) -> Self {
        Self {
            kind: FlashKind::Ok,
            text: text.into(),
        }
    }

    pub fn err(text: impl Into<String>) -> Self {
        Self {
            kind: FlashKind::Err,
            text: text.into(),
        }
    }
}

/// Map a server-emitted console URL flash error code to fixed console copy.
pub const fn flash_error_message(code: ConsoleFlashError) -> &'static str {
    match code {
        ConsoleFlashError::SignInStartFailed => "Unable to start sign-in. Please retry.",
        ConsoleFlashError::SignInCanceled => "Sign-in was canceled or denied.",
        ConsoleFlashError::SignInFailed => "Upstream sign-in failed.",
        ConsoleFlashError::MissingAuthCode => "Missing upstream authorization code.",
        ConsoleFlashError::ProviderUnreachable => "Failed to contact identity provider.",
        ConsoleFlashError::ProviderConfigError => "Upstream IdP configuration error.",
        ConsoleFlashError::ProviderAuthError => "Upstream IdP client authentication error.",
        ConsoleFlashError::TokenExchangeFailed => "Identity provider rejected authorization code.",
        ConsoleFlashError::MissingIdToken => "Identity provider response missing id_token.",
        ConsoleFlashError::IdTokenInvalid => "Identity token verification failed.",
        ConsoleFlashError::SignInInterrupted => {
            "Sign-in was interrupted by a sign-out. Please sign in again."
        }
        ConsoleFlashError::UserLookupFailed => "Failed to verify user mapping.",
        ConsoleFlashError::SessionCreateFailed => "Failed to create browser session.",
    }
}

/// Extract an initial flash message from a known `?err=<code>` query parameter (e.g. after OIDC
/// redirect). Unknown codes and `?msg=` parameters are silently ignored.
pub fn extract_url_flash(search: &str) -> Option<(FlashKind, String)> {
    let raw = search.strip_prefix('?').unwrap_or(search);
    let (_, value) = form_urlencoded::parse(raw.as_bytes()).find(|(k, _)| k == "err")?;
    let code = ConsoleFlashError::from_code(&value)?;
    Some((FlashKind::Err, flash_error_message(code).to_string()))
}

/// Returns `true` when an API error requires transitioning to sign-in or fresh reauthentication
/// (401 Unauthorized / `eligibility_recheck_required`, or 403 `fresh_auth_required` with a
/// reauthentication URL). Ordinary 403 errors (such as CSRF or permission failures) return `false`.
pub fn is_auth_redirect_error(err: &ApiClientError) -> bool {
    err.requires_auth_redirect()
}

/// Extract a one-time agent connected account setup draft token (`?draft=<tok>`) from `window.location.search`.
/// Intentionally separate from `ConsoleRoute` so untrusted Markdown links canonicalized via
/// `ConsoleRoute::canonicalize_search` never smuggle `?draft=` tokens.
pub fn extract_draft_token(search: &str) -> Option<String> {
    let raw = search.strip_prefix('?').unwrap_or(search);
    form_urlencoded::parse(raw.as_bytes())
        .filter(|(k, _)| k == "draft")
        .map(|(_, v)| v.trim().to_string())
        .find(|token| {
            !token.is_empty() && token.len() <= 256 && !token.chars().any(char::is_control)
        })
}

/// Build a canonical internal `return_to` path, preserving a pending `?draft=` token when present.
pub fn build_return_to(route: &ConsoleRoute, draft_token: Option<&str>) -> String {
    let path = if let Some(tok) = draft_token.map(str::trim).filter(|t| !t.is_empty()) {
        let qs = form_urlencoded::Serializer::new(String::new())
            .append_pair("draft", tok)
            .finish();
        format!("/?{qs}")
    } else {
        route.to_href()
    };
    if path.len() > MAX_RETURN_TO_LEN {
        "/".to_string()
    } else {
        path
    }
}

/// Build `/login?return_to=...` preserving the active route across OIDC sign-in.
#[cfg(test)]
pub fn build_login_href(route: &ConsoleRoute) -> String {
    build_login_href_with_draft(route, None)
}

pub fn build_login_href_with_draft(route: &ConsoleRoute, draft_token: Option<&str>) -> String {
    let return_to = build_return_to(route, draft_token);
    if return_to == "/" {
        return "/login".to_string();
    }
    let encoded = form_urlencoded::Serializer::new(String::new())
        .append_pair("return_to", &return_to)
        .finish();
    format!("/login?{encoded}")
}

/// Build `/login?provider=<id>&return_to=...` for multi-provider OIDC sign-in.
pub fn build_login_href_for_provider(
    provider_id: &OidcProviderId,
    route: &ConsoleRoute,
    draft_token: Option<&str>,
) -> String {
    let return_to = build_return_to(route, draft_token);
    let mut ser = form_urlencoded::Serializer::new(String::new());
    ser.append_pair("provider", provider_id.as_str());
    if return_to != "/" {
        ser.append_pair("return_to", &return_to);
    }
    format!("/login?{}", ser.finish())
}

/// Validate a strict same-origin relative path (no protocol-relative `//`, no backslashes,
/// no control characters, and resolves to the synthetic origin without host/userinfo smuggling).
pub fn is_safe_internal_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || trimmed.contains('\\')
        || trimmed.chars().any(char::is_control)
    {
        return false;
    }
    let Ok(base) = Url::parse("http://localhost") else {
        return false;
    };
    let Ok(parsed) = base.join(trimmed) else {
        return false;
    };
    parsed.scheme() == "http"
        && parsed.host_str() == Some("localhost")
        && parsed.port().is_none()
        && parsed.username().is_empty()
        && parsed.password().is_none()
}

/// Build a safe internal reauthentication href (e.g. `/login?provider=dex&fresh=1&return_to=...`).
/// Rejects external URLs, protocol-relative paths, backslashes, and control characters.
pub fn build_safe_reauth_href(reauth_url: Option<&str>, return_to: &str) -> Option<String> {
    let raw = reauth_url?.trim();
    if !is_safe_internal_path(raw) {
        return None;
    }
    let Ok(base) = Url::parse("http://localhost") else {
        return None;
    };
    let mut parsed = base.join(raw).ok()?;
    let has_return_to = parsed.query_pairs().any(|(k, _)| k == "return_to");
    if !has_return_to && is_safe_internal_path(return_to) {
        parsed
            .query_pairs_mut()
            .append_pair("return_to", return_to.trim());
    }
    let mut out = parsed.path().to_string();
    if let Some(q) = parsed.query()
        && !q.is_empty()
    {
        out.push('?');
        out.push_str(q);
    }
    Some(out)
}

/// Validate a same-origin relative path or safe external HTTPS/loopback HTTP navigation URL
/// (used for OIDC provider link / RP-initiated logout redirects).
pub fn is_safe_external_nav_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return false;
    }
    if trimmed.starts_with('/') {
        return is_safe_internal_path(trimmed);
    }
    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    match parsed.scheme() {
        "https" => parsed.host_str().is_some(),
        "http" => parsed.host_str().is_some_and(is_loopback_host),
        _ => false,
    }
}

fn is_loopback_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" || lower == "[::1]" {
        return true;
    }
    let parts: Vec<&str> = lower.split('.').collect();
    parts.len() == 4 && parts[0] == "127" && parts.iter().all(|octet| octet.parse::<u8>().is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    const AGENT_DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn route_roundtrips_lists_circles_and_settings() -> anyhow::Result<()> {
        let family = SpaceName::try_new("family")?;
        let doc_id = RecordUuid::now_v7();
        let connected_account_id = ConnectedAccountUuid::now_v7();
        let cases = [
            ConsoleRoute::all_records(),
            ConsoleRoute::Records(ListFilter {
                space: Some(family.clone()),
                query: Some("boiler".to_string()),
                tags: vec!["home".to_string(), "heating, water".to_string()],
                origin: Some(OriginFilter::Note),
                connected_account_prefix: Some(ConnectedAccountPrefix::try_new("0194f0a01111")?),
                sort: Some(DocumentSortOrder::Version),
                ..ListFilter::default()
            }),
            ConsoleRoute::Records(ListFilter {
                expiring: true,
                ..ListFilter::default()
            }),
            ConsoleRoute::Records(ListFilter {
                kind: Some(RecordKind::Document),
                archived: ArchivedFilter::Include,
                ..ListFilter::default()
            }),
            ConsoleRoute::Records(ListFilter {
                kind: Some(RecordKind::File),
                file_type: Some(FileKind::Pdf),
                unattached: true,
                sensitive: true,
                space: Some(family),
                query: Some("vaccine".to_string()),
                archived: ArchivedFilter::Only,
                ..ListFilter::default()
            }),
            // Valid 40-char multibyte Unicode tag (> 64 UTF-8 bytes) round-trips cleanly.
            ConsoleRoute::Records(ListFilter {
                tags: vec!["\u{00e9}".repeat(40)],
                ..ListFilter::default()
            }),
            ConsoleRoute::document(doc_id),
            ConsoleRoute::Record {
                id: doc_id,
                kind: RecordKind::File,
                view: DocPanel::History,
                hmode: HistoryMode::Snapshot,
                version: Some(3),
                compare_from: None,
            },
            ConsoleRoute::Record {
                id: doc_id,
                kind: RecordKind::Document,
                view: DocPanel::History,
                hmode: HistoryMode::Diff,
                version: Some(3),
                compare_from: Some(1),
            },
            ConsoleRoute::Feed {
                connected_account: None,
                status: FeedStatusFilter::New,
                query: None,
                link: None,
            },
            ConsoleRoute::Feed {
                connected_account: Some(connected_account_id),
                status: FeedStatusFilter::All,
                query: Some("invoice".to_string()),
                link: Some(doc_id),
            },
            ConsoleRoute::Circles { circle: None },
            ConsoleRoute::Circles {
                circle: Some(CircleRouteTarget::New),
            },
            ConsoleRoute::Circles {
                circle: Some(CircleRouteTarget::Detail(CircleName::try_new("new")?)),
            },
            ConsoleRoute::Circles {
                circle: Some(CircleRouteTarget::Detail(CircleName::try_new(
                    "family-home",
                )?)),
            },
            ConsoleRoute::Settings(SettingsRoute::account()),
            ConsoleRoute::Settings(SettingsRoute::account_with_audit(AuditFilter::Sessions)),
            ConsoleRoute::Settings(SettingsRoute::connected_accounts(None)),
            ConsoleRoute::Settings(SettingsRoute::connected_accounts(Some(
                ConnectedAccountRouteTarget::New,
            ))),
            ConsoleRoute::Settings(SettingsRoute::connected_accounts(Some(
                ConnectedAccountRouteTarget::Edit(connected_account_id),
            ))),
            ConsoleRoute::Settings(SettingsRoute::agents(Some(AgentId::try_new(AGENT_DIGEST)?))),
            ConsoleRoute::Settings(SettingsRoute::agent_approvals(AgentId::try_new(
                AGENT_DIGEST,
            )?)),
            ConsoleRoute::file(doc_id),
            ConsoleRoute::record_view(doc_id, RecordKind::File, DocPanel::Files),
            ConsoleRoute::record_view(doc_id, RecordKind::Document, DocPanel::Files),
            ConsoleRoute::Trash,
            ConsoleRoute::Shared { with: None },
            ConsoleRoute::Shared {
                with: Some(SpaceName::try_new("lee")?),
            },
            ConsoleRoute::Actions {
                assistant: None,
                access_only: false,
            },
            ConsoleRoute::Actions {
                assistant: Some(AgentId::try_new(AGENT_DIGEST)?),
                access_only: true,
            },
            ConsoleRoute::Question {
                id: QuestionUuid::now_v7(),
            },
        ];
        cases.into_iter().for_each(|route| {
            let href = route.to_href();
            let search = href.split_once('?').map_or("", |(_, s)| s);
            assert_eq!(ConsoleRoute::from_search(search), route);
        });
        Ok(())
    }

    #[test]
    fn route_matches_canonical_and_legacy_permalinks() -> anyhow::Result<()> {
        let agent = AgentId::try_new(AGENT_DIGEST)?;
        assert_eq!(
            ConsoleRoute::Settings(SettingsRoute::agent_approvals(agent)).to_href(),
            format!("/?tab=agents&agent={AGENT_DIGEST}&view=approvals")
        );
        // The list of approvals belongs to one agent.
        assert_eq!(
            ConsoleRoute::from_search("?tab=agents&view=approvals"),
            ConsoleRoute::Settings(SettingsRoute::agents(None))
        );
        let file = RecordUuid::now_v7();
        ["files", "links"].into_iter().for_each(|view| {
            assert_eq!(
                ConsoleRoute::from_search(&format!("?file={file}&view={view}")),
                ConsoleRoute::file(file)
            );
        });
        assert_eq!(
            ConsoleRoute::from_search(&format!("?document={file}&view=documents")),
            ConsoleRoute::document(file)
        );
        // Agents that are not a digest are rejected.
        assert_eq!(
            ConsoleRoute::from_search("?tab=agents&agent=not-a-digest"),
            ConsoleRoute::Settings(SettingsRoute::agents(None))
        );
        assert_eq!(
            ConsoleRoute::from_search("?tab=auth&audit=identity"),
            ConsoleRoute::Settings(SettingsRoute::account_with_audit(AuditFilter::Identities))
        );
        // Draft tokens are extracted explicitly and never leaked through canonicalize_search.
        assert_eq!(
            extract_draft_token("?draft=abc123_tok"),
            Some("abc123_tok".to_string())
        );
        assert_eq!(ConsoleRoute::canonicalize_search("?draft=abc123_tok"), None);
        assert_eq!(
            build_login_href_with_draft(&ConsoleRoute::all_records(), Some("tok123")),
            "/login?return_to=%2F%3Fdraft%3Dtok123"
        );
        // Reauthentication preserves the pending draft token in `return_to`.
        let draft_return_to = build_return_to(&ConsoleRoute::all_records(), Some("tok123"));
        assert_eq!(
            build_safe_reauth_href(Some("/login?provider=dex&fresh=1"), &draft_return_to),
            Some("/login?provider=dex&fresh=1&return_to=%2F%3Fdraft%3Dtok123".to_string())
        );
        Ok(())
    }

    /// `console_pages` of `orient` and `log_url` of `get_record`.
    #[test]
    fn addresses_from_assistants_open_their_page() {
        let id = RecordUuid::now_v7();
        [
            ("?tab=trash".into(), ConsoleRoute::Trash),
            (
                "?tab=connected-accounts".into(),
                ConsoleRoute::Settings(SettingsRoute::connected_accounts(None)),
            ),
            (
                "?tab=agents".into(),
                ConsoleRoute::Settings(SettingsRoute::agents(None)),
            ),
            (
                "?tab=auth".into(),
                ConsoleRoute::Settings(SettingsRoute::account()),
            ),
            (
                "?tab=actions".into(),
                ConsoleRoute::Actions {
                    assistant: None,
                    access_only: false,
                },
            ),
            (
                format!("?document={id}&view=access"),
                ConsoleRoute::record_view(id, RecordKind::Document, DocPanel::Access),
            ),
            (
                format!("?file={id}&view=access"),
                ConsoleRoute::record_view(id, RecordKind::File, DocPanel::Access),
            ),
        ]
        .into_iter()
        .for_each(|(search, page)| assert_eq!(ConsoleRoute::from_search(&search), page));
    }

    #[test]
    fn links_to_removed_pages_lead_to_the_page_that_replaced_them() -> anyhow::Result<()> {
        let agents = ConsoleRoute::Settings(SettingsRoute::agents(None));
        assert_eq!(ConsoleRoute::from_search("?tab=secrets"), agents);
        assert_eq!(
            ConsoleRoute::from_search(&format!("?tab=secrets&field={AGENT_DIGEST}")),
            agents
        );
        assert_eq!(
            ConsoleRoute::from_search(&format!("?tab=secrets&agent={AGENT_DIGEST}")),
            ConsoleRoute::Settings(SettingsRoute::agents(Some(AgentId::try_new(AGENT_DIGEST)?)))
        );

        let mailbox = ConnectedAccountUuid::now_v7();
        ["connected_account", "plugin", "source"]
            .into_iter()
            .for_each(|name| {
                assert_eq!(
                    ConsoleRoute::from_search(&format!("?tab=feed&{name}={mailbox}")).to_href(),
                    format!("/?tab=feed&connected_account={mailbox}")
                );
            });

        let id = QuestionUuid::now_v7();
        [
            "?tab=connected-accounts&connected_account=new",
            "?tab=plugins&plugin=new",
            "?tab=sources&source=new",
        ]
        .into_iter()
        .for_each(|search| {
            assert_eq!(
                ConsoleRoute::from_search(search),
                ConsoleRoute::Settings(SettingsRoute::connected_accounts(Some(
                    ConnectedAccountRouteTarget::New
                )))
            );
        });
        ["", "?tab=secrets", "?tab=auth"]
            .into_iter()
            .for_each(|search| {
                assert_eq!(
                    ConsoleRoute::from_search_and_hash(search, &format!("#approval-{id}")),
                    ConsoleRoute::Question { id }
                );
            });
        assert_eq!(
            ConsoleRoute::from_search(&format!("?tab=secrets&approval={id}")),
            ConsoleRoute::Question { id }
        );
        assert_eq!(
            ConsoleRoute::from_search_and_hash("?tab=secrets", &format!("#shared-{id}")),
            agents
        );
        assert_eq!(
            ConsoleRoute::from_search_and_hash("", &format!("#shared-{id}")),
            agents
        );

        let doc_id = RecordUuid::now_v7();
        assert_eq!(
            ConsoleRoute::from_search(&format!("?document={doc_id}&view=secret")).to_href(),
            format!("/?document={doc_id}")
        );
        Ok(())
    }

    #[test]
    fn route_reads_legacy_item_bookmark_and_gives_document_precedence() {
        let legacy = RecordUuid::now_v7();
        let current = RecordUuid::now_v7();
        assert_eq!(
            ConsoleRoute::from_search(&format!("?item={legacy}")),
            ConsoleRoute::document(legacy)
        );
        assert_eq!(
            ConsoleRoute::from_search(&format!("?item={legacy}&document={current}")),
            ConsoleRoute::document(current)
        );
    }

    #[test]
    fn route_ignores_invalid_space_and_unknown_filters() {
        assert_eq!(
            ConsoleRoute::from_search("?space=INVALID SPACE!&tab=files&kind=exe"),
            ConsoleRoute::Records(ListFilter {
                kind: Some(RecordKind::File),
                ..ListFilter::default()
            })
        );
        assert_eq!(
            ConsoleRoute::from_search("?tab=circles&circle=BAD!"),
            ConsoleRoute::Circles { circle: None }
        );
        // Conflicting `expiring=1&archived=1` deep links normalize to only `expiring`.
        assert_eq!(
            ConsoleRoute::from_search("?expiring=1&archived=1").to_href(),
            "/?expiring=1"
        );
        // A filter that finds only files does not go with documents, and the other way around.
        [
            ("?kind=document&type=pdf", "/?kind=file&type=pdf"),
            ("?attached=0", "/?kind=file&attached=0"),
            ("?kind=file&origin=email", "/?kind=file"),
            ("?kind=other", "/"),
        ]
        .into_iter()
        .for_each(|(search, href)| {
            assert_eq!(ConsoleRoute::from_search(search).to_href(), href);
        });
    }

    #[test]
    fn older_links_to_lists_still_open_them() {
        [
            ("?tab=files", "/?kind=file"),
            (
                "?tab=files&kind=pdf&show=unattached&space=family&q=tax",
                "/?kind=file&type=pdf&attached=0&space=family&q=tax",
            ),
            ("?tab=files&show=sensitive", "/?kind=file&sensitive=1"),
            (
                "?tab=files&show=archived&prefix=House",
                "/?kind=file&prefix=House&archived=only",
            ),
            (
                "?tab=files&kind=image&space=family&prefix=House&show=archived&q=tax",
                "/?kind=file&type=image&space=family&prefix=House&q=tax&archived=only",
            ),
            ("?tab=files&kind=text", "/?kind=file&type=text"),
            ("?tab=files&kind=other", "/?kind=file&type=other"),
            ("?archived=1", "/?archived=include"),
            (
                "?space=family&tags=home,tax&archived=1&sort=title",
                "/?space=family&tags=home%0Atax&sort=title&archived=include",
            ),
            ("?tags=home,tax", "/?tags=home%0Atax"),
        ]
        .into_iter()
        .for_each(|(old, href)| {
            assert_eq!(ConsoleRoute::from_search(old).to_href(), href);
        });
    }

    #[test]
    fn login_href_and_reauth_validation_preserve_return_to_and_reject_unsafe_urls() {
        let doc_id = RecordUuid::now_v7();
        let href = build_login_href(&ConsoleRoute::document(doc_id));
        assert!(href.starts_with("/login?return_to="));
        assert!(href.contains(&doc_id.to_string()));
        assert_eq!(build_login_href(&ConsoleRoute::all_records()), "/login");

        // Internal reauth preserves provider/fresh and appends canonical return_to.
        assert_eq!(
            build_safe_reauth_href(Some("/login?provider=dex&fresh=1"), "/?tab=auth"),
            Some("/login?provider=dex&fresh=1&return_to=%2F%3Ftab%3Dauth".to_string())
        );
        // External or ambiguous URLs are rejected for internal reauth.
        assert_eq!(
            build_safe_reauth_href(Some("https://evil.example/login"), "/?tab=auth"),
            None
        );
        assert_eq!(
            build_safe_reauth_href(Some("//evil.example/login"), "/?tab=auth"),
            None
        );
        assert_eq!(
            build_safe_reauth_href(Some("/\\evil.example/login"), "/?tab=auth"),
            None
        );

        // External nav allows HTTPS and loopback HTTP, rejects backslash/protocol-relative.
        assert!(is_safe_external_nav_url("/login?provider=dex"));
        assert!(is_safe_external_nav_url("https://idp.example.com/logout"));
        assert!(is_safe_external_nav_url("http://127.0.0.1:5556/dex/logout"));
        assert!(is_safe_external_nav_url("http://localhost:8090/"));
        assert!(!is_safe_external_nav_url("//evil.example.com/phish"));
        assert!(!is_safe_external_nav_url("/\\evil.example.com/phish"));
        assert!(!is_safe_external_nav_url("javascript:alert(1)"));
        assert!(!is_safe_external_nav_url("http://evil.example.com/logout"));

        // Auth redirect classification distinguishes 401 and 403 fresh_auth_required from ordinary 403.
        let mut fresh_err = ApiClientError::local("Re-auth required");
        fresh_err.status = 403;
        fresh_err.code = Some("fresh_auth_required".to_string());
        fresh_err.reauth_url = Some("/login?provider=dex&fresh=1".to_string());
        assert!(is_auth_redirect_error(&fresh_err));

        let mut csrf_err = ApiClientError::local("CSRF token mismatch");
        csrf_err.status = 403;
        csrf_err.code = Some("csrf_invalid".to_string());
        assert!(!is_auth_redirect_error(&csrf_err));

        let mut unauth_err = ApiClientError::local("Unauthorized");
        unauth_err.status = 401;
        assert!(is_auth_redirect_error(&unauth_err));
    }

    #[test]
    fn url_flash_settings_rail_and_provider_login_work() -> anyhow::Result<()> {
        ConsoleFlashError::VARIANTS
            .iter()
            .copied()
            .for_each(|code| {
                let expected = flash_error_message(code);
                assert!(!expected.is_empty());
                assert_eq!(
                    extract_url_flash(&format!("?err={}", code.as_str())),
                    Some((FlashKind::Err, expected.to_string()))
                );
            });
        assert_eq!(
            extract_url_flash("?tab=secrets&err=sign_in_canceled&msg=Ignored"),
            Some((
                FlashKind::Err,
                "Sign-in was canceled or denied.".to_string()
            ))
        );
        // Arbitrary phishing text, unknown codes, and ?msg= values are silently ignored.
        [
            "?err=Your+account+is+locked.+Call+555-0100",
            "?err=Access+denied&msg=Ignored",
            "?err=Session+expired",
            "?err=Denied",
            "?msg=Signed+out",
            "?msg=Your+account+is+locked",
            "?err=%20%20&msg=bad\nline",
            "?err=unknown&err=sign_in_canceled",
        ]
        .into_iter()
        .for_each(|search| {
            assert_eq!(
                extract_url_flash(search),
                None,
                "expected None for {search}"
            );
        });
        assert_eq!(
            FlashMessage::ok("Attached error_report.pdf."),
            FlashMessage {
                kind: FlashKind::Ok,
                text: "Attached error_report.pdf.".to_string(),
            }
        );
        assert_eq!(
            FlashMessage::err("Only document owners can archive or restore."),
            FlashMessage {
                kind: FlashKind::Err,
                text: "Only document owners can archive or restore.".to_string(),
            }
        );

        assert!(ConsoleRoute::Settings(SettingsRoute::account()).is_settings_rail_route());
        assert!(
            ConsoleRoute::Settings(SettingsRoute::connected_accounts(None))
                .is_settings_rail_route()
        );
        assert!(ConsoleRoute::Circles { circle: None }.is_settings_rail_route());
        assert!(!ConsoleRoute::Settings(SettingsRoute::agents(None)).is_settings_rail_route());
        assert!(!ConsoleRoute::all_records().is_settings_rail_route());

        let dex = OidcProviderId::try_new("dex")?;
        let github = OidcProviderId::try_new("github")?;
        assert_eq!(
            build_login_href_for_provider(&dex, &ConsoleRoute::all_records(), None),
            "/login?provider=dex"
        );
        assert_eq!(
            build_login_href_for_provider(
                &github,
                &ConsoleRoute::Settings(SettingsRoute::account()),
                None
            ),
            "/login?provider=github&return_to=%2F%3Ftab%3Dauth"
        );
        assert_eq!(
            build_login_href_for_provider(&dex, &ConsoleRoute::all_records(), Some("tok123")),
            "/login?provider=dex&return_to=%2F%3Fdraft%3Dtok123"
        );
        Ok(())
    }

    #[test]
    fn enforces_permalink_invariants_for_snapshot_expiring_src_version_and_return_to() {
        let id = "01950000-0000-7000-8000-000000000101";
        assert_eq!(
            ConsoleRoute::from_search(&format!(
                "?document={id}&view=history&hmode=snapshot&v=3&cmp=2"
            ))
            .to_href(),
            format!("/?document={id}&view=history&hmode=snapshot&v=3")
        );
        assert_eq!(
            ConsoleRoute::from_search(&format!("?document={id}&view=history&v=4&cmp=999999"))
                .to_href(),
            format!("/?document={id}&view=history&v=4")
        );
        assert_eq!(
            ConsoleRoute::from_search("?q=policy&expiring=1").to_href(),
            "/?q=policy"
        );
        assert_eq!(ConsoleRoute::from_search("?src=xyz").to_href(), "/");
        assert_eq!(
            ConsoleRoute::from_search("?src=0194F0A01111").to_href(),
            "/?src=0194f0a01111"
        );
        let huge_q = format!("?q={}", "x".repeat(1200));
        let parsed = ConsoleRoute::from_search(&huge_q);
        assert!(parsed.to_href().len() <= MAX_RETURN_TO_LEN);
        assert_eq!(
            build_return_to(&ConsoleRoute::all_records(), Some(&"z".repeat(1200))),
            "/"
        );
    }

    #[test]
    fn link_relation_presets_roundtrip() -> anyhow::Result<()> {
        LinkRelationPreset::VARIANTS.iter().copied().try_for_each(
            |preset| -> anyhow::Result<()> {
                let rel = preset.to_link_relation()?;
                assert_eq!(rel.as_str(), preset.as_str());
                assert_eq!(LinkRelationPreset::parse_str(preset.as_str()), Some(preset));
                Ok(())
            },
        )?;
        assert_eq!(
            LinkRelationPreset::FEED_ORDER.len(),
            LinkRelationPreset::VARIANTS.len()
        );
        Ok(())
    }
}
