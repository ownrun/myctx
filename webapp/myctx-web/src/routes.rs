use myctx_types::{CircleName, SpaceName};
use url::{Url, form_urlencoded};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CircleRouteTarget {
    New,
    Detail(CircleName),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsTab {
    Account,
    Agents,
    Secrets,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsRoute {
    pub tab: SettingsTab,
    pub selected: Option<String>,
    pub connection: Option<String>,
    pub focus_approval: Option<Uuid>,
}

impl SettingsRoute {
    pub fn account() -> Self {
        Self {
            tab: SettingsTab::Account,
            selected: None,
            connection: None,
            focus_approval: None,
        }
    }

    pub fn agents(selected: Option<String>) -> Self {
        Self {
            tab: SettingsTab::Agents,
            selected,
            connection: None,
            focus_approval: None,
        }
    }

    pub fn secrets(selected: Option<String>, focus_approval: Option<Uuid>) -> Self {
        Self {
            tab: SettingsTab::Secrets,
            selected,
            connection: None,
            focus_approval,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeMode {
    System,
    Light,
    Dark,
}

impl ThemeMode {
    pub const ALL: [Self; 3] = [Self::System, Self::Light, Self::Dark];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Light => "Light",
            Self::Dark => "Dark",
        }
    }

    pub fn from_str_lossy(raw: &str) -> Self {
        match raw {
            "light" => Self::Light,
            "dark" => Self::Dark,
            _ => Self::System,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKindFilter {
    All,
    Pdf,
    Image,
    Text,
    Other,
}

impl FileKindFilter {
    pub const ALL: [Self; 5] = [Self::All, Self::Pdf, Self::Image, Self::Text, Self::Other];

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Pdf => "PDF",
            Self::Image => "Image",
            Self::Text => "Text",
            Self::Other => "Other",
        }
    }

    pub const fn query_value(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::Pdf => Some("pdf"),
            Self::Image => Some("image"),
            Self::Text => Some("text"),
            Self::Other => Some("other"),
        }
    }

    pub fn from_query(raw: Option<&str>) -> Self {
        match raw {
            Some("pdf") => Self::Pdf,
            Some("image") => Self::Image,
            Some("text") => Self::Text,
            Some("other") => Self::Other,
            _ => Self::All,
        }
    }
}

/// Strongly typed SPA route synchronized with `window.location.search`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsoleRoute {
    Documents {
        space: Option<SpaceName>,
        query: Option<String>,
    },
    Document {
        id: Uuid,
    },
    Files {
        kind: FileKindFilter,
        space: Option<SpaceName>,
        query: Option<String>,
    },
    Circles {
        circle: Option<CircleRouteTarget>,
    },
    Settings(SettingsRoute),
}

impl ConsoleRoute {
    pub fn to_href(&self) -> String {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        match self {
            Self::Documents { space, query } => {
                if let Some(sp) = space {
                    ser.append_pair("space", sp.as_str());
                }
                if let Some(q) = query.as_deref().map(str::trim).filter(|q| !q.is_empty()) {
                    ser.append_pair("q", q);
                }
            }
            Self::Document { id } => {
                ser.append_pair("document", &id.to_string());
            }
            Self::Files { kind, space, query } => {
                ser.append_pair("tab", "files");
                if let Some(k) = kind.query_value() {
                    ser.append_pair("kind", k);
                }
                if let Some(sp) = space {
                    ser.append_pair("space", sp.as_str());
                }
                if let Some(q) = query.as_deref().map(str::trim).filter(|q| !q.is_empty()) {
                    ser.append_pair("q", q);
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
                }
                SettingsTab::Agents => {
                    ser.append_pair("tab", "agents");
                    if let Some(sel) = settings
                        .selected
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        ser.append_pair("selected", sel);
                    }
                    if let Some(conn) = settings
                        .connection
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        ser.append_pair("connection", conn);
                    }
                }
                SettingsTab::Secrets => {
                    ser.append_pair("tab", "secrets");
                    if let Some(sel) = settings
                        .selected
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        ser.append_pair("selected", sel);
                    }
                    if let Some(id) = settings.focus_approval {
                        ser.append_pair("approval", &id.to_string());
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
        let mut legacy_item: Option<String> = None;
        let mut space: Option<String> = None;
        let mut query: Option<String> = None;
        let mut kind: Option<String> = None;
        let mut circle: Option<String> = None;
        let mut action: Option<String> = None;
        let mut selected: Option<String> = None;
        let mut connection: Option<String> = None;
        let mut approval: Option<String> = None;

        for (k, v) in form_urlencoded::parse(raw.as_bytes()) {
            match k.as_ref() {
                "tab" => tab = Some(v.into_owned()),
                "document" => document = Some(v.into_owned()),
                "item" => legacy_item = Some(v.into_owned()),
                "space" => space = Some(v.into_owned()),
                "q" => query = Some(v.into_owned()),
                "kind" => kind = Some(v.into_owned()),
                "circle" => circle = Some(v.into_owned()),
                "action" => action = Some(v.into_owned()),
                "selected" => selected = Some(v.into_owned()),
                "connection" => connection = Some(v.into_owned()),
                "approval" => approval = Some(v.into_owned()),
                _ => {}
            }
        }

        if let Some(id) = document
            .or(legacy_item)
            .and_then(|s| Uuid::parse_str(s.trim()).ok())
        {
            return Self::Document { id };
        }

        let validated_space = space.and_then(|s| SpaceName::try_new(s).ok());
        let cleaned_query = query
            .map(|q| q.trim().to_string())
            .filter(|q| !q.is_empty());
        let clean_param = |raw: Option<String>, max_len: usize| -> Option<String> {
            raw.map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && s.len() <= max_len && !s.chars().any(char::is_control))
        };
        let hash_approval = hash
            .trim()
            .strip_prefix("#approval-")
            .and_then(|s| Uuid::parse_str(s.trim()).ok());
        let focus_approval = approval
            .and_then(|s| Uuid::parse_str(s.trim()).ok())
            .or(hash_approval);

        match tab.as_deref() {
            Some("files") => Self::Files {
                kind: FileKindFilter::from_query(kind.as_deref()),
                space: validated_space,
                query: cleaned_query,
            },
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
            Some("agents") => Self::Settings(SettingsRoute {
                tab: SettingsTab::Agents,
                selected: clean_param(selected, 256),
                connection: clean_param(connection, 128),
                focus_approval: None,
            }),
            Some("secrets") => Self::Settings(SettingsRoute {
                tab: SettingsTab::Secrets,
                selected: clean_param(selected, 256),
                connection: None,
                focus_approval,
            }),
            Some("auth" | "settings") => Self::Settings(SettingsRoute::account()),
            _ => Self::Documents {
                space: validated_space,
                query: cleaned_query,
            },
        }
    }

    /// Canonicalize an untrusted internal query string (`?...` or raw query) to a safe Console
    /// permalink, returning `None` if it resolves only to `/` (e.g. invalid UUID, unknown params,
    /// or stripped `?draft=` tokens).
    pub fn canonicalize_search(search: &str) -> Option<String> {
        let href = Self::from_search(search).to_href();
        (href != "/").then_some(href)
    }
}

/// Build `/login?return_to=...` preserving the active route across OIDC sign-in.
pub fn build_login_href(route: &ConsoleRoute) -> String {
    let return_to = route.to_href();
    if return_to == "/" {
        return "/login".to_string();
    }
    let encoded = form_urlencoded::Serializer::new(String::new())
        .append_pair("return_to", &return_to)
        .finish();
    format!("/login?{encoded}")
}

/// Validate a same-origin relative path or safe external HTTPS/loopback HTTP redirect URL.
pub fn is_safe_redirect_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return false;
    }
    if trimmed.starts_with('/') && !trimmed.starts_with("//") {
        return true;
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

pub fn safe_redirect_href(raw: Option<&str>, fallback: &str) -> String {
    match raw {
        Some(url) if is_safe_redirect_url(url) => url.trim().to_string(),
        _ => fallback.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_roundtrips_documents_files_circles_and_settings()
    -> Result<(), Box<dyn std::error::Error>> {
        let family = SpaceName::try_new("family")?;
        let doc_id = Uuid::now_v7();
        let cases = [
            ConsoleRoute::Documents {
                space: None,
                query: None,
            },
            ConsoleRoute::Documents {
                space: Some(family.clone()),
                query: Some("boiler".to_string()),
            },
            ConsoleRoute::Document { id: doc_id },
            ConsoleRoute::Files {
                kind: FileKindFilter::Pdf,
                space: Some(family),
                query: Some("vaccine".to_string()),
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
            ConsoleRoute::Settings(SettingsRoute::agents(Some("agent-1".to_string()))),
            ConsoleRoute::Settings(SettingsRoute::secrets(
                Some("field-abc".to_string()),
                Some(doc_id),
            )),
        ];
        for route in cases {
            let href = route.to_href();
            let search = href.split_once('?').map_or("", |(_, s)| s);
            assert_eq!(ConsoleRoute::from_search(search), route);
        }
        assert_eq!(
            ConsoleRoute::from_search_and_hash("?tab=secrets", &format!("#approval-{doc_id}")),
            ConsoleRoute::Settings(SettingsRoute::secrets(None, Some(doc_id)))
        );
        Ok(())
    }

    #[test]
    fn route_reads_legacy_item_bookmark_and_gives_document_precedence() {
        let legacy = Uuid::now_v7();
        let current = Uuid::now_v7();
        assert_eq!(
            ConsoleRoute::from_search(&format!("?item={legacy}")),
            ConsoleRoute::Document { id: legacy }
        );
        assert_eq!(
            ConsoleRoute::from_search(&format!("?item={legacy}&document={current}")),
            ConsoleRoute::Document { id: current }
        );
    }

    #[test]
    fn route_ignores_invalid_space_and_unknown_filters() {
        assert_eq!(
            ConsoleRoute::from_search("?space=INVALID SPACE!&tab=files&kind=exe"),
            ConsoleRoute::Files {
                kind: FileKindFilter::All,
                space: None,
                query: None,
            }
        );
        assert_eq!(
            ConsoleRoute::from_search("?tab=circles&circle=BAD!"),
            ConsoleRoute::Circles { circle: None }
        );
    }

    #[test]
    fn login_href_preserves_deep_link_and_redirect_validation_rejects_unsafe_urls() {
        let doc_id = Uuid::now_v7();
        let href = build_login_href(&ConsoleRoute::Document { id: doc_id });
        assert!(href.starts_with("/login?return_to="));
        assert!(href.contains(&doc_id.to_string()));
        assert_eq!(
            build_login_href(&ConsoleRoute::Documents {
                space: None,
                query: None,
            }),
            "/login"
        );

        assert!(is_safe_redirect_url("/login?provider=dex"));
        assert!(is_safe_redirect_url("https://idp.example.com/logout"));
        assert!(is_safe_redirect_url("http://127.0.0.1:5556/dex/logout"));
        assert!(is_safe_redirect_url("http://localhost:8090/"));
        assert!(!is_safe_redirect_url("//evil.example.com/phish"));
        assert!(!is_safe_redirect_url("javascript:alert(1)"));
        assert!(!is_safe_redirect_url("http://evil.example.com/logout"));
    }
}
