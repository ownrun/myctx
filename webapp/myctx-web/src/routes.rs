use myctx_http_client::ApiClientError;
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AuditFilter {
    #[default]
    All,
    Sessions,
    Identities,
}

impl AuditFilter {
    pub const ALL: [Self; 3] = [Self::All, Self::Sessions, Self::Identities];

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Sessions => "Sessions",
            Self::Identities => "Identities",
        }
    }

    pub const fn query_value(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::Sessions => Some("sessions"),
            Self::Identities => Some("identities"),
        }
    }

    pub fn from_query(raw: Option<&str>) -> Self {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("sessions" | "session" | "auth") => Self::Sessions,
            Some("identities" | "identity") => Self::Identities,
            _ => Self::All,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsRoute {
    pub tab: SettingsTab,
    pub selected: Option<String>,
    pub connection: Option<String>,
    pub focus_approval: Option<Uuid>,
    pub shared_grant: Option<Uuid>,
    pub audit_filter: AuditFilter,
}

impl SettingsRoute {
    pub fn account() -> Self {
        Self::account_with_audit(AuditFilter::All)
    }

    pub fn account_with_audit(audit_filter: AuditFilter) -> Self {
        Self {
            tab: SettingsTab::Account,
            selected: None,
            connection: None,
            focus_approval: None,
            shared_grant: None,
            audit_filter,
        }
    }

    pub fn agents(selected: Option<String>) -> Self {
        Self {
            tab: SettingsTab::Agents,
            selected,
            connection: None,
            focus_approval: None,
            shared_grant: None,
            audit_filter: AuditFilter::All,
        }
    }

    pub fn agents_connection(selected: String, connection: String) -> Self {
        Self {
            tab: SettingsTab::Agents,
            selected: Some(selected),
            connection: Some(connection),
            focus_approval: None,
            shared_grant: None,
            audit_filter: AuditFilter::All,
        }
    }

    pub fn secrets(selected: Option<String>, focus_approval: Option<Uuid>) -> Self {
        Self {
            tab: SettingsTab::Secrets,
            selected,
            connection: None,
            focus_approval,
            shared_grant: None,
            audit_filter: AuditFilter::All,
        }
    }

    #[cfg(test)]
    pub fn secrets_shared(shared_grant: Uuid) -> Self {
        Self {
            tab: SettingsTab::Secrets,
            selected: None,
            connection: None,
            focus_approval: None,
            shared_grant: Some(shared_grant),
            audit_filter: AuditFilter::All,
        }
    }
}

/// Returns `true` when `raw` is a lowercase 64-character SHA-256 hex digest (used for agent,
/// field, and connection identifiers in Console permalinks).
pub fn is_hex_digest(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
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
                    if let Some(audit) = settings.audit_filter.query_value() {
                        ser.append_pair("audit", audit);
                    }
                }
                SettingsTab::Agents => {
                    ser.append_pair("tab", "agents");
                    if let Some(sel) = settings
                        .selected
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| is_hex_digest(s))
                    {
                        ser.append_pair("agent", sel);
                        if let Some(conn) = settings
                            .connection
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| is_hex_digest(s))
                        {
                            ser.append_pair("connection", conn);
                        }
                    }
                }
                SettingsTab::Secrets => {
                    ser.append_pair("tab", "secrets");
                    if let Some(id) = settings.focus_approval {
                        let encoded = ser.finish();
                        return format!("/?{encoded}#approval-{id}");
                    }
                    if let Some(id) = settings.shared_grant {
                        let encoded = ser.finish();
                        return format!("/?{encoded}#shared-{id}");
                    }
                    if let Some(field) = settings
                        .selected
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| is_hex_digest(s))
                    {
                        ser.append_pair("field", field);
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
        let mut agent: Option<String> = None;
        let mut field: Option<String> = None;
        let mut selected: Option<String> = None;
        let mut connection: Option<String> = None;
        let mut view: Option<String> = None;
        let mut approval: Option<String> = None;
        let mut audit: Option<String> = None;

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
                "agent" => agent = Some(v.into_owned()),
                "field" => field = Some(v.into_owned()),
                "selected" => selected = Some(v.into_owned()),
                "connection" => connection = Some(v.into_owned()),
                "view" => view = Some(v.into_owned()),
                "approval" => approval = Some(v.into_owned()),
                "audit" => audit = Some(v.into_owned()),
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
        let digest_param = |raw: Option<String>| -> Option<String> {
            raw.map(|s| s.trim().to_string())
                .filter(|s| is_hex_digest(s))
        };

        let trimmed_hash = hash.trim();
        let hash_approval = trimmed_hash
            .strip_prefix("#approval-")
            .and_then(|s| Uuid::parse_str(s.trim()).ok());
        let hash_shared = trimmed_hash
            .strip_prefix("#shared-")
            .and_then(|s| Uuid::parse_str(s.trim()).ok());
        let focus_approval =
            hash_approval.or_else(|| approval.and_then(|s| Uuid::parse_str(s.trim()).ok()));
        let shared_grant = if focus_approval.is_none() {
            hash_shared
        } else {
            None
        };

        let norm_tab = tab.as_deref().map(|t| t.trim().to_ascii_lowercase());
        match norm_tab.as_deref() {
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
            Some("agents") => {
                let sel = digest_param(agent.or(selected));
                let conn = if sel.is_some() {
                    digest_param(connection)
                } else {
                    None
                };
                Self::Settings(SettingsRoute {
                    tab: SettingsTab::Agents,
                    selected: sel,
                    connection: conn,
                    focus_approval: None,
                    shared_grant: None,
                    audit_filter: AuditFilter::All,
                })
            }
            Some("secrets") => {
                let field_sel = digest_param(field.or(selected));
                let agent_sel = digest_param(agent);
                // Legacy Svelte secret-directory agent links (`?tab=secrets&agent=<digest>`) open the Agents tab.
                if focus_approval.is_none()
                    && shared_grant.is_none()
                    && agent_sel.is_some()
                    && field_sel.is_none()
                    && view.as_deref() != Some("shared")
                {
                    let conn = digest_param(connection);
                    Self::Settings(SettingsRoute {
                        tab: SettingsTab::Agents,
                        selected: agent_sel,
                        connection: conn,
                        focus_approval: None,
                        shared_grant: None,
                        audit_filter: AuditFilter::All,
                    })
                } else {
                    Self::Settings(SettingsRoute {
                        tab: SettingsTab::Secrets,
                        selected: if focus_approval.is_some() || shared_grant.is_some() {
                            None
                        } else {
                            field_sel
                        },
                        connection: None,
                        focus_approval,
                        shared_grant,
                        audit_filter: AuditFilter::All,
                    })
                }
            }
            Some("auth" | "settings" | "ai" | "activity") => Self::Settings(
                SettingsRoute::account_with_audit(AuditFilter::from_query(audit.as_deref())),
            ),
            None if focus_approval.is_some() || shared_grant.is_some() => {
                Self::Settings(SettingsRoute {
                    tab: SettingsTab::Secrets,
                    selected: None,
                    connection: None,
                    focus_approval,
                    shared_grant,
                    audit_filter: AuditFilter::All,
                })
            }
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

/// Returns `true` when an API error requires transitioning to sign-in or fresh reauthentication
/// (401 Unauthorized / `eligibility_recheck_required`, or 403 `fresh_auth_required` with a
/// reauthentication URL). Ordinary 403 errors (such as CSRF or permission failures) return `false`.
pub fn is_auth_redirect_error(err: &ApiClientError) -> bool {
    err.is_unauthorized()
        || (err.status == 403
            && err.code.as_deref() == Some("fresh_auth_required")
            && err.reauth_url.is_some())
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
    const CONN_DIGEST: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    const FIELD_DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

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
            ConsoleRoute::Settings(SettingsRoute::account_with_audit(AuditFilter::Sessions)),
            ConsoleRoute::Settings(SettingsRoute::agents(Some(AGENT_DIGEST.to_string()))),
            ConsoleRoute::Settings(SettingsRoute::agents_connection(
                AGENT_DIGEST.to_string(),
                CONN_DIGEST.to_string(),
            )),
            ConsoleRoute::Settings(SettingsRoute::secrets(Some(FIELD_DIGEST.to_string()), None)),
            ConsoleRoute::Settings(SettingsRoute::secrets(None, Some(doc_id))),
            ConsoleRoute::Settings(SettingsRoute::secrets_shared(doc_id)),
        ];
        for route in cases {
            let href = route.to_href();
            let (before_hash, hash) = href
                .split_once('#')
                .map_or((href.as_str(), String::new()), |(a, h)| {
                    (a, format!("#{h}"))
                });
            let search = before_hash.split_once('?').map_or("", |(_, s)| s);
            assert_eq!(ConsoleRoute::from_search_and_hash(search, &hash), route);
        }
        Ok(())
    }

    #[test]
    fn route_matches_svelte_canonical_and_legacy_permalinks() {
        let id = Uuid::from_u128(0x5555_5555_5555_4555_8555_5555_5555_5555);
        assert_eq!(
            ConsoleRoute::Settings(SettingsRoute::agents_connection(
                AGENT_DIGEST.to_string(),
                CONN_DIGEST.to_string(),
            ))
            .to_href(),
            format!("/?tab=agents&agent={AGENT_DIGEST}&connection={CONN_DIGEST}")
        );
        assert_eq!(
            ConsoleRoute::Settings(SettingsRoute::secrets(Some(FIELD_DIGEST.to_string()), None))
                .to_href(),
            format!("/?tab=secrets&field={FIELD_DIGEST}")
        );
        assert_eq!(
            ConsoleRoute::Settings(SettingsRoute::secrets(None, Some(id))).to_href(),
            format!("/?tab=secrets#approval-{id}")
        );
        assert_eq!(
            ConsoleRoute::from_search(&format!("?tab=secrets&agent={AGENT_DIGEST}")),
            ConsoleRoute::Settings(SettingsRoute::agents(Some(AGENT_DIGEST.to_string())))
        );
        assert_eq!(
            ConsoleRoute::from_search_and_hash("?tab=secrets", &format!("#shared-{id}")),
            ConsoleRoute::Settings(SettingsRoute::secrets_shared(id))
        );
        // Non-digest agent/field parameters are rejected.
        assert_eq!(
            ConsoleRoute::from_search("?tab=agents&agent=not-a-digest"),
            ConsoleRoute::Settings(SettingsRoute::agents(None))
        );
        assert_eq!(
            ConsoleRoute::from_search("?tab=auth&audit=identity"),
            ConsoleRoute::Settings(SettingsRoute::account_with_audit(AuditFilter::Identities))
        );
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
    fn login_href_and_reauth_validation_preserve_return_to_and_reject_unsafe_urls() {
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
}
