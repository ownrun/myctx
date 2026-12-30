use percent_encoding::percent_decode_str;
use url::{Origin, Position, Url};

/// What only the console knows about links to itself.
#[derive(Debug)]
pub struct ConsoleLinks {
    /// Its own address in this browser.
    pub origin: Origin,
    /// Turns the query of an address into a link to a page, or into nothing if no page has it.
    pub page: fn(&str) -> Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkTarget {
    /// A page of this console, as `/?...`.
    Page(String),
    /// A website or a mail address.
    External(Url),
}

/// All rules for links. Only `https:`, `http:`, `mailto:` and pages of the console (`/?...`) are
/// links. A link to a page keeps only what the console knows, so it cannot carry the secret of a
/// plugin draft, whether it is written with the address of the console or without.
pub(crate) fn safe_link(raw: &str, console: &ConsoleLinks) -> Option<LinkTarget> {
    let raw = raw.trim();
    if raw.contains('\\') || raw.chars().any(char::is_control) {
        return None;
    }
    let (url, own) = if raw.starts_with("/?") {
        (
            Url::parse(&format!("http://console.invalid{raw}")).ok()?,
            true,
        )
    } else {
        // Refuses what has no scheme, such as `//host` and `/api`.
        let url = Url::parse(raw).ok()?;
        let own = url.origin() == console.origin;
        (url, own)
    };
    if !matches!(url.scheme(), "https" | "http" | "mailto") {
        return None;
    }
    if own {
        if url.path() == "/" {
            return (console.page)(url.query().unwrap_or_default())
                .filter(|href| href.starts_with("/?"))
                .map(LinkTarget::Page);
        }
        // A proxy can decode the path and remove double slashes before our server sees it.
        let address = percent_decode_str(&url[Position::BeforePath..Position::AfterQuery])
            .decode_utf8_lossy()
            .to_ascii_lowercase();
        let parts: Vec<&str> = address.split('/').filter(|part| !part.is_empty()).collect();
        if address.contains("draft=") || parts.join("/").contains("api/plugins/draft") {
            return None;
        }
    }
    Some(LinkTarget::External(url))
}
