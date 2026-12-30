use url::{Origin, Position, Url};

use crate::web_addresses::addresses_in_label;

/// What only the console knows about links to itself.
#[derive(Debug)]
pub struct ConsoleLinks {
    /// Its own address in this browser.
    pub origin: Origin,
    /// Decides what a link to its own address may open. Without a host, as in `/?...`, only the path
    /// and the query of the address have a meaning.
    pub own_link: fn(&Url) -> Option<LinkTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkTarget {
    /// A page of this console, as `/?...`.
    Page(String),
    /// A website or a mail address.
    External(Url),
}

/// Every link goes through here. Only `https:`, `http:`, `mailto:` and `/?...` can be links, and the
/// console decides about those to itself, with or without its address.
pub(crate) fn safe_link(raw: &str, console: &ConsoleLinks) -> Option<LinkTarget> {
    let raw = raw.trim();
    if raw.contains('\\') || raw.chars().any(char::is_control) {
        return None;
    }
    if raw.starts_with("/?") {
        let url = Url::parse(&format!("http://console.invalid{raw}")).ok()?;
        return (console.own_link)(&url);
    }
    // Refuses what has no scheme, such as `//host` and `/api`.
    let url = Url::parse(raw).ok()?;
    // Before the origin, because `blob:https://...` has the origin of the address in it.
    if !matches!(url.scheme(), "https" | "http" | "mailto") {
        return None;
    }
    if url.origin() == console.origin {
        return (console.own_link)(&url);
    }
    Some(LinkTarget::External(url))
}

/// Does the label show the address of another website than the link opens? What else a label can
/// pretend to be, nobody can list, so `address_beside` shows where each link leads.
pub(crate) fn label_misleads(label: &str, target: &LinkTarget, console: &ConsoleLinks) -> bool {
    addresses_in_label(label).any(|address| match (Url::parse(address), target) {
        (Ok(shown), LinkTarget::External(url)) => shown.host() != url.host(),
        (Ok(shown), LinkTarget::Page(_)) => shown.origin() != console.origin,
        (Err(_), _) => true,
    })
}

/// Where a link to the outside leads, if its label does not start with that.
pub(crate) fn address_beside(label: &str, target: &LinkTarget) -> Option<String> {
    let LinkTarget::External(url) = target else {
        return None;
    };
    let place = url
        .host_str()
        .unwrap_or(&url[Position::BeforePath..Position::AfterQuery]);
    let label = label.trim().to_lowercase();
    let label = ["https://", "http://"]
        .into_iter()
        .find_map(|scheme| label.strip_prefix(scheme))
        .unwrap_or(&label);
    let shown = label
        .strip_prefix(&place.to_lowercase())
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '?', '#', ':']));
    (!shown).then(|| place.to_string())
}
