use myctx_hidden_text::mark_hidden;
use url::{Origin, Position, Url};

use crate::web_addresses::addresses_in_label;

/// What only the console knows about links to itself.
#[derive(Debug)]
pub struct ConsoleLinks {
    /// Its own address in this browser.
    pub origin: Origin,
    /// Gives the address of a page, as `/?...`, for the query of a link to it.
    pub page: fn(&str) -> Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkTarget {
    /// A page of this console, as `/?...`.
    Page(String),
    /// A website or a mail address.
    External(Url),
}

impl ConsoleLinks {
    fn page_of(&self, url: &Url) -> Option<LinkTarget> {
        let query = url.query().filter(|_| url.path() == "/")?;
        (self.page)(query).map(LinkTarget::Page)
    }
}

impl LinkTarget {
    /// Where a link leads, if it is allowed. Every link goes through here. Only `https:`, `http:`,
    /// `mailto:` and `/?...` can be links. Of its own address, only a page that the console knows can be
    /// one: not a link to upload a file or the secret of a connected account draft.
    pub(crate) fn allowed(raw: &str, console: &ConsoleLinks) -> Option<Self> {
        let raw = mark_hidden(raw.trim());
        // With a mark in the place of a hidden character, it would be another address.
        if raw.contains(['\\', '\u{FFFD}']) {
            return None;
        }
        if raw.starts_with("/?") {
            let url = Url::parse(&format!("http://console.invalid{raw}")).ok()?;
            return console.page_of(&url);
        }
        // Refuses what has no scheme, such as `//host` and `/api`.
        let url = Url::parse(&raw).ok()?;
        // Before the origin, because `blob:https://...` has the origin of the address in it.
        if !matches!(url.scheme(), "https" | "http" | "mailto") {
            return None;
        }
        if url.origin() == console.origin {
            return console.page_of(&url);
        }
        Some(Self::External(url))
    }

    pub(crate) fn address(&self) -> &str {
        match self {
            Self::Page(href) => href,
            Self::External(url) => url.as_str(),
        }
    }

    /// Does the label show the address of another website than the link opens? What else a label can
    /// pretend to be, nobody can list, so `address_beside` shows where each link leads.
    pub(crate) fn is_contradicted_by(&self, label: &str, console: &ConsoleLinks) -> bool {
        addresses_in_label(label).any(|address| match (Url::parse(address), self) {
            // `https://bank.example@evil.example` leads to `evil.example`.
            (Ok(shown), _) if !shown.username().is_empty() => true,
            (Ok(shown), Self::External(url)) => shown.host() != url.host(),
            (Ok(shown), Self::Page(_)) => shown.origin() != console.origin,
            (Err(_), _) => true,
        })
    }

    /// Where a link to the outside leads, if its label does not start with that.
    pub(crate) fn address_beside(&self, label: &str) -> Option<String> {
        let Self::External(url) = self else {
            return None;
        };
        let place = url
            .host_str()
            .unwrap_or(&url[Position::BeforePath..Position::AfterQuery]);
        let label = label.trim().to_lowercase();
        let label = ["https://", "http://", "mailto:"]
            .into_iter()
            .find_map(|scheme| label.strip_prefix(scheme))
            .unwrap_or(&label);
        let shown = label
            .strip_prefix(&place.to_lowercase())
            .is_some_and(|rest| {
                // Only a port, because `evil.example:x@bank.example` looks like another website.
                let rest = rest.strip_prefix(':').map_or(rest, |port| {
                    port.trim_start_matches(|ch: char| ch.is_ascii_digit())
                });
                rest.is_empty() || rest.starts_with(['/', '?', '#'])
            });
        (!shown).then(|| place.to_string())
    }
}

#[cfg(test)]
mod tests {
    use url::Host;

    use super::*;

    /// The console here knows only spaces.
    fn target(raw: &str) -> Option<LinkTarget> {
        let console = ConsoleLinks {
            origin: Origin::Tuple(
                "https".to_string(),
                Host::Domain("console.example.com".to_string()),
                443,
            ),
            page: |query| {
                let space = query.split('&').find(|pair| pair.starts_with("space="))?;
                Some(format!("/?{space}"))
            },
        };
        LinkTarget::allowed(raw, &console)
    }

    #[test]
    fn only_websites_mail_addresses_and_known_pages_are_allowed() -> anyhow::Result<()> {
        assert!(target("javascript:alert(1)").is_none());
        assert!(target("data:text/html,<script>").is_none());
        assert!(target("//evil.example/path").is_none());
        assert!(target("blob:https://console.example.com/?space=family").is_none());
        assert!(target("blob:https://example.com/a").is_none());
        assert!(target("/?draft=secret-token").is_none());

        let external = target("https://example.com/docs");
        assert_eq!(
            external,
            Some(LinkTarget::External(Url::parse(
                "https://example.com/docs"
            )?))
        );

        let internal = target("/?space=family&draft=ignored");
        assert_eq!(
            internal,
            Some(LinkTarget::Page("/?space=family".to_string()))
        );
        Ok(())
    }

    #[test]
    fn an_address_with_a_hidden_character_is_refused() -> anyhow::Result<()> {
        [
            "https://example.com/\u{202E}a",
            "https://example.com/\u{E0041}",
            "https://example.com/a\u{FE0F}\u{FE0F}",
            "https://example.com/\u{FFFD}a",
            "/?space=family\u{202E}",
            "mailto:alice@example.com?subject=\u{202E}a",
        ]
        .into_iter()
        .for_each(|link| assert_eq!(target(link), None, "{link:?}"));
        assert!(target("https://example.com/\u{2764}\u{FE0F}").is_some());
        Ok(())
    }

    #[test]
    fn only_pages_can_be_links_to_the_console() -> anyhow::Result<()> {
        [
            "https://console.example.com",
            "https://console.example.com/u/token?space=family",
            "https://console.example.com//?space=family",
            "https://console.example.com/%2f.%2f?space=family",
        ]
        .into_iter()
        .for_each(|link| assert_eq!(target(link), None, "{link}"));
        [
            "/?space=family&draft=secret",
            "https://console.example.com/?space=family",
            "HTTPS://CONSOLE.example.com/?space=family",
            "https://console.example.com:443/?space=family",
            "https://alice@console.example.com/?space=family",
            "https:console.example.com/?space=family",
        ]
        .into_iter()
        .for_each(|link| {
            let page = LinkTarget::Page("/?space=family".to_string());
            assert_eq!(target(link), Some(page), "{link}");
            let refused = link.replace("space=family", "other=1");
            assert_eq!(target(&refused), None, "{refused}");
        });
        [
            "https://console.example.com.evil.example/?draft=1",
            "https://console.example.com:8443/?draft=1",
            "http://console.example.com/?draft=1",
        ]
        .into_iter()
        .for_each(|link| {
            let elsewhere = target(link);
            assert!(
                matches!(&elsewhere, Some(LinkTarget::External(url)) if url.as_str() == link),
                "{elsewhere:?}"
            );
        });
        Ok(())
    }

    #[test]
    fn an_address_is_beside_a_label_that_does_not_start_with_it() -> anyhow::Result<()> {
        [
            ("evil.example", None),
            ("Evil.example/a", None),
            ("https://evil.example?a", None),
            ("evil.example:8443", None),
            ("http://evil.example:8443/a", None),
            ("", Some("evil.example")),
            ("bank.example", Some("evil.example")),
            ("evil.example.bank.example", Some("evil.example")),
            ("evil.example:x@bank.example", Some("evil.example")),
            ("evil.example:8443@bank.example", Some("evil.example")),
        ]
        .into_iter()
        .try_for_each(|(label, beside)| {
            let target = LinkTarget::External(Url::parse("https://evil.example/")?);
            assert_eq!(target.address_beside(label).as_deref(), beside, "{label}");
            anyhow::Ok(())
        })?;
        let mail = LinkTarget::External(Url::parse("mailto:alice@example.com")?);
        assert_eq!(mail.address_beside("mailto:alice@example.com"), None);
        assert_eq!(mail.address_beside("alice@example.com"), None);
        assert_eq!(
            mail.address_beside("Mail us").as_deref(),
            Some("alice@example.com")
        );
        Ok(())
    }
}
