use std::fmt;
use std::str::FromStr;

use reqwest::Url;

use crate::{Host, Port};

const MAX_BYTES: usize = 512;

/// The web address of a server that a person entered. It has a valid host and port, and no login, query or fragment.
/// Its text has no slash at the end, so that a path can follow.
pub struct ServerUrl {
    url: Url,
    // Both are in `url` too, but there the name is not checked and the port can be 0.
    host: Host,
    port: Port,
}

/// It does not show what was entered, because that can have a password.
#[derive(Debug, thiserror::Error)]
#[error(
    "must start with http:// or https:// and have a valid host and port, but no user name, password, query, fragment or spaces, and at most {MAX_BYTES} characters"
)]
pub struct InvalidServerUrl;

impl ServerUrl {
    pub fn host(&self) -> &Host {
        &self.host
    }

    pub(crate) fn port(&self) -> Port {
        self.port
    }

    pub fn is_https(&self) -> bool {
        self.url.scheme() == "https"
    }
}

impl FromStr for ServerUrl {
    type Err = InvalidServerUrl;

    fn from_str(entered: &str) -> Result<Self, InvalidServerUrl> {
        let entered = entered.trim();
        // `Url` would drop line breaks without an error.
        if entered.contains(|c: char| c.is_control() || c.is_whitespace()) {
            return Err(InvalidServerUrl);
        }
        let url = Url::parse(entered).map_err(|_not_a_url| InvalidServerUrl)?;
        let is_plain = matches!(url.scheme(), "http" | "https")
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            // Not the length that was entered: `Url` writes some characters with more bytes.
            && url.as_str().len() <= MAX_BYTES;
        let host = url.host_str().and_then(|host| host.parse().ok());
        let port = url
            .port_or_known_default()
            .and_then(|port| Port::try_new(port).ok());
        match (is_plain, host, port) {
            (true, Some(host), Some(port)) => Ok(Self { url, host, port }),
            _ => Err(InvalidServerUrl),
        }
    }
}

impl fmt::Display for ServerUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.url.as_str().trim_end_matches('/'))
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case(" https://Docs.example/ ", "https://docs.example", "docs.example", 443)]
    #[case(
        "http://docs.example:8443/a//",
        "http://docs.example:8443/a",
        "docs.example",
        8443
    )]
    #[case("http://[fd00:0::1]", "http://[fd00::1]", "fd00::1", 80)]
    fn has_one_form(
        #[case] entered: &str,
        #[case] text: &str,
        #[case] host: &str,
        #[case] port: u16,
    ) -> anyhow::Result<()> {
        let url: ServerUrl = entered.parse()?;
        assert_eq!(url.to_string(), text);
        assert_eq!(*url.host(), host.parse()?);
        assert_eq!(url.port().into_inner(), port);
        assert_eq!(url.is_https(), text.starts_with("https:"));
        Ok(())
    }

    #[rstest]
    #[case("")]
    #[case("docs.example")]
    #[case("ftp://docs.example")]
    #[case("data:text/plain,a")]
    #[case("https://docs..example")]
    #[case("https://docs.example:0")]
    #[case("https://alice@docs.example")]
    #[case("https://:made-up-secret@docs.example")]
    #[case("https://docs.example?a=b")]
    #[case("https://docs.example#a")]
    #[case("https://docs.example/a b")]
    #[case("https://docs.example/a\nb")]
    #[case("https://docs.example/a\u{7f}b")]
    fn refuses_other_addresses(#[case] entered: &str) {
        assert!(entered.parse::<ServerUrl>().is_err());
    }

    /// Otherwise it would be saved, and refused when it is read again.
    #[test]
    fn limits_the_length_of_its_text() {
        let with_path = |path: &str| format!("https://docs.example/{path}").parse::<ServerUrl>();
        let left = MAX_BYTES - "https://docs.example/".len();
        assert!(with_path(&"a".repeat(left)).is_ok());
        assert!(with_path(&"a".repeat(left + 1)).is_err());
        assert!(with_path(&"\u{e9}".repeat(left / 2)).is_err());
    }
}
