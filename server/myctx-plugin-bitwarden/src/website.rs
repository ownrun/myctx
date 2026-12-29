//! The websites of a login.

use url::Url;

/// Only the scheme, host and port. Paths, queries and user names in an address can hold passwords, links to reset
/// one or tokens. Returns `None` for a text that is no address.
pub(crate) fn website(raw: &str) -> Option<String> {
    let raw = raw.trim();
    // People also save `example.com` or `example.com:8443/login`, which reads like a scheme.
    let has_scheme = raw.split('/').next()?.ends_with(':');
    let with_scheme = (!has_scheme).then(|| format!("https://{raw}"));
    let url = [Some(raw), with_scheme.as_deref()]
        .into_iter()
        .flatten()
        .filter_map(|address| Url::parse(address).ok())
        .find(|url| url.host_str().is_some_and(|host| !host.is_empty()))?;
    let port = url
        .port()
        .map_or_else(String::new, |port| format!(":{port}"));
    Some(format!("{}://{}{port}", url.scheme(), url.host_str()?))
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case(
        "https://bob:SECRET@login.example.com/reset/SECRET?code=SECRET#SECRET",
        "https://login.example.com"
    )]
    #[case("bob:SECRET@example.com/SECRET", "https://example.com")]
    #[case("bob:SE@CRET@example.com", "https://example.com")]
    #[case("example.com:8443/SECRET", "https://example.com:8443")]
    #[case("http://192.0.2.10:8080/SECRET", "http://192.0.2.10:8080")]
    #[case("http://[2001:db8::1]:8080", "http://[2001:db8::1]:8080")]
    #[case(
        "androidapp://com.example.shop?token=SECRET",
        "androidapp://com.example.shop"
    )]
    #[case("otpauth://totp/Shop?secret=SECRET", "otpauth://totp")]
    fn keeps_only_scheme_host_and_port(#[case] raw: &str, #[case] expected: &str) {
        assert_eq!(website(raw).as_deref(), Some(expected));
    }

    #[rstest]
    #[case("")]
    #[case("my SECRET note")]
    #[case("https://")]
    #[case("^https://.*SECRET$")]
    fn leaves_out_what_is_no_address(#[case] raw: &str) {
        assert_eq!(website(raw), None);
    }
}
