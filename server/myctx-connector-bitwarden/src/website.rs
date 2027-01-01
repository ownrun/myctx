//! The websites of a login.

use url::{Host, Url};

/// Websites and apps. Other addresses can have a secret in the place of the host, such as `steam://` with the secret
/// for one-time codes.
const SCHEMES: [&str; 4] = ["http", "https", "androidapp", "iosapp"];

/// Only the scheme, host and port. Paths, queries and user names in an address can hold passwords, links to reset
/// one or tokens. Returns `None` for a text that is no address of a website or app.
pub(crate) fn website(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let url = Url::parse(raw)
        .ok()
        .filter(Url::has_host)
        .or_else(|| without_scheme(raw))
        .filter(|url| SCHEMES.contains(&url.scheme()))?;
    let host = url.host_str().filter(|host| !host.is_empty())?;
    let port = url
        .port()
        .map_or_else(String::new, |port| format!(":{port}"));
    Some(format!("{}://{host}{port}", url.scheme()))
}

/// People also save `example.com` or `example.com:8443/login`. A single word or number could be a password in the
/// wrong field.
fn without_scheme(raw: &str) -> Option<Url> {
    let url = Url::parse(&format!("https://{raw}")).ok()?;
    let is_host = match url.host()? {
        Host::Domain(name) => name.trim_matches('.').contains('.'),
        // The parser also makes an IP address from a number.
        Host::Ipv4(ip) => raw.split(['/', '\\', '?', '#', ':']).next()? == ip.to_string(),
        Host::Ipv6(_) => true,
    };
    // An `@` is more likely from an email address or a password. The parser drops an empty user name and password, and
    // what it skips before the host.
    let is_dropped = |c: char| matches!(c, '/' | '\\' | ':') || c.is_control() || c.is_whitespace();
    let host = raw.trim_start_matches(is_dropped);
    let has_user = host.starts_with('@') || !url.username().is_empty() || url.password().is_some();
    (is_host && !has_user).then_some(url)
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
    #[case("https://bob:SE@CRET@example.com", "https://example.com")]
    #[case("example.com:8443/SECRET", "https://example.com:8443")]
    #[case("http://192.0.2.10:8080/SECRET", "http://192.0.2.10:8080")]
    #[case("http://[2001:db8::1]:8080", "http://[2001:db8::1]:8080")]
    #[case(
        "androidapp://com.example.shop?token=SECRET",
        "androidapp://com.example.shop"
    )]
    #[case("iosapp://com.example.shop/SECRET", "iosapp://com.example.shop")]
    #[case("192.0.2.10:8080/SECRET", "https://192.0.2.10:8080")]
    #[case("example.com/@alice", "https://example.com")]
    #[case("//example.com/@alice", "https://example.com")]
    #[case("example.com?email=alice@example.com", "https://example.com")]
    #[case("example.com#@alice", "https://example.com")]
    #[case("[2001:db8::1]:8080", "https://[2001:db8::1]:8080")]
    #[case("http://localhost:8080", "http://localhost:8080")]
    fn keeps_only_scheme_host_and_port(#[case] raw: &str, #[case] expected: &str) {
        assert_eq!(website(raw).as_deref(), Some(expected));
    }

    #[rstest]
    #[case("")]
    #[case("my SECRET note")]
    #[case("https://")]
    #[case("^https://.*SECRET$")]
    #[case("steam://SECRET")]
    #[case("myapp://SECRET")]
    #[case("otpauth://totp/Shop?secret=SECRET")]
    #[case("SECRET")]
    #[case("SECRET.")]
    #[case("sk_live_SECRET")]
    #[case("alice:12345")]
    #[case("12345678")]
    #[case("3221225994/192.0.2.10")]
    #[case("@SECRET.word")]
    #[case("/@SECRET.word")]
    #[case("\\@SECRET.word")]
    #[case("/\t/@SECRET.word")]
    #[case(":@SECRET.word")]
    #[case("@@SECRET.word")]
    #[case("/word@SECRET.word")]
    #[case("//word@SECRET.word")]
    #[case("\\\\word@SECRET.word")]
    #[case("word@SECRET.word")]
    #[case(":word@SECRET.word")]
    #[case("mailto:alice@example.com")]
    fn leaves_out_what_is_no_address(#[case] raw: &str) {
        assert_eq!(website(raw), None);
    }
}
