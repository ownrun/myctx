use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;

use nutype::nutype;
use rustls_pki_types::DnsName;
use serde::Deserialize;

/// Where a person wants to connect. Two spellings of the same host are equal.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum Host {
    /// IPv4 or IPv6. It needs no lookup.
    Ip(IpAddr),
    Name(HostName),
}

/// A name to look up, in lower case, by the same rules as a name for TLS. Only the lookup shows whether it exists.
#[nutype(
    sanitize(trim, with = |name: String| name.to_ascii_lowercase()),
    validate(with = check_name, error = InvalidHost),
    derive(Clone, Debug, PartialEq, Eq, Display, AsRef)
)]
pub struct HostName(String);

fn check_name(name: &str) -> Result<(), InvalidHost> {
    DnsName::try_from_str(name)
        .map(|_valid| ())
        .map_err(|_no_reason| InvalidHost(name.to_owned()))
}

/// The port of a server, never 0.
#[nutype(
    validate(greater_or_equal = 1),
    derive(Clone, Copy, Debug, PartialEq, Eq, Display)
)]
pub struct Port(u16);

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is not a host: it must be a name or an IP address")]
pub struct InvalidHost(String);

impl FromStr for Host {
    type Err = InvalidHost;

    /// An IPv6 address may have the brackets that it has in a URL.
    fn from_str(entered: &str) -> Result<Self, InvalidHost> {
        let host = entered.trim();
        let in_brackets = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'));
        if let Some(ip) = in_brackets {
            return ip
                .parse::<Ipv6Addr>()
                .map(|ip| Self::Ip(ip.into()))
                .map_err(|_not_ipv6| InvalidHost(host.to_owned()));
        }
        host.parse()
            .map(Self::Ip)
            .or_else(|_a_name| HostName::try_new(host).map(Self::Name))
    }
}

impl TryFrom<String> for Host {
    type Error = InvalidHost;

    fn try_from(entered: String) -> Result<Self, InvalidHost> {
        entered.parse()
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::Name(name) => name.fmt(f),
        }
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::upper_case("Mail.Example", " mail.example ", true)]
    #[case::ipv6("fd00::1", "[fd00:0:0:0:0:0:0:1]", true)]
    #[case::ipv4("10.0.0.7", "10.0.0.7", true)]
    #[case::ends_with_a_dot("nas_1.my-home.example.", "NAS_1.my-home.example.", true)]
    #[case::one_word("nas", "nas", true)]
    #[case::other_name("mail.example", "example", false)]
    #[case::other_ip("fd00::1", "fd00::2", false)]
    fn spellings_of_one_host_are_equal(
        #[case] a: &str,
        #[case] b: &str,
        #[case] same: bool,
    ) -> anyhow::Result<()> {
        assert_eq!(a.parse::<Host>()? == b.parse()?, same);
        Ok(())
    }

    #[rstest]
    #[case("")]
    #[case("  ")]
    #[case("[]")]
    #[case("[mail.example]")]
    #[case("[10.0.0.7]")]
    #[case("]10.0.0.7[")]
    #[case("[[fd00::1]]")]
    #[case("[fd00::1")]
    #[case("[fd00::1]:993")]
    #[case("mail.example:993")]
    #[case("https://mail.example")]
    #[case("10.0.0.0/24")]
    #[case("*.example")]
    #[case("10.0.0.256")]
    #[case("10.0.0.7 10.0.0.8")]
    #[case("mail..example")]
    fn refuses_what_is_not_a_host(#[case] entered: &str) {
        assert_eq!(
            entered.parse::<Host>(),
            Err(InvalidHost(entered.trim().to_owned()))
        );
    }

    #[test]
    fn a_port_is_never_zero() {
        assert!(Port::try_new(0).is_err());
        assert!(Port::try_new(993).is_ok_and(|port| port.into_inner() == 993));
    }
}
