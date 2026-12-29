use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroU16;
use std::str::FromStr;

use serde::Deserialize;

/// Where a person wants to connect. Two spellings of the same host are equal.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum Host {
    /// IPv4 or IPv6. It needs no lookup.
    Ip(IpAddr),
    Name(HostName),
}

/// A name to look up, in lower case. Only the lookup shows whether it exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostName(pub(crate) String);

/// The port of a server, never 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Port(pub(crate) NonZeroU16);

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
                .map_err(|_not_ipv6| InvalidHost(entered.to_owned()));
        }
        if host.is_empty() || host.contains(['[', ']']) {
            return Err(InvalidHost(entered.to_owned()));
        }
        Ok(host.parse().map_or_else(
            |_a_name| Self::Name(HostName(host.to_ascii_lowercase())),
            Self::Ip,
        ))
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

impl fmt::Display for HostName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Port {
    pub fn new(port: u16) -> Option<Self> {
        NonZeroU16::new(port).map(Self)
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
    #[case::other_name("mail.example", "example", false)]
    #[case::other_ip("fd00::1", "fd00::2", false)]
    fn spellings_of_one_host_are_equal(
        #[case] a: &str,
        #[case] b: &str,
        #[case] same: bool,
    ) -> Result<(), InvalidHost> {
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
    fn refuses_what_is_not_a_host(#[case] entered: &str) {
        assert_eq!(
            entered.parse::<Host>(),
            Err(InvalidHost(entered.to_owned()))
        );
    }

    #[test]
    fn a_port_is_never_zero() {
        assert_eq!(Port::new(0), None);
        assert_eq!(Port::new(993).map(|port| port.0.get()), Some(993));
    }
}
