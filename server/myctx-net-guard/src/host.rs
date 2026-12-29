use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroU16;

use serde::Deserialize;

/// Where a person wants to connect. Two spellings of the same host are equal.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(from = "String")]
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

impl From<&str> for Host {
    /// An IPv6 address may have the brackets that it has in a URL.
    fn from(entered: &str) -> Self {
        let entered = entered.trim().trim_matches(['[', ']']);
        entered.parse().map_or_else(
            |_a_name| Self::Name(HostName(entered.to_ascii_lowercase())),
            Self::Ip,
        )
    }
}

impl From<String> for Host {
    fn from(entered: String) -> Self {
        entered.as_str().into()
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
    fn spellings_of_one_host_are_equal(#[case] a: &str, #[case] b: &str, #[case] same: bool) {
        assert_eq!(Host::from(a) == Host::from(b), same);
    }

    #[test]
    fn a_port_is_never_zero() {
        assert_eq!(Port::new(0), None);
        assert_eq!(Port::new(993).map(|port| port.0.get()), Some(993));
    }
}
