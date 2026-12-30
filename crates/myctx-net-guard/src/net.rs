use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};

/// Whether `ip` is on the public internet: not private, loopback, link-local, Tailscale/CGNAT,
/// multicast, or otherwise special-purpose in the IANA registries. An IPv4 address that is written
/// as IPv6, such as `::ffff:10.0.0.7`, counts as IPv4. Other ranges that embed or tunnel to one are refused whole.
/// It does not know our own network: a device there with a public IPv6 address counts as public.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => !NON_PUBLIC_IPV4_NETS.iter().any(|net| net.contains(&ip)),
        IpAddr::V6(ip) => {
            GLOBAL_UNICAST_IPV6_NET.contains(&ip)
                && !NON_PUBLIC_IPV6_NETS.iter().any(|net| net.contains(&ip))
        }
    }
}

const NON_PUBLIC_IPV4_NETS: &[Ipv4Net] = &[
    // 0.0.0.0/8 ("this network", includes unspecified 0.0.0.0)
    Ipv4Net::new_assert(Ipv4Addr::new(0, 0, 0, 0), 8),
    // 10.0.0.0/8 (RFC 1918 private)
    Ipv4Net::new_assert(Ipv4Addr::new(10, 0, 0, 0), 8),
    // 100.64.0.0/10 (Carrier-Grade NAT & Tailscale, RFC 6598)
    Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10),
    // 127.0.0.0/8 (loopback)
    Ipv4Net::new_assert(Ipv4Addr::new(127, 0, 0, 0), 8),
    // 169.254.0.0/16 (link-local)
    Ipv4Net::new_assert(Ipv4Addr::new(169, 254, 0, 0), 16),
    // 172.16.0.0/12 (RFC 1918 private)
    Ipv4Net::new_assert(Ipv4Addr::new(172, 16, 0, 0), 12),
    // 192.0.0.0/24 (IETF protocol assignments, RFC 6890)
    Ipv4Net::new_assert(Ipv4Addr::new(192, 0, 0, 0), 24),
    // 192.0.2.0/24 (TEST-NET-1 documentation, RFC 5737)
    Ipv4Net::new_assert(Ipv4Addr::new(192, 0, 2, 0), 24),
    // 192.88.99.0/24 (6to4 relay anycast, RFC 6890)
    Ipv4Net::new_assert(Ipv4Addr::new(192, 88, 99, 0), 24),
    // 192.168.0.0/16 (RFC 1918 private)
    Ipv4Net::new_assert(Ipv4Addr::new(192, 168, 0, 0), 16),
    // 198.18.0.0/15 (benchmarking, RFC 2544)
    Ipv4Net::new_assert(Ipv4Addr::new(198, 18, 0, 0), 15),
    // 198.51.100.0/24 (TEST-NET-2 documentation, RFC 5737)
    Ipv4Net::new_assert(Ipv4Addr::new(198, 51, 100, 0), 24),
    // 203.0.113.0/24 (TEST-NET-3 documentation, RFC 5737)
    Ipv4Net::new_assert(Ipv4Addr::new(203, 0, 113, 0), 24),
    // 224.0.0.0/4 (multicast)
    Ipv4Net::new_assert(Ipv4Addr::new(224, 0, 0, 0), 4),
    // 240.0.0.0/4 (reserved + limited broadcast 255.255.255.255)
    Ipv4Net::new_assert(Ipv4Addr::new(240, 0, 0, 0), 4),
];

/// The only block IANA assigns public IPv6 addresses from. Everything outside it is refused, so a
/// newly reserved range there needs no change here.
const GLOBAL_UNICAST_IPV6_NET: Ipv6Net =
    Ipv6Net::new_assert(Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);

/// Special-purpose ranges inside [`GLOBAL_UNICAST_IPV6_NET`].
const NON_PUBLIC_IPV6_NETS: &[Ipv6Net] = &[
    // 2001::/23 (IETF protocol assignments, RFC 2928, includes Teredo and benchmarking)
    Ipv6Net::new_assert(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    // 2001:db8::/32 (documentation, RFC 3849)
    Ipv6Net::new_assert(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0), 32),
    // 2002::/16 (6to4 tunneling, RFC 3056)
    Ipv6Net::new_assert(Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    // 3fff::/20 (documentation, RFC 9637)
    Ipv6Net::new_assert(Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
];

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    // Private / loopback / link-local IPv4
    #[case::v4_loopback("127.0.0.1", false)]
    #[case::v4_rfc1918_10("10.0.0.5", false)]
    #[case::v4_rfc1918_172("172.16.0.1", false)]
    #[case::v4_rfc1918_192("192.168.1.10", false)]
    #[case::v4_link_local("169.254.169.254", false)]
    // 100.64.0.0/10 boundaries (CGNAT / Tailscale)
    #[case::v4_below_cgnat("100.63.255.255", true)]
    #[case::v4_cgnat_start("100.64.0.0", false)]
    #[case::v4_cgnat_mid("100.64.0.10", false)]
    #[case::v4_cgnat_end("100.127.255.255", false)]
    #[case::v4_above_cgnat("100.128.0.0", true)]
    // Special-purpose IPv4 prefixes
    #[case::v4_ietf_protocol("192.0.0.1", false)]
    #[case::v4_6to4_relay("192.88.99.1", false)]
    #[case::v4_benchmark("198.18.0.1", false)]
    #[case::v4_multicast("224.0.0.1", false)]
    #[case::v4_reserved("240.0.0.1", false)]
    // Special-purpose IPv6 prefixes
    #[case::v6_unspecified("::", false)]
    #[case::v6_loopback("::1", false)]
    #[case::v6_ula("fc00::1", false)]
    #[case::v6_link_local("fe80::1", false)]
    #[case::v6_site_local("fec0::1", false)]
    #[case::v6_mapped_loopback("::ffff:127.0.0.1", false)]
    #[case::v6_v4compat_private("::10.0.0.1", false)]
    #[case::v6_nat64_well_known("64:ff9b::127.0.0.1", false)]
    #[case::v6_nat64_local("64:ff9b:1::1", false)]
    #[case::v6_discard("100::1", false)]
    #[case::v6_teredo("2001::1", false)]
    #[case::v6_dummy("100:0:0:1::1", false)]
    #[case::v6_benchmark("2001:2::1", false)]
    #[case::v6_orchid("2001:10::1", false)]
    #[case::v6_ietf_protocol_end("2001:1ff:ffff::1", false)]
    #[case::v6_above_ietf_protocol("2001:200::1", true)]
    #[case::v6_documentation_2024("3fff:fff::1", false)]
    #[case::v6_above_documentation_2024("3fff:1000::1", true)]
    #[case::v6_segment_routing("5f00::1", false)]
    #[case::v6_below_global_unicast("1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false)]
    #[case::v6_global_unicast_start("2000::", true)]
    #[case::v6_global_unicast_end("3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true)]
    #[case::v6_above_global_unicast("4000::", false)]
    #[case::v6_multicast("ff02::1", false)]
    #[case::v6_mapped_public("::ffff:8.8.8.8", true)]
    #[case::v6_documentation("2001:db8::1", false)]
    #[case::v6_6to4("2002:7f00:1::1", false)]
    // Public IPs (e.g. Gmail / Fastmail / Google IPv6)
    #[case::v4_public_gmail("142.250.185.109", true)]
    #[case::v4_public_fastmail("66.111.4.130", true)]
    #[case::v6_public_gmail("2607:f8b0:4005:80b::2005", true)]
    #[case::v6_public_google_dns("2001:4860:4860::8888", true)]
    fn public_ip_cases(#[case] ip: IpAddr, #[case] expected: bool) {
        assert_eq!(is_public_ip(ip), expected);
    }

    /// The neighbours below and above a range are public, except where there is none or another refused range.
    #[rstest]
    #[case::v4_this_network(None, "0.0.0.0", "0.255.255.255", Some("1.0.0.0"))]
    #[case::v4_10(Some("9.255.255.255"), "10.0.0.0", "10.255.255.255", Some("11.0.0.0"))]
    #[case::v4_cgnat(
        Some("100.63.255.255"),
        "100.64.0.0",
        "100.127.255.255",
        Some("100.128.0.0")
    )]
    #[case::v4_loopback(
        Some("126.255.255.255"),
        "127.0.0.0",
        "127.255.255.255",
        Some("128.0.0.0")
    )]
    #[case::v4_link_local(
        Some("169.253.255.255"),
        "169.254.0.0",
        "169.254.255.255",
        Some("169.255.0.0")
    )]
    #[case::v4_172(
        Some("172.15.255.255"),
        "172.16.0.0",
        "172.31.255.255",
        Some("172.32.0.0")
    )]
    #[case::v4_ietf_protocol(
        Some("191.255.255.255"),
        "192.0.0.0",
        "192.0.0.255",
        Some("192.0.1.0")
    )]
    #[case::v4_documentation_1(Some("192.0.1.255"), "192.0.2.0", "192.0.2.255", Some("192.0.3.0"))]
    #[case::v4_6to4_relay(
        Some("192.88.98.255"),
        "192.88.99.0",
        "192.88.99.255",
        Some("192.88.100.0")
    )]
    #[case::v4_192(
        Some("192.167.255.255"),
        "192.168.0.0",
        "192.168.255.255",
        Some("192.169.0.0")
    )]
    #[case::v4_benchmark(
        Some("198.17.255.255"),
        "198.18.0.0",
        "198.19.255.255",
        Some("198.20.0.0")
    )]
    #[case::v4_documentation_2(
        Some("198.51.99.255"),
        "198.51.100.0",
        "198.51.100.255",
        Some("198.51.101.0")
    )]
    #[case::v4_documentation_3(
        Some("203.0.112.255"),
        "203.0.113.0",
        "203.0.113.255",
        Some("203.0.114.0")
    )]
    #[case::v4_multicast(Some("223.255.255.255"), "224.0.0.0", "239.255.255.255", None)]
    #[case::v4_reserved(None, "240.0.0.0", "255.255.255.255", None)]
    #[case::v6_ietf_protocol(
        Some("2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        "2001::",
        "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
        Some("2001:200::")
    )]
    #[case::v6_documentation(
        Some("2001:db7:ffff:ffff:ffff:ffff:ffff:ffff"),
        "2001:db8::",
        "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
        Some("2001:db9::")
    )]
    #[case::v6_6to4(
        Some("2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        "2002::",
        "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        Some("2003::")
    )]
    #[case::v6_documentation_2024(
        Some("3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        "3fff::",
        "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff",
        Some("3fff:1000::")
    )]
    fn refuses_exactly_the_range(
        #[case] below: Option<&str>,
        #[case] first: IpAddr,
        #[case] last: IpAddr,
        #[case] above: Option<&str>,
    ) -> anyhow::Result<()> {
        assert!(!is_public_ip(first) && !is_public_ip(last));
        [below, above].into_iter().flatten().try_for_each(|ip| {
            assert!(is_public_ip(ip.parse()?), "{ip}");
            Ok(())
        })
    }
}
