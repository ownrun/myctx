use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};

/// Whether `ip` is outside the public internet: private, loopback, link-local, Tailscale/CGNAT,
/// multicast, or otherwise special-purpose in the IANA registries. Ranges that embed or tunnel to
/// an IPv4 address are refused whole.
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => NON_PUBLIC_IPV4_NETS.iter().any(|net| net.contains(&ip)),
        IpAddr::V6(ip) => NON_PUBLIC_IPV6_NETS.iter().any(|net| net.contains(&ip)),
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

const NON_PUBLIC_IPV6_NETS: &[Ipv6Net] = &[
    // ::/96 (deprecated IPv4-compatible, includes unspecified :: and loopback ::1)
    Ipv6Net::new_assert(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), 96),
    // ::ffff:0:0:0/96 (IPv4-translated addresses, RFC 2765)
    Ipv6Net::new_assert(Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0, 0), 96),
    // 64:ff9b::/96 (NAT64 well-known prefix, RFC 6052)
    Ipv6Net::new_assert(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
    // 64:ff9b:1::/48 (NAT64 local-use prefix, RFC 8215)
    Ipv6Net::new_assert(Ipv6Addr::new(0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 0), 48),
    // 100::/64 (discard-only prefix, RFC 6666)
    Ipv6Net::new_assert(Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0), 64),
    // 100:0:0:1::/64 (dummy prefix, RFC 9780)
    Ipv6Net::new_assert(Ipv6Addr::new(0x0100, 0, 0, 1, 0, 0, 0, 0), 64),
    // 2001::/23 (IETF protocol assignments, RFC 2928, includes Teredo and benchmarking)
    Ipv6Net::new_assert(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    // 2001:db8::/32 (documentation, RFC 3849)
    Ipv6Net::new_assert(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0), 32),
    // 2002::/16 (6to4 tunneling, RFC 3056)
    Ipv6Net::new_assert(Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    // 3fff::/20 (documentation, RFC 9637)
    Ipv6Net::new_assert(Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
    // 5f00::/16 (Segment Routing SIDs, RFC 9602)
    Ipv6Net::new_assert(Ipv6Addr::new(0x5f00, 0, 0, 0, 0, 0, 0, 0), 16),
    // fc00::/7 (Unique Local)
    Ipv6Net::new_assert(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    // fe80::/10 (Link-Local)
    Ipv6Net::new_assert(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    // fec0::/10 (Deprecated Site-Local)
    Ipv6Net::new_assert(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0), 10),
    // ff00::/8 (Multicast)
    Ipv6Net::new_assert(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
];

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    // Private / loopback / link-local IPv4
    #[case::v4_loopback("127.0.0.1", true)]
    #[case::v4_rfc1918_10("10.0.0.5", true)]
    #[case::v4_rfc1918_172("172.16.0.1", true)]
    #[case::v4_rfc1918_192("192.168.1.10", true)]
    #[case::v4_link_local("169.254.169.254", true)]
    // 100.64.0.0/10 boundaries (CGNAT / Tailscale)
    #[case::v4_below_cgnat("100.63.255.255", false)]
    #[case::v4_cgnat_start("100.64.0.0", true)]
    #[case::v4_cgnat_mid("100.64.0.10", true)]
    #[case::v4_cgnat_end("100.127.255.255", true)]
    #[case::v4_above_cgnat("100.128.0.0", false)]
    // Special-purpose IPv4 special-purpose prefixes
    #[case::v4_ietf_protocol("192.0.0.1", true)]
    #[case::v4_6to4_relay("192.88.99.1", true)]
    #[case::v4_benchmark("198.18.0.1", true)]
    #[case::v4_multicast("224.0.0.1", true)]
    #[case::v4_reserved("240.0.0.1", true)]
    // Special-purpose IPv6 special-purpose prefixes
    #[case::v6_loopback("::1", true)]
    #[case::v6_ula("fc00::1", true)]
    #[case::v6_link_local("fe80::1", true)]
    #[case::v6_site_local("fec0::1", true)]
    #[case::v6_mapped_loopback("::ffff:127.0.0.1", true)]
    #[case::v6_v4compat_private("::10.0.0.1", true)]
    #[case::v6_nat64_well_known("64:ff9b::127.0.0.1", true)]
    #[case::v6_nat64_local("64:ff9b:1::1", true)]
    #[case::v6_discard("100::1", true)]
    #[case::v6_teredo("2001::1", true)]
    #[case::v6_dummy("100:0:0:1::1", true)]
    #[case::v6_benchmark("2001:2::1", true)]
    #[case::v6_orchid("2001:10::1", true)]
    #[case::v6_ietf_protocol_end("2001:1ff:ffff::1", true)]
    #[case::v6_above_ietf_protocol("2001:200::1", false)]
    #[case::v6_documentation_2024("3fff:fff::1", true)]
    #[case::v6_above_documentation_2024("3fff:1000::1", false)]
    #[case::v6_segment_routing("5f00::1", true)]
    #[case::v6_multicast("ff02::1", true)]
    #[case::v6_mapped_public("::ffff:8.8.8.8", false)]
    #[case::v6_documentation("2001:db8::1", true)]
    #[case::v6_6to4("2002:7f00:1::1", true)]
    // Public IPs (e.g. Gmail / Fastmail / Google IPv6)
    #[case::v4_public_gmail("142.250.185.109", false)]
    #[case::v4_public_fastmail("66.111.4.130", false)]
    #[case::v6_public_gmail("2607:f8b0:4005:80b::2005", false)]
    #[case::v6_public_google_dns("2001:4860:4860::8888", false)]
    fn non_public_ip_cases(#[case] ip: IpAddr, #[case] expected: bool) {
        assert_eq!(is_non_public_ip(ip), expected);
    }
}
