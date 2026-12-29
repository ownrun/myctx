use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::time::timeout;

use crate::is_non_public_ip;

/// Messages reach the user, so they never contain the resolved address.
#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    #[error("DNS resolution for {0} timed out")]
    TimedOut(String),
    #[error("DNS resolution for {host} failed")]
    Lookup { host: String, source: io::Error },
    #[error("DNS resolution for {0} returned no addresses")]
    NoAddresses(String),
    #[error(
        "refusing to connect to private/reserved address for host {0:?}. If this is intended, ask the administrator of the server to allow this host"
    )]
    NonPublic(String),
}

/// Resolve a host that a user supplied. One non-public address refuses the whole host, unless it is
/// in `allowed_private_hosts`. Connect only to the returned addresses, or DNS rebinding gets past
/// the check.
pub async fn resolve_public_host(
    host: &str,
    port: u16,
    allowed_private_hosts: &[String],
    deadline: Duration,
) -> Result<Vec<SocketAddr>, ResolveError> {
    let addrs: Vec<SocketAddr> = timeout(deadline, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_elapsed| ResolveError::TimedOut(host.into()))?
        .map_err(|source| {
            tracing::warn!(%host, error = %source, "host lookup failed");
            ResolveError::Lookup {
                host: host.into(),
                source,
            }
        })?
        .collect();
    check_addresses(host, addrs, allowed_private_hosts)
}

fn check_addresses(
    host: &str,
    addrs: Vec<SocketAddr>,
    allowed_private_hosts: &[String],
) -> Result<Vec<SocketAddr>, ResolveError> {
    if addrs.is_empty() {
        return Err(ResolveError::NoAddresses(host.into()));
    }

    let host_key = one_spelling(host);
    let allow_private = allowed_private_hosts
        .iter()
        .any(|allowed| one_spelling(allowed) == host_key);
    if !allow_private && let Some(addr) = addrs.iter().find(|addr| is_non_public_ip(addr.ip())) {
        tracing::warn!(%host, resolved_ip = %addr.ip(), "refusing connection to non-public IP");
        return Err(ResolveError::NonPublic(host.into()));
    }
    Ok(addrs)
}

/// An IPv6 address can be written in several ways, and a URL changes how the person wrote it.
fn one_spelling(host: &str) -> String {
    let host = host.trim().trim_matches(['[', ']']);
    host.parse::<IpAddr>()
        .map_or_else(|_a_name| host.to_ascii_lowercase(), |ip| ip.to_string())
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    const DEADLINE: Duration = Duration::from_secs(10);

    #[rstest]
    #[case("127.0.0.1")]
    #[case("::1")]
    #[case("::ffff:127.0.0.1")]
    #[case("localhost")]
    #[tokio::test]
    async fn refuses_private_hosts_without_naming_the_address(#[case] host: &str) {
        let result = resolve_public_host(host, 993, &["other.example".into()], DEADLINE).await;
        assert!(matches!(&result, Err(ResolveError::NonPublic(h)) if h == host));
        if host == "localhost" {
            let message = result.map_or_else(|e| e.to_string(), |_| String::new());
            assert!(
                !message.contains("127.0.0.1") && !message.contains("::1"),
                "{message}"
            );
            // The names of the settings are not known here.
            assert!(!message.contains("allowed_private_hosts"), "{message}");
            assert!(message.contains("ask the administrator"), "{message}");
        }
    }

    #[rstest]
    #[case("127.0.0.1", "127.0.0.1")]
    #[case("::1", "[::1]")]
    #[case("LOCALHOST", " localhost ")]
    #[case("::1", "0:0:0:0:0:0:0:1")]
    #[case("0:0:0:0:0:0:0:1", "[::1]")]
    #[tokio::test]
    async fn returns_addresses_of_allowlisted_hosts(#[case] host: &str, #[case] allowed: &str) {
        let result = resolve_public_host(host, 1143, &[allowed.into()], DEADLINE).await;
        assert!(result.is_ok_and(|addrs| {
            !addrs.is_empty()
                && addrs
                    .iter()
                    .all(|a| a.ip().is_loopback() && a.port() == 1143)
        }));
    }

    #[rstest]
    #[case(&[[1, 1, 1, 1], [10, 0, 0, 1]])]
    #[case(&[[10, 0, 0, 1], [1, 1, 1, 1]])]
    fn one_private_address_refuses_the_whole_host(#[case] ips: &[[u8; 4]]) {
        let addrs: Vec<SocketAddr> = ips.iter().map(|ip| (*ip, 993).into()).collect();
        let host = "mail.example";
        assert!(matches!(
            check_addresses(host, addrs.clone(), &[]),
            Err(ResolveError::NonPublic(_))
        ));
        let allowed = check_addresses(host, addrs.clone(), &[host.into()]);
        assert!(allowed.is_ok_and(|checked| checked == addrs));
    }

    #[test]
    fn public_addresses_need_no_permission() {
        let addrs: Vec<SocketAddr> = vec![([1, 1, 1, 1], 993).into(), ([8, 8, 8, 8], 993).into()];
        let result = check_addresses("mail.example", addrs.clone(), &[]);
        assert!(result.is_ok_and(|checked| checked == addrs));
    }

    #[test]
    fn host_without_addresses_is_an_error() {
        let result = check_addresses("mail.example", Vec::new(), &["mail.example".into()]);
        assert!(matches!(result, Err(ResolveError::NoAddresses(_))));
    }
}
