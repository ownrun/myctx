use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use myctx_core::net::is_non_public_ip;
use tokio::time::timeout;

/// Messages reach the user, so they never contain the resolved address.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ResolveError {
    #[error("DNS resolution for {0} timed out")]
    TimedOut(String),
    #[error("DNS resolution for {host} failed")]
    Lookup { host: String, source: io::Error },
    #[error("DNS resolution for {0} returned no addresses")]
    NoAddresses(String),
    #[error(
        "refusing to connect to private/reserved address for host {0:?} (add to sources.allowed_private_hosts if this is an intentional local server)"
    )]
    NonPublic(String),
}

/// Resolve a host that a user supplied. One non-public address refuses the whole host, unless it is
/// in `allowed_private_hosts`. Connect only to the returned addresses, or DNS rebinding gets past
/// the check.
pub(crate) async fn resolve_public_host(
    host: &str,
    port: u16,
    allowed_private_hosts: &[String],
    deadline: Duration,
) -> Result<Vec<SocketAddr>, ResolveError> {
    let addrs: Vec<SocketAddr> = timeout(deadline, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_elapsed| ResolveError::TimedOut(host.into()))?
        .map_err(|source| {
            tracing::warn!(%host, error = %source, "source host lookup failed");
            ResolveError::Lookup {
                host: host.into(),
                source,
            }
        })?
        .collect();
    if addrs.is_empty() {
        return Err(ResolveError::NoAddresses(host.into()));
    }

    let allow_private = allowed_private_hosts.iter().any(|allowed| {
        allowed
            .trim()
            .trim_matches(['[', ']'])
            .eq_ignore_ascii_case(host)
    });
    if !allow_private && let Some(addr) = addrs.iter().find(|addr| is_non_public_ip(addr.ip())) {
        tracing::warn!(%host, resolved_ip = %addr.ip(), "refusing source connection to non-public IP");
        return Err(ResolveError::NonPublic(host.into()));
    }
    Ok(addrs)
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
        }
    }

    #[rstest]
    #[case("127.0.0.1", "127.0.0.1")]
    #[case("::1", "[::1]")]
    #[case("LOCALHOST", " localhost ")]
    #[tokio::test]
    async fn returns_addresses_of_allowlisted_hosts(#[case] host: &str, #[case] allowed: &str) {
        let result = resolve_public_host(host, 1143, &[allowed.into()], DEADLINE).await;
        assert!(result.is_ok_and(|addrs| {
            addrs
                .iter()
                .all(|a| a.ip().is_loopback() && a.port() == 1143)
        }));
    }
}
