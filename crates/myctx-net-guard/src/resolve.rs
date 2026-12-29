use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::time::timeout;

use crate::{Host, HostName, Port, is_public_ip};

/// Messages reach the user, so they never contain the resolved address.
#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    #[error("DNS resolution for {0} timed out")]
    TimedOut(HostName),
    #[error("DNS resolution for {host} failed")]
    Lookup { host: HostName, source: io::Error },
    #[error("DNS resolution for {0} returned no addresses")]
    NoAddresses(Host),
    #[error(
        "refusing to connect to private/reserved address for host {0}. If this is intended, ask the administrator of the server to allow this host"
    )]
    NonPublic(Host),
}

/// Resolve a host that a user supplied. One non-public address refuses the whole host, unless it is
/// in `allowed_private_hosts`. Connect only to the returned addresses, or DNS rebinding gets past
/// the check.
pub async fn resolve_public_host(
    host: &Host,
    port: Port,
    allowed_private_hosts: &[Host],
    deadline: Duration,
) -> Result<Vec<SocketAddr>, ResolveError> {
    let addrs = match host {
        Host::Ip(ip) => vec![SocketAddr::new(*ip, port.into_inner())],
        Host::Name(name) => look_up(name, port, deadline).await?,
    };
    check_addresses(host, addrs, allowed_private_hosts)
}

async fn look_up(
    name: &HostName,
    port: Port,
    deadline: Duration,
) -> Result<Vec<SocketAddr>, ResolveError> {
    let lookup = tokio::net::lookup_host((name.as_ref(), port.into_inner()));
    let addrs = timeout(deadline, lookup)
        .await
        .map_err(|_elapsed| ResolveError::TimedOut(name.clone()))?
        .map_err(|source| {
            tracing::warn!(host = %name, error = %source, "host lookup failed");
            ResolveError::Lookup {
                host: name.clone(),
                source,
            }
        })?
        .collect();
    Ok(addrs)
}

fn check_addresses(
    host: &Host,
    addrs: Vec<SocketAddr>,
    allowed_private_hosts: &[Host],
) -> Result<Vec<SocketAddr>, ResolveError> {
    if addrs.is_empty() {
        return Err(ResolveError::NoAddresses(host.clone()));
    }

    if !allowed_private_hosts.contains(host)
        && let Some(addr) = addrs.iter().find(|addr| !is_public_ip(addr.ip()))
    {
        tracing::warn!(%host, resolved_ip = %addr.ip(), "refusing connection to non-public IP");
        return Err(ResolveError::NonPublic(host.clone()));
    }
    Ok(addrs)
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use rstest::rstest;

    use super::*;

    const DEADLINE: Duration = Duration::from_secs(10);

    #[rstest]
    #[case("127.0.0.1")]
    #[case("::1")]
    #[case("::ffff:127.0.0.1")]
    #[case("localhost")]
    #[tokio::test]
    async fn refuses_private_hosts_without_naming_the_address(
        #[case] entered: &str,
    ) -> Result<(), Box<dyn Error>> {
        let host = entered.parse()?;
        let result = resolve_public_host(
            &host,
            Port::try_new(1)?,
            &["other.example".parse()?],
            DEADLINE,
        )
        .await;
        assert!(matches!(&result, Err(ResolveError::NonPublic(refused)) if *refused == host));
        if entered == "localhost" {
            let message = result.map_or_else(|e| e.to_string(), |_| String::new());
            assert!(
                !message.contains("127.0.0.1") && !message.contains("::1"),
                "{message}"
            );
            // The names of the settings are not known here.
            assert!(!message.contains("allowed_private_hosts"), "{message}");
            assert!(message.contains("ask the administrator"), "{message}");
        }
        Ok(())
    }

    #[rstest]
    #[case("127.0.0.1", "127.0.0.1")]
    #[case("::1", "[::1]")]
    #[case("LOCALHOST", " localhost ")]
    #[case("::1", "0:0:0:0:0:0:0:1")]
    #[case("0:0:0:0:0:0:0:1", "[::1]")]
    #[tokio::test]
    async fn returns_addresses_of_allowlisted_hosts(
        #[case] host: &str,
        #[case] allowed: &str,
    ) -> Result<(), Box<dyn Error>> {
        let result = resolve_public_host(
            &host.parse()?,
            Port::try_new(1)?,
            &[allowed.parse()?],
            DEADLINE,
        )
        .await;
        assert!(result.is_ok_and(|addrs| {
            !addrs.is_empty() && addrs.iter().all(|a| a.ip().is_loopback() && a.port() == 1)
        }));
        Ok(())
    }

    #[rstest]
    #[case(&[[1, 1, 1, 1], [10, 0, 0, 1]])]
    #[case(&[[10, 0, 0, 1], [1, 1, 1, 1]])]
    fn one_private_address_refuses_the_whole_host(
        #[case] ips: &[[u8; 4]],
    ) -> Result<(), Box<dyn Error>> {
        let addrs: Vec<SocketAddr> = ips.iter().map(|ip| (*ip, 993).into()).collect();
        let host = "mail.example".parse()?;
        assert!(matches!(
            check_addresses(&host, addrs.clone(), &[]),
            Err(ResolveError::NonPublic(_))
        ));
        let allowed = check_addresses(&host, addrs.clone(), std::slice::from_ref(&host));
        assert!(allowed.is_ok_and(|checked| checked == addrs));
        Ok(())
    }

    #[test]
    fn public_addresses_need_no_permission() -> Result<(), Box<dyn Error>> {
        let addrs: Vec<SocketAddr> = vec![([1, 1, 1, 1], 993).into(), ([8, 8, 8, 8], 993).into()];
        let result = check_addresses(&"mail.example".parse()?, addrs.clone(), &[]);
        assert!(result.is_ok_and(|checked| checked == addrs));
        Ok(())
    }

    #[test]
    fn host_without_addresses_is_an_error() -> Result<(), Box<dyn Error>> {
        let result = check_addresses(
            &"mail.example".parse()?,
            Vec::new(),
            &["mail.example".parse()?],
        );
        assert!(matches!(result, Err(ResolveError::NoAddresses(_))));
        Ok(())
    }
}
