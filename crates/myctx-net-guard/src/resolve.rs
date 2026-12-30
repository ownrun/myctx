use std::net::SocketAddr;
use std::time::Duration;

use tokio::time::timeout;

use crate::{ConnectError, Host, HostName, Port, is_public_ip};

/// Resolve a host that a user supplied. One non-public address refuses the whole host, unless it is
/// in `allowed_private_hosts`. Connect only to the returned addresses, or DNS rebinding gets past
/// the check.
pub(crate) async fn resolve_allowed(
    host: &Host,
    port: Port,
    allowed_private_hosts: &[Host],
    time_limit: Duration,
) -> Result<Vec<SocketAddr>, ConnectError> {
    let addrs = match host {
        Host::Ip(ip) => vec![SocketAddr::new(*ip, port.into_inner())],
        Host::Name(name) => look_up(name, port, time_limit).await?,
    };
    refuse_private(host, addrs, allowed_private_hosts)
}

async fn look_up(
    name: &HostName,
    port: Port,
    time_limit: Duration,
) -> Result<Vec<SocketAddr>, ConnectError> {
    let lookup = tokio::net::lookup_host((name.as_ref(), port.into_inner()));
    let addrs = timeout(time_limit, lookup)
        .await
        .map_err(|_elapsed| {
            tracing::warn!(host = %name, "host lookup timed out");
            ConnectError::TimedOut
        })?
        .map_err(|source| {
            tracing::warn!(host = %name, error = %source, "host lookup failed");
            ConnectError::Lookup(source)
        })?
        .collect();
    Ok(addrs)
}

fn refuse_private(
    host: &Host,
    addrs: Vec<SocketAddr>,
    allowed_private_hosts: &[Host],
) -> Result<Vec<SocketAddr>, ConnectError> {
    if addrs.is_empty() {
        return Err(ConnectError::NoAddresses);
    }

    if !allowed_private_hosts.contains(host)
        && let Some(addr) = addrs.iter().find(|addr| !is_public_ip(addr.ip()))
    {
        tracing::warn!(%host, resolved_ip = %addr.ip(), "refusing connection to non-public IP");
        return Err(ConnectError::NonPublic(host.clone()));
    }
    Ok(addrs)
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    const TIME_LIMIT: Duration = Duration::from_secs(10);

    #[rstest]
    #[case("127.0.0.1")]
    #[case("::1")]
    #[case("::ffff:127.0.0.1")]
    #[case("localhost")]
    #[tokio::test]
    async fn refuses_private_hosts_without_naming_the_address(
        #[case] entered: &str,
    ) -> anyhow::Result<()> {
        let host = entered.parse()?;
        let result = resolve_allowed(
            &host,
            Port::try_new(1)?,
            &["other.example".parse()?],
            TIME_LIMIT,
        )
        .await;
        assert!(matches!(&result, Err(ConnectError::NonPublic(refused)) if *refused == host));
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
    ) -> anyhow::Result<()> {
        let result = resolve_allowed(
            &host.parse()?,
            Port::try_new(1)?,
            &[allowed.parse()?],
            TIME_LIMIT,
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
    fn one_private_address_refuses_the_whole_host(#[case] ips: &[[u8; 4]]) -> anyhow::Result<()> {
        let addrs: Vec<SocketAddr> = ips.iter().map(|ip| (*ip, 993).into()).collect();
        let host = "mail.example".parse()?;
        assert!(matches!(
            refuse_private(&host, addrs.clone(), &[]),
            Err(ConnectError::NonPublic(_))
        ));
        let allowed = refuse_private(&host, addrs.clone(), std::slice::from_ref(&host));
        assert!(allowed.is_ok_and(|checked| checked == addrs));
        Ok(())
    }

    #[test]
    fn public_addresses_need_no_permission() -> anyhow::Result<()> {
        let addrs: Vec<SocketAddr> = vec![([1, 1, 1, 1], 993).into(), ([8, 8, 8, 8], 993).into()];
        let result = refuse_private(&"mail.example".parse()?, addrs.clone(), &[]);
        assert!(result.is_ok_and(|checked| checked == addrs));
        Ok(())
    }

    #[test]
    fn host_without_addresses_is_an_error() -> anyhow::Result<()> {
        let result = refuse_private(
            &"mail.example".parse()?,
            Vec::new(),
            &["mail.example".parse()?],
        );
        assert!(matches!(result, Err(ConnectError::NoAddresses)));
        Ok(())
    }
}
