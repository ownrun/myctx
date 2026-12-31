use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use futures_util::StreamExt as _;
use futures_util::stream::FuturesUnordered;
use reqwest::redirect::Policy;
use reqwest::{Client, ClientBuilder, Url};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::resolve::resolve_allowed;
use crate::{Host, HostName, Port};

const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);
/// As in the HTTP client.
const NEXT_ADDRESS_AFTER: Duration = Duration::from_millis(300);

/// Messages reach the user, so they never contain the resolved address. They name the host for whoever reads the log.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error("the URL has no valid host and port")]
    InvalidUrl,
    #[error("the address must start with https, unless its host is an allowed private host")]
    NotHttps,
    #[error("could not look up {host}: check its name")]
    Lookup { host: HostName, source: io::Error },
    #[error(
        "refusing to connect to private/reserved address for host {0}. If this is intended, ask the administrator of the server to allow this host"
    )]
    NonPublic(Host),
    /// The lookup or the connection took too long.
    #[error("could not connect to {0} in time")]
    TimedOut(Host),
    #[error("could not connect to {host} on port {port}: check both")]
    Tcp {
        host: Host,
        port: Port,
        source: io::Error,
    },
}

/// Connect to a server that a person entered. `time_limit` is for the lookup and the connection together.
pub async fn connect_tcp(
    host: &Host,
    port: Port,
    allowed_private_hosts: &[Host],
    time_limit: Duration,
) -> Result<TcpStream, ConnectError> {
    timeout(time_limit, async {
        let addrs = resolve_allowed(host, port, allowed_private_hosts).await?;
        first_to_connect(addrs, TcpStream::connect)
            .await
            .map_err(|source| ConnectError::Tcp {
                host: host.clone(),
                port,
                source,
            })
    })
    .await
    .map_err(|_elapsed| ConnectError::TimedOut(host.clone()))?
}

/// The next address starts when one fails, or after a moment without an answer, so that one that never answers does not
/// use up all the time. If all fail, the error is the last one.
async fn first_to_connect<T, F>(
    addrs: Vec<SocketAddr>,
    connect: impl Fn(SocketAddr) -> F,
) -> io::Result<T>
where
    F: Future<Output = io::Result<T>>,
{
    let mut waiting = addrs.into_iter();
    let mut attempts = FuturesUnordered::new();
    let mut failed = io::ErrorKind::AddrNotAvailable.into();
    loop {
        attempts.extend(waiting.next().map(&connect));
        // This only stops the waiting. The attempts go on, and the caller limits the whole time.
        match timeout(NEXT_ADDRESS_AFTER, attempts.next()).await {
            Ok(Some(Ok(connected))) => return Ok(connected),
            Ok(Some(Err(error))) => failed = error,
            Ok(None) => return Err(failed),
            Err(_elapsed) => {}
        }
    }
}

/// For a client of the server of `url`, which a person entered. Without `https`, anybody on the way could read a password
/// or token, so only an allowed private host may do without. It connects only to the checked addresses, follows no
/// redirects and ignores the proxy of the environment. The caller can change the timeouts of the client. Use it only for URLs on that server: it
/// does not check others.
pub async fn http_client_builder(
    url: &Url,
    allowed_private_hosts: &[Host],
) -> Result<ClientBuilder, ConnectError> {
    let host: Host = url
        .host_str()
        .and_then(|host| host.parse().ok())
        .ok_or(ConnectError::InvalidUrl)?;
    let port = url
        .port_or_known_default()
        .and_then(|port| Port::try_new(port).ok())
        .ok_or(ConnectError::InvalidUrl)?;
    if url.scheme() != "https" && !allowed_private_hosts.contains(&host) {
        return Err(ConnectError::NotHttps);
    }
    let lookup = resolve_allowed(&host, port, allowed_private_hosts);
    let addrs = timeout(LOOKUP_TIMEOUT, lookup)
        .await
        .map_err(|_elapsed| ConnectError::TimedOut(host.clone()))??;
    Ok(pinned(&host, &addrs))
}

/// Only to `addrs`, so a later DNS answer cannot lead the client elsewhere.
fn pinned(host: &Host, addrs: &[SocketAddr]) -> ClientBuilder {
    let builder = Client::builder()
        .redirect(Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30));
    match host {
        // It needs no lookup.
        Host::Ip(_) => builder,
        Host::Name(name) => builder.resolve_to_addrs(name.as_ref(), addrs),
    }
}

#[cfg(test)]
mod tests {
    use reqwest::StatusCode;
    use rstest::rstest;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    const TIME_LIMIT: Duration = Duration::from_secs(5);

    /// The answer to one request. It is a redirect, and nobody answers a client that follows it.
    async fn status(
        client: ClientBuilder,
        host: &str,
        listener: &TcpListener,
    ) -> anyhow::Result<StatusCode> {
        let url = format!("http://{host}:{}/", listener.local_addr()?.port());
        let request = client.build()?.get(url).send();
        let respond = async {
            let (mut stream, _) = listener.accept().await?;
            let _ = stream.read(&mut [0; 1024]).await?;
            stream
                .write_all(b"HTTP/1.1 302 Found\r\nlocation: /other\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                .await?;
            anyhow::Ok(())
        };
        let (response, ()) = timeout(TIME_LIMIT, async {
            tokio::try_join!(async { anyhow::Ok(request.await?) }, respond)
        })
        .await??;
        Ok(response.status())
    }

    /// Nobody can look up the name.
    #[tokio::test]
    async fn client_connects_to_the_checked_address() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let client = pinned(&"server.invalid".parse()?, &[listener.local_addr()?]);
        let status = status(client, "server.invalid", &listener).await?;
        assert_eq!(status, StatusCode::FOUND);
        Ok(())
    }

    #[tokio::test]
    async fn client_follows_no_redirect() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}", listener.local_addr()?).parse()?;
        let client = http_client_builder(&url, &["127.0.0.1".parse()?]).await?;
        let status = status(client, "127.0.0.1", &listener).await?;
        assert_eq!(status, StatusCode::FOUND);
        Ok(())
    }

    #[rstest]
    #[case("https://localhost:8000")]
    #[case("https://[::1]")]
    #[case("https://127.0.0.1:8000")]
    #[tokio::test]
    async fn http_needs_permission_for_a_private_host(#[case] url: &str) -> anyhow::Result<()> {
        let url = Url::parse(url)?;
        let refused = http_client_builder(&url, &[]).await;
        assert!(matches!(refused, Err(ConnectError::NonPublic(_))));
        let allowed = [url.host_str().unwrap_or_default().parse()?];
        http_client_builder(&url, &allowed).await?.build()?;
        Ok(())
    }

    /// None of these needs a lookup of a public name.
    #[rstest]
    #[case::public_https("https://1.1.1.1", &[], true)]
    #[case::public("http://1.1.1.1", &[], false)]
    #[case::other_host("http://1.1.1.1", &["127.0.0.1", "localhost"], false)]
    #[case::name_that_nobody_looks_up("http://server.invalid", &[], false)]
    #[case::allowed_ip("http://127.0.0.1:8000", &["127.0.0.1"], true)]
    #[case::allowed_ipv6("http://[::1]:8000", &["0:0:0:0:0:0:0:1"], true)]
    #[case::allowed_name("http://localhost:8000", &["LocalHost"], true)]
    #[tokio::test]
    async fn only_an_allowed_private_host_needs_no_https(
        #[case] url: &str,
        #[case] allowed: &[&str],
        #[case] works: bool,
    ) -> anyhow::Result<()> {
        let allowed: Vec<_> = allowed
            .iter()
            .map(|host| host.parse())
            .collect::<Result<_, _>>()?;
        match http_client_builder(&Url::parse(url)?, &allowed).await {
            Ok(_client) => assert!(works),
            Err(ConnectError::NotHttps) => assert!(!works),
            Err(other) => return Err(other.into()),
        }
        Ok(())
    }

    #[rstest]
    #[case("http://127.0.0.1:0")]
    #[case("http://mail..example")]
    #[case("data:text/plain,a")]
    #[case("file:///etc/passwd")]
    #[case("file://localhost/etc/passwd")]
    #[case("unix:/run/server.sock")]
    #[tokio::test]
    async fn http_needs_a_host_and_a_port(#[case] url: &str) -> anyhow::Result<()> {
        let refused = http_client_builder(&Url::parse(url)?, &["localhost".parse()?]).await;
        assert!(matches!(refused, Err(ConnectError::InvalidUrl)));
        Ok(())
    }

    /// The server takes the connection, but never answers.
    #[tokio::test]
    async fn a_connected_account_can_set_its_own_timeout() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = Url::parse(&format!("http://{}", listener.local_addr()?))?;
        let client = http_client_builder(&url, &["127.0.0.1".parse()?])
            .await?
            .timeout(Duration::from_millis(50))
            .build()?;
        let answer = timeout(TIME_LIMIT, client.get(url).send()).await?;
        assert!(answer.is_err_and(|error| error.is_timeout()));
        Ok(())
    }

    /// Address 0 never answers, 1 and 3 connect, 2 refuses, and 4 is unreachable.
    #[rstest]
    #[case::first_never_answers(&[0, 1], Ok(1), 1)]
    #[case::two_never_answer(&[0, 0, 1], Ok(1), 2)]
    #[case::first_fails(&[2, 1], Ok(1), 0)]
    #[case::second_fails(&[0, 2, 1], Ok(1), 1)]
    #[case::first_wins(&[1, 3], Ok(1), 0)]
    #[case::all_fail(&[2, 4], Err(io::ErrorKind::HostUnreachable), 0)]
    #[case::none(&[], Err(io::ErrorKind::AddrNotAvailable), 0)]
    #[tokio::test(start_paused = true)]
    async fn the_next_address_gets_its_turn(
        #[case] addrs: &[u8],
        #[case] expected: Result<u8, io::ErrorKind>,
        #[case] waits: u32,
    ) {
        let addrs = addrs.iter().map(|&n| ([192, 0, 2, n], 993).into());
        let start = tokio::time::Instant::now();
        let connected = first_to_connect(addrs.collect(), |addr: SocketAddr| async move {
            match addr.to_string().as_str() {
                "192.0.2.0:993" => std::future::pending().await,
                "192.0.2.1:993" => Ok(1),
                "192.0.2.2:993" => Err(io::ErrorKind::ConnectionRefused.into()),
                "192.0.2.4:993" => Err(io::ErrorKind::HostUnreachable.into()),
                _ => Ok(3),
            }
        })
        .await;
        assert_eq!(connected.map_err(|error| error.kind()), expected);
        assert_eq!(
            start.elapsed().as_millis() / NEXT_ADDRESS_AFTER.as_millis(),
            waits.into()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_time_limit_ends_the_wait_for_silent_addresses() {
        let addrs = vec![([192, 0, 2, 0], 993).into(); 3];
        let start = tokio::time::Instant::now();
        let connecting = first_to_connect(addrs, |_| std::future::pending::<io::Result<()>>());
        assert!(timeout(TIME_LIMIT, connecting).await.is_err());
        assert_eq!(start.elapsed().as_secs(), TIME_LIMIT.as_secs());
    }

    #[tokio::test]
    async fn a_failed_connection_names_the_host_and_port() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = Port::try_new(listener.local_addr()?.port())?;
        drop(listener);
        let host = "127.0.0.1".parse()?;
        let failed = connect_tcp(&host, port, std::slice::from_ref(&host), TIME_LIMIT).await;
        assert_eq!(
            failed.err().map(|error| error.to_string()),
            Some(format!(
                "could not connect to 127.0.0.1 on port {port}: check both"
            ))
        );
        Ok(())
    }

    #[tokio::test]
    async fn tcp_needs_permission_for_a_private_host() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = Port::try_new(listener.local_addr()?.port())?;
        let host = "127.0.0.1".parse()?;
        let refused = connect_tcp(&host, port, &[], TIME_LIMIT).await;
        assert!(matches!(refused, Err(ConnectError::NonPublic(_))));
        connect_tcp(&host, port, std::slice::from_ref(&host), TIME_LIMIT).await?;
        Ok(())
    }
}
