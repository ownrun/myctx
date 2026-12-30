use std::future::ready;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use reqwest::dns::{Name, Resolve, Resolving};
use reqwest::redirect::Policy;
use reqwest::{Client, ClientBuilder, Url};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::resolve::resolve_allowed;
use crate::{Host, Port, ResolveError};

const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);

/// Messages reach the user, so they never contain the resolved address.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error("the URL has no valid host and port")]
    InvalidUrl,
    #[error(transparent)]
    Address(#[from] ResolveError),
    #[error("TCP connect to {} timed out", host_and_port(.host, *.port))]
    TimedOut { host: Host, port: Port },
    #[error("TCP connect to {} failed", host_and_port(.host, *.port))]
    Tcp {
        host: Host,
        port: Port,
        source: io::Error,
    },
}

impl ConnectError {
    pub fn is_timeout(&self) -> bool {
        matches!(
            self,
            Self::Address(ResolveError::TimedOut(_)) | Self::TimedOut { .. }
        )
    }
}

/// An IPv6 address has brackets here, or its end looks like a port.
fn host_and_port(host: &Host, port: Port) -> String {
    match host {
        Host::Ip(ip) => SocketAddr::new(*ip, port.into_inner()).to_string(),
        Host::Name(name) => format!("{name}:{port}"),
    }
}

/// Connect to a server that a person entered. The lookup and the connection each have `deadline`.
pub async fn connect_tcp(
    host: &Host,
    port: Port,
    allowed_private_hosts: &[Host],
    deadline: Duration,
) -> Result<TcpStream, ConnectError> {
    let addrs = resolve_allowed(host, port, allowed_private_hosts, deadline).await?;
    timeout(deadline, TcpStream::connect(&addrs[..]))
        .await
        .map_err(|_elapsed| ConnectError::TimedOut {
            host: host.clone(),
            port,
        })?
        .map_err(|source| ConnectError::Tcp {
            host: host.clone(),
            port,
            source,
        })
}

/// For a client of the server of `url`, which a person entered. It connects only to the checked addresses, follows no
/// redirects and ignores the proxy of the environment. The timeouts are defaults that the caller can change. Use the
/// client only for URLs on that server: it refuses every other name, but it connects to any IP address in a URL without
/// a check.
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
    let addrs = resolve_allowed(&host, port, allowed_private_hosts, LOOKUP_TIMEOUT).await?;
    Ok(pinned(&host, &addrs))
}

/// `reqwest` asks it only for names that have no checked address.
struct RefuseOtherNames;

#[derive(Debug, thiserror::Error)]
#[error("this client is for another server than {0}")]
struct OtherName(String);

impl Resolve for RefuseOtherNames {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(ready(Err(OtherName(name.as_str().to_owned()).into())))
    }
}

/// Only to `addrs`, so a later DNS answer cannot lead the client elsewhere.
fn pinned(host: &Host, addrs: &[SocketAddr]) -> ClientBuilder {
    let builder = Client::builder()
        .redirect(Policy::none())
        .no_proxy()
        .dns_resolver(RefuseOtherNames)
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

    const DEADLINE: Duration = Duration::from_secs(5);

    /// Nobody can look up the name, and the redirect leads to it again.
    #[tokio::test]
    async fn client_connects_to_the_checked_address_and_follows_no_redirect() -> anyhow::Result<()>
    {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let client = pinned(&"server.invalid".parse()?, &[addr]).build()?;
        let request = client
            .get(format!("http://server.invalid:{}/", addr.port()))
            .send();
        let respond = async {
            let (mut stream, _) = listener.accept().await?;
            let _ = stream.read(&mut [0; 1024]).await?;
            stream
                .write_all(b"HTTP/1.1 302 Found\r\nlocation: /other\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                .await?;
            anyhow::Ok(())
        };
        let (response, ()) = timeout(DEADLINE, async {
            tokio::try_join!(async { anyhow::Ok(request.await?) }, respond)
        })
        .await??;
        assert_eq!(response.status(), StatusCode::FOUND);
        Ok(())
    }

    #[rstest]
    #[case("http://localhost:8000")]
    #[case("https://[::1]")]
    #[case("http://127.0.0.1:8000")]
    #[tokio::test]
    async fn http_needs_permission_for_a_private_host(#[case] url: &str) -> anyhow::Result<()> {
        let url = Url::parse(url)?;
        let refused = http_client_builder(&url, &[]).await;
        assert!(matches!(
            refused,
            Err(ConnectError::Address(ResolveError::NonPublic(_)))
        ));
        let allowed = [url.host_str().unwrap_or_default().parse()?];
        http_client_builder(&url, &allowed).await?.build()?;
        Ok(())
    }

    #[rstest]
    #[case("http://127.0.0.1:0")]
    #[case("http://mail..example")]
    #[case("data:text/plain,a")]
    #[tokio::test]
    async fn http_needs_a_host_and_a_port(#[case] url: &str) -> anyhow::Result<()> {
        let refused = http_client_builder(&Url::parse(url)?, &[]).await;
        assert!(matches!(refused, Err(ConnectError::InvalidUrl)));
        Ok(())
    }

    /// Such as a link to our own network in an answer of the server.
    #[rstest]
    #[case::of_a_name("server.invalid")]
    #[case::of_an_ip("127.0.0.1")]
    #[tokio::test]
    async fn client_refuses_other_names(#[case] server: &str) -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let client = pinned(&server.parse()?, &[addr]).build()?;
        let link = format!("http://localhost:{}/", addr.port());
        let answer = timeout(DEADLINE, client.get(link).send()).await?;
        assert!(answer.is_err_and(|error| error.is_dns()));
        Ok(())
    }

    #[rstest]
    #[case("mail.example", "mail.example:993")]
    #[case("10.0.0.7", "10.0.0.7:993")]
    #[case("::1", "[::1]:993")]
    fn errors_name_the_host_and_the_port(
        #[case] host: &str,
        #[case] expected: &str,
    ) -> anyhow::Result<()> {
        let (host, port) = (host.parse()?, Port::try_new(993)?);
        let error = ConnectError::TimedOut { host, port };
        assert_eq!(
            error.to_string(),
            format!("TCP connect to {expected} timed out")
        );
        Ok(())
    }

    /// The server takes the connection, but never answers.
    #[tokio::test]
    async fn a_plugin_can_set_its_own_timeout() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = Url::parse(&format!("http://{}", listener.local_addr()?))?;
        let client = http_client_builder(&url, &["127.0.0.1".parse()?])
            .await?
            .timeout(Duration::from_millis(50))
            .build()?;
        let answer = timeout(DEADLINE, client.get(url).send()).await?;
        assert!(answer.is_err_and(|error| error.is_timeout()));
        Ok(())
    }

    #[tokio::test]
    async fn tcp_needs_permission_for_a_private_host() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = Port::try_new(listener.local_addr()?.port())?;
        let host = "127.0.0.1".parse()?;
        let refused = connect_tcp(&host, port, &[], DEADLINE).await;
        assert!(matches!(
            refused,
            Err(ConnectError::Address(ResolveError::NonPublic(_)))
        ));
        connect_tcp(&host, port, std::slice::from_ref(&host), DEADLINE).await?;
        Ok(())
    }
}
