use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use reqwest::header::HeaderMap;
use reqwest::redirect::Policy;
use reqwest::{Client, Url};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::resolve::resolve_public_host;
use crate::{Host, Port, ResolveError};

/// What a plugin can choose for its HTTP client. Redirects and the proxy are not among it.
pub struct HttpOptions {
    /// Sent with each request.
    pub headers: HeaderMap,
    /// For the lookup, and again for the connection.
    pub connect_timeout: Duration,
    /// For a whole request with its answer.
    pub total_timeout: Duration,
}

impl Default for HttpOptions {
    fn default() -> Self {
        Self {
            headers: HeaderMap::new(),
            connect_timeout: Duration::from_secs(10),
            total_timeout: Duration::from_secs(30),
        }
    }
}

/// Messages reach the user, so they never contain the resolved address.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error("the URL has no valid host and port")]
    InvalidUrl,
    #[error(transparent)]
    Address(#[from] ResolveError),
    #[error("TCP connect to {host}:{port} timed out")]
    TimedOut { host: Host, port: Port },
    #[error("TCP connect to {host}:{port} failed")]
    Tcp {
        host: Host,
        port: Port,
        source: io::Error,
    },
    #[error("cannot set up the HTTP client")]
    Client(#[source] reqwest::Error),
}

impl ConnectError {
    pub fn is_timeout(&self) -> bool {
        matches!(
            self,
            Self::Address(ResolveError::TimedOut(_)) | Self::TimedOut { .. }
        )
    }
}

/// Connect to a server that a person entered. The lookup and the connection each have `deadline`.
pub async fn connect_tcp(
    host: &Host,
    port: Port,
    allowed_private_hosts: &[Host],
    deadline: Duration,
) -> Result<TcpStream, ConnectError> {
    let addrs = resolve_public_host(host, port, allowed_private_hosts, deadline).await?;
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

/// A client for the server of `url`, which a person entered. It follows no
/// redirects and ignores the proxy of the environment. Use it only for URLs on that server: it does not check others.
pub async fn http_client(
    url: &Url,
    options: HttpOptions,
    allowed_private_hosts: &[Host],
) -> Result<Client, ConnectError> {
    let host: Host = url
        .host_str()
        .and_then(|host| host.parse().ok())
        .ok_or(ConnectError::InvalidUrl)?;
    let port = url
        .port_or_known_default()
        .and_then(|port| Port::try_new(port).ok())
        .ok_or(ConnectError::InvalidUrl)?;
    let addrs =
        resolve_public_host(&host, port, allowed_private_hosts, options.connect_timeout).await?;
    pinned_client(&host, &addrs, options).map_err(ConnectError::Client)
}

/// The client connects only to `addrs`, so a later DNS answer cannot lead it elsewhere.
fn pinned_client(
    host: &Host,
    addrs: &[SocketAddr],
    options: HttpOptions,
) -> reqwest::Result<Client> {
    let builder = Client::builder()
        .default_headers(options.headers)
        .redirect(Policy::none())
        .no_proxy()
        .connect_timeout(options.connect_timeout)
        .timeout(options.total_timeout);
    match host {
        // It needs no lookup.
        Host::Ip(_) => builder,
        Host::Name(name) => builder.resolve_to_addrs(name.as_ref(), addrs),
    }
    .build()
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
        let client = pinned_client(&"server.invalid".parse()?, &[addr], HttpOptions::default())?;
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
    async fn http_client_needs_permission_for_a_private_host(
        #[case] url: &str,
    ) -> anyhow::Result<()> {
        let url = Url::parse(url)?;
        let refused = http_client(&url, HttpOptions::default(), &[]).await;
        assert!(matches!(
            refused,
            Err(ConnectError::Address(ResolveError::NonPublic(_)))
        ));
        let allowed = [url.host_str().unwrap_or_default().parse()?];
        http_client(&url, HttpOptions::default(), &allowed).await?;
        Ok(())
    }

    #[rstest]
    #[case("http://127.0.0.1:0")]
    #[case("http://mail..example")]
    #[case("data:text/plain,a")]
    #[tokio::test]
    async fn http_client_needs_a_host_and_a_port(#[case] url: &str) -> anyhow::Result<()> {
        let refused = http_client(&Url::parse(url)?, HttpOptions::default(), &[]).await;
        assert!(matches!(refused, Err(ConnectError::InvalidUrl)));
        Ok(())
    }

    /// The server takes the connection, but never answers.
    #[tokio::test]
    async fn a_plugin_can_set_its_own_timeout() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = Url::parse(&format!("http://{}", listener.local_addr()?))?;
        let options = HttpOptions {
            total_timeout: Duration::from_millis(50),
            ..HttpOptions::default()
        };
        let client = http_client(&url, options, &["127.0.0.1".parse()?]).await?;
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
