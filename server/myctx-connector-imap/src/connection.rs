//! The way to a session: the connection, TLS and the sign-in.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context as _, Result};
use async_imap::error::Error as ImapError;
use futures_util::TryFutureExt as _;
use myctx_connector_api::{ConnectorError, Failure, Reason};
use myctx_net_guard::{ConnectError, Host, Port, connect_tcp};
use myctx_types::{ImapTlsMode, MailLogin, MailSettings};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant as TokioInstant, timeout, timeout_at};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::{self, pki_types::ServerName};

use crate::library_error::without_answer;

/// `async-imap` logs passwords and emails at trace level, so `log/max_level_debug` compiles that out.
const _: () = assert!(!matches!(log::STATIC_MAX_LEVEL, log::LevelFilter::Trace));

/// For all steps to a session together: the connection, TLS and the sign-in.
const IMAP_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// Hard per-session byte budget read from an IMAP socket (prevents OOM from malicious servers).
pub(crate) const MAX_IMAP_SESSION_READ_BYTES: u64 = 128 * 1024 * 1024;

type TlsImapStream = BoundedStream<tokio_rustls::client::TlsStream<TcpStream>>;

pub(crate) type ImapSession = async_imap::Session<TlsImapStream>;

pub(crate) async fn connect_before(
    deadline: TokioInstant,
    cfg: &MailSettings,
    creds: &MailLogin,
    allowed_private_hosts: &[Host],
) -> Result<ImapSession, ConnectorError> {
    let connect = connect_and_login_app(cfg, creds, allowed_private_hosts);
    timeout_at(deadline, connect).await.map_err(|_elapsed| {
        ConnectorError::unavailable(Reason::TimedOut, "The mailbox did not answer in time.")
    })?
}

pub(crate) async fn connect_and_login_app(
    cfg: &MailSettings,
    creds: &MailLogin,
    allowed_private_hosts: &[Host],
) -> Result<ImapSession, ConnectorError> {
    connect_and_login(cfg, creds, allowed_private_hosts)
        .await
        .map_err(|e| ConnectorError::unavailable(e.reason, format!("IMAP connection failed: {e}")))
}

pub(crate) async fn connect_and_login(
    cfg: &MailSettings,
    creds: &MailLogin,
    allowed_private_hosts: &[Host],
) -> Result<ImapSession, Failure> {
    let deadline = TokioInstant::now() + IMAP_CONNECT_TIMEOUT;
    let host: Host = cfg
        .host
        .parse()
        .map_err(|error| failure(Reason::Other, error))?;
    let port = Port::try_new(cfg.port).map_err(|error| failure(Reason::Other, error))?;
    let tls_connector = build_tls_connector().map_err(|error| failure(Reason::Tls, error))?;
    let server_name = ServerName::try_from(host.to_string())
        .with_context(|| format!("invalid TLS server name {host}"))
        .map_err(|error| failure(Reason::Tls, error))?;

    let tcp = connect_tcp(&host, port, allowed_private_hosts, IMAP_CONNECT_TIMEOUT)
        .await
        .map_err(|error| {
            let reason = match error {
                ConnectError::TimedOut(_) => Reason::TimedOut,
                _ => Reason::Other,
            };
            failure(reason, error)
        })?;

    let client = match cfg.tls_mode {
        ImapTlsMode::Implicit => {
            let name = format!("TLS handshake with {}", cfg.host);
            let tls_stream = step(
                deadline,
                Reason::Tls,
                &name,
                format!("{name} failed"),
                tls_connector.connect(server_name, tcp),
            )
            .await?;

            let mut client = async_imap::Client::new(BoundedStream::new(
                tls_stream,
                MAX_IMAP_SESSION_READ_BYTES,
            ));
            let name = "IMAP greeting";
            let greeting = step(
                deadline,
                Reason::Other,
                name,
                format!("{name} read failed"),
                client.read_response().map_err(without_answer("greeting")),
            )
            .await?;
            check_imap_greeting(greeting.as_ref().map(|r| r.parsed()), name)
                .map_err(|error| failure(Reason::Other, error))?;
            client
        }
        ImapTlsMode::StartTls => {
            let mut plain_client = async_imap::Client::new(BoundedStream::new(tcp, 64 * 1024));
            let name = "IMAP STARTTLS greeting";
            let greeting = step(
                deadline,
                Reason::Tls,
                name,
                format!("{name} read failed"),
                plain_client
                    .read_response()
                    .map_err(without_answer("greeting")),
            )
            .await?;
            check_imap_greeting(greeting.as_ref().map(|r| r.parsed()), name)
                .map_err(|error| failure(Reason::Tls, error))?;

            step(
                deadline,
                Reason::Tls,
                "IMAP STARTTLS command",
                "IMAP server rejected STARTTLS upgrade".into(),
                plain_client
                    .run_command_and_check_ok("STARTTLS", None)
                    .map_err(without_answer("STARTTLS")),
            )
            .await?;

            let plain_tcp = plain_client.into_inner().inner;
            let name = format!("STARTTLS handshake with {}", cfg.host);
            let tls_stream = step(
                deadline,
                Reason::Tls,
                &name,
                format!("{name} failed"),
                tls_connector.connect(server_name, plain_tcp),
            )
            .await?;

            async_imap::Client::new(BoundedStream::new(tls_stream, MAX_IMAP_SESSION_READ_BYTES))
        }
    };

    sign_in(client, creds, deadline).await
}

async fn sign_in<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    client: async_imap::Client<S>,
    creds: &MailLogin,
    deadline: TokioInstant,
) -> Result<async_imap::Session<S>, Failure> {
    let password = creds.password.as_ref().expose();
    timeout_at(deadline, client.login(&creds.username, password))
        .await
        .context("IMAP LOGIN timed out")
        .map_err(|error| failure(Reason::TimedOut, error))?
        .map_err(|(err, _client)| {
            let err = without_answer("LOGIN")(err);
            let reason = match err {
                ImapError::No(_) | ImapError::Bad(_) | ImapError::Validate(_) => {
                    Reason::LoginRefused
                }
                // The server did not say no, so the login can be right.
                _ => Reason::Other,
            };
            failure(reason, login_refused(&err.to_string(), password))
        })
}

pub(crate) fn failure(reason: Reason, error: impl Into<anyhow::Error>) -> Failure {
    Failure {
        reason,
        error: error.into(),
    }
}

/// One step on the way to a session. `deadline` is the same for all of them. `reason` is for a server that answers in
/// time, but not with a yes.
async fn step<T, E: Into<anyhow::Error>>(
    deadline: TokioInstant,
    reason: Reason,
    name: &str,
    failed: String,
    work: impl Future<Output = Result<T, E>>,
) -> Result<T, Failure> {
    timeout_at(deadline, work)
        .await
        .map_err(|elapsed| {
            failure(
                Reason::TimedOut,
                anyhow::Error::from(elapsed).context(format!("{name} timed out")),
            )
        })?
        .map_err(|error| failure(reason, error.into().context(failed)))
}

pub(crate) fn check_imap_greeting(
    resp: Option<&async_imap::imap_proto::Response<'_>>,
    context_label: &str,
) -> Result<()> {
    let Some(parsed) = resp else {
        anyhow::bail!("{context_label}: IMAP server closed connection before greeting");
    };
    if let async_imap::imap_proto::Response::Data {
        status: async_imap::imap_proto::Status::Bye,
        outcome,
    } = parsed
    {
        let info = outcome.information.as_deref().unwrap_or("server sent BYE");
        anyhow::bail!("{context_label}: IMAP server rejected connection with BYE ({info})");
    }
    Ok(())
}

/// People see this text, so it must not repeat the password if the server did.
fn login_refused(answer: &str, password: &str) -> anyhow::Error {
    // The command puts a backslash before quotes, and the error does it again and escapes control characters.
    let plain = |text: &str| text.replace(['\\', '"'], "");
    let (shown, escaped) = (plain(answer), password.escape_debug().to_string());
    if [password, &escaped]
        .iter()
        .any(|text| shown.contains(&plain(text)))
    {
        anyhow::anyhow!("IMAP LOGIN failed")
    } else {
        anyhow::anyhow!("IMAP LOGIN failed: {answer}")
    }
}

fn build_tls_connector() -> Result<TlsConnector> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed to initialize rustls TLS protocol versions")?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    Ok(TlsConnector::from(Arc::new(tls_config)))
}

pub(crate) async fn logout_best_effort<S: AsyncRead + AsyncWrite + Unpin + Send + fmt::Debug>(
    session: &mut async_imap::Session<S>,
) {
    match timeout(Duration::from_secs(5), session.logout()).await {
        Ok(Ok(_)) => {}
        Ok(Err(_err)) => tracing::debug!("IMAP logout failed"),
        Err(_elapsed) => tracing::debug!("IMAP logout timed out"),
    }
}

/// Byte-budgeted `AsyncRead` + `AsyncWrite` wrapper preventing a malicious or compromised
/// IMAP server from causing OOM by streaming gigabytes of unsolicited data.
#[derive(Debug)]
pub(crate) struct BoundedStream<S> {
    inner: S,
    bytes_read: u64,
    max_read_bytes: u64,
}

impl<S> BoundedStream<S> {
    pub(crate) fn new(inner: S, max_read_bytes: u64) -> Self {
        Self {
            inner,
            bytes_read: 0,
            max_read_bytes,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for BoundedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let delta = (buf.filled().len().saturating_sub(before)) as u64;
                this.bytes_read = this.bytes_read.saturating_add(delta);
                if this.bytes_read > this.max_read_bytes {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::QuotaExceeded,
                        "IMAP session exceeded maximum allowed read byte budget",
                    )));
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for BoundedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use myctx_types::MailPassword;
    use rstest::rstest;
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

    use super::*;

    #[test]
    fn imap_tls_supports_hybrid_key_exchange() -> anyhow::Result<()> {
        let connector = build_tls_connector()?;
        let provider = connector.config().crypto_provider();
        assert!(
            provider
                .kx_groups
                .iter()
                .any(|group| group.name() == rustls::NamedGroup::X25519MLKEM768)
        );
        Ok(())
    }

    /// The TLS name must not have the brackets. Nothing listens on the port, so the connection fails after that.
    #[tokio::test]
    async fn an_ipv6_host_can_have_brackets() -> anyhow::Result<()> {
        let cfg: MailSettings = serde_json::from_str(r#"{"host":"[::1]","port":1}"#)?;
        let creds = MailLogin {
            username: "alice".into(),
            password: MailPassword::new("test".into()),
        };
        let Err(err) = connect_and_login(&cfg, &creds, &["::1".parse()?]).await else {
            anyhow::bail!("nothing listens there");
        };
        assert!(
            matches!(err.error.downcast_ref(), Some(ConnectError::Tcp { .. })),
            "{err}"
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn all_steps_share_one_time_limit() -> anyhow::Result<()> {
        let start = TokioInstant::now();
        let deadline = start + IMAP_CONNECT_TIMEOUT;
        let slow = async {
            tokio::time::sleep(IMAP_CONNECT_TIMEOUT / 2).await;
            anyhow::Ok(())
        };
        let answered = step(deadline, Reason::Tls, "greeting", String::new(), slow).await;
        assert!(answered.is_ok());
        let silent = std::future::pending::<anyhow::Result<()>>();
        let Err(late) = step(deadline, Reason::Tls, "sign-in", String::new(), silent).await else {
            anyhow::bail!("nobody answers");
        };
        assert!(matches!(late.reason, Reason::TimedOut));
        assert_eq!(late.to_string(), "sign-in timed out");
        assert_eq!(start.elapsed().as_secs(), IMAP_CONNECT_TIMEOUT.as_secs());
        Ok(())
    }

    #[tokio::test]
    async fn connect_refuses_private_hosts() -> anyhow::Result<()> {
        let cfg: MailSettings = serde_json::from_str(r#"{"host":"localhost"}"#)?;
        let creds = MailLogin {
            username: "alice".into(),
            password: MailPassword::new("test".into()),
        };
        let Err(err) = connect_and_login(&cfg, &creds, &[]).await else {
            anyhow::bail!("localhost must be refused when not allowlisted");
        };
        assert!(
            err.to_string().contains("private/reserved address"),
            "{err}"
        );
        Ok(())
    }

    #[test]
    fn check_imap_greeting_rejects_eof_and_bye_and_accepts_ok() -> anyhow::Result<()> {
        use std::borrow::Cow;

        use async_imap::imap_proto::{Outcome, Response, Status};

        assert!(check_imap_greeting(None, "IMAP greeting").is_err());

        let bye = Response::Data {
            status: Status::Bye,
            outcome: Outcome {
                code: None,
                information: Some(Cow::Borrowed("Too many connections")),
            },
        };
        let Err(err) = check_imap_greeting(Some(&bye), "IMAP greeting") else {
            anyhow::bail!("expected error on BYE greeting");
        };
        assert!(err.to_string().contains("Too many connections"));

        let ok = Response::Data {
            status: Status::Ok,
            outcome: Outcome {
                code: None,
                information: Some(Cow::Borrowed("Dovecot ready.")),
            },
        };
        assert!(check_imap_greeting(Some(&ok), "IMAP greeting").is_ok());
        Ok(())
    }

    #[rstest]
    #[case::no("TAG NO wrong password\r\n", Reason::LoginRefused)]
    #[case::bad("TAG BAD wrong password\r\n", Reason::LoginRefused)]
    #[case::not_readable("* 2 FETCH (UID 2 BODY[] Subject: SECRET)\r\n", Reason::Other)]
    #[case::closed("", Reason::Other)]
    #[tokio::test]
    async fn a_login_is_refused_only_if_the_server_says_so(
        #[case] answer: &'static str,
        #[case] expected: Reason,
    ) -> anyhow::Result<()> {
        let (client, server) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            let mut server = BufReader::new(server);
            let mut line = String::new();
            server.read_line(&mut line).await?;
            let tag = line.split(' ').next().unwrap_or_default();
            let answer = answer.replace("TAG", tag);
            server.write_all(answer.as_bytes()).await
        });
        let creds = MailLogin {
            username: "alice".into(),
            password: MailPassword::new("test".into()),
        };
        let deadline = TokioInstant::now() + Duration::from_secs(20);
        let refused = sign_in(async_imap::Client::new(client), &creds, deadline).await;
        let refused = refused.err().context("it signed in")?;
        assert_eq!(refused.reason, expected);
        assert!(!format!("{:?}", refused.error).contains("SECRET"));
        Ok(())
    }

    #[test]
    fn an_answer_with_the_password_is_left_out() {
        [
            ("no such login: alice horse battery", "horse battery"),
            (
                r#"code: None, info: Some("LOGIN \"a\\\"b\\\\c\"")"#,
                r#"a"b\c"#,
            ),
            (
                r#"code: None, info: Some("LOGIN horse\tbattery")"#,
                "horse\tbattery",
            ),
        ]
        .into_iter()
        .for_each(|(answer, password)| {
            let shown = login_refused(answer, password).to_string();
            assert_eq!(shown, "IMAP LOGIN failed", "{answer}");
        });
        assert_eq!(
            login_refused("too many tries", "horse battery").to_string(),
            "IMAP LOGIN failed: too many tries"
        );
    }
}
