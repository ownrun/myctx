//! The connection to the server.

use std::net::SocketAddr;
use std::time::Duration;

use myctx_net_guard::{Port, resolve_public_host};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::redirect::Policy;
use reqwest::{Client, RequestBuilder, Response};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use url::{Host, Url, form_urlencoded};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::Error;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(30);
/// For every answer except the whole vault.
pub(crate) const MAX_ANSWER_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_TEXT: usize = 512;
/// "Linux" in the list of devices of the account. The server wants the same type in every request.
const DEVICE_TYPE: &str = "8";
const DEVICE_NAME: &str = "myctx";
/// The apps of Bitwarden up to this version cannot read accounts with the new encryption, and neither can we. So the
/// server refuses such an account at once. Without a version it refuses every account. Raise it only together with
/// support for what the newer apps can read.
const CLIENT_VERSION: &str = "2026.10.0";

/// Where the vault is, and the personal API key of its owner.
pub struct Login {
    pub(crate) server: String,
    pub(crate) key: ApiKey,
}

/// The personal API key of an account. It has no `Debug`, and is wiped.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ApiKey {
    /// It must come from the person: [`crate::start`] says why.
    pub email: String,
    pub client_id: String,
    pub client_secret: String,
    /// A random ID that stays the same for a key, because the server lists each one as a device of the account.
    #[serde(default = "Uuid::now_v7")]
    #[zeroize(skip)]
    pub device: Uuid,
}

impl ApiKey {
    pub(crate) fn checked(mut self) -> Result<Self, Error> {
        self.email = self.email.trim().to_lowercase();
        let is_email = self.email.contains('@') && self.email.len() <= MAX_TEXT;
        if !is_email
            || self
                .email
                .contains(|c: char| c.is_control() || c.is_whitespace())
        {
            return Err(Error::InvalidEmail);
        }
        // The key of an organization starts with "organization." and opens no vault.
        self.client_id = self.client_id.trim().to_owned();
        let is_personal = self
            .client_id
            .strip_prefix("user.")
            .is_some_and(|user| Uuid::parse_str(user).is_ok());
        let secret = Zeroizing::new(self.client_secret.trim().to_owned());
        if !is_personal || secret.is_empty() || secret.len() > MAX_TEXT {
            return Err(Error::InvalidApiKey);
        }
        self.client_secret.zeroize();
        self.client_secret.push_str(&secret);
        Ok(self)
    }
}

impl Login {
    pub fn new(server: &str, key: ApiKey) -> Result<Self, Error> {
        Ok(Self {
            server: normalize(server)?,
            key: key.checked()?,
        })
    }
}

pub(crate) fn normalize(server: &str) -> Result<String, Error> {
    let server = server.trim();
    let url = Url::parse(server).map_err(|_not_an_address| Error::InvalidAddress)?;
    let is_plain = matches!(url.scheme(), "http" | "https")
        && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.port() != Some(0);
    // Not the length that was entered: `Url` writes some characters with more bytes.
    let server_url = url.as_str().trim_end_matches('/');
    if !is_plain || server_url.len() > MAX_TEXT || server.contains(char::is_control) {
        return Err(Error::InvalidAddress);
    }
    Ok(server_url.to_owned())
}

/// Connects only to the addresses that were checked, without redirects and without the proxy of the environment.
pub(crate) struct Connection {
    server: String,
    client: Client,
}

impl Connection {
    pub(crate) async fn open(
        server: &str,
        allowed_private_hosts: &[myctx_net_guard::Host],
    ) -> Result<Self, Error> {
        // Again, because it can come from saved data.
        let server = normalize(server)?;
        let url = Url::parse(&server).map_err(|_not_an_address| Error::InvalidAddress)?;
        let host = url.host_str().ok_or(Error::InvalidAddress)?;
        let port = url
            .port_or_known_default()
            .and_then(|port| Port::try_new(port).ok())
            .ok_or(Error::InvalidAddress)?;
        let asked = host.parse().map_err(|_not_a_host| Error::InvalidAddress)?;
        if url.scheme() != "https" && !allowed_private_hosts.contains(&asked) {
            return Err(Error::NotHttps);
        }
        let addresses =
            resolve_public_host(&asked, port, allowed_private_hosts, CONNECT_TIMEOUT).await?;
        let pinned_name = matches!(url.host(), Some(Host::Domain(_))).then_some(host);
        Ok(Self {
            server,
            client: pinned_client(pinned_name, &addresses)?,
        })
    }

    /// The person made the API key for this. It gives everything the server has, but all of it is encrypted.
    pub(crate) async fn sign_in(self, login: &Login) -> Result<Session, Error> {
        #[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
        struct Token {
            access_token: String,
        }
        #[derive(Default, Deserialize)]
        struct Refusal {
            error: Option<String>,
        }

        // Vaultwarden also takes names with underscores, the server of Bitwarden only these.
        let device = login.key.device.to_string();
        let form = form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("grant_type", "client_credentials"),
                ("scope", "api"),
                ("client_id", login.key.client_id.as_str()),
                ("client_secret", login.key.client_secret.as_str()),
                ("deviceType", DEVICE_TYPE),
                ("deviceIdentifier", device.as_str()),
                ("deviceName", DEVICE_NAME),
            ])
            .finish();
        let request = self
            .client
            .post(self.address("/identity/connect/token"))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form);
        let response = send(request).await?;
        if matches!(response.status().as_u16(), 400 | 401 | 403) {
            // A refusal without a reason that we can read is still one.
            let refusal: Refusal = read(response, MAX_ANSWER_BYTES).await.unwrap_or_default();
            return Err(match refusal.error.as_deref() {
                Some("invalid_client_version") => Error::NewEncryption,
                _ => Error::LoginRefused,
            });
        }
        let token: Token = read_success(response, MAX_ANSWER_BYTES).await?;
        let token = Zeroizing::new(format!("Bearer {}", token.access_token));
        let mut token =
            HeaderValue::from_str(&token).map_err(|_not_a_token| Error::UnexpectedAnswer)?;
        token.set_sensitive(true);
        Ok(Session {
            connection: self,
            token,
        })
    }

    /// Without the token, as the two paths for approvals want it.
    pub(crate) fn get(&self, path: &str) -> RequestBuilder {
        self.client.get(self.address(path))
    }

    pub(crate) fn post(&self, path: &str) -> RequestBuilder {
        self.client.post(self.address(path))
    }

    // Every server has its API below its own address, also those of Bitwarden. So we do not have to ask the
    // server where to send the API key.
    fn address(&self, path: &str) -> String {
        format!("{}{path}", self.server)
    }
}

pub(crate) struct Session {
    pub(crate) connection: Connection,
    token: HeaderValue,
}

impl Session {
    pub(crate) async fn get<T: DeserializeOwned>(
        &self,
        path: &str,
        max_bytes: usize,
    ) -> Result<T, Error> {
        let request = self.connection.get(path);
        fetch(request.header(AUTHORIZATION, self.token.clone()), max_bytes).await
    }
}

/// `name` is `None` if the address has an IP, which needs no lookup.
fn pinned_client(name: Option<&str>, addresses: &[SocketAddr]) -> Result<Client, Error> {
    let headers = HeaderMap::from_iter([
        (ACCEPT, HeaderValue::from_static("application/json")),
        (
            HeaderName::from_static("device-type"),
            HeaderValue::from_static(DEVICE_TYPE),
        ),
        (
            HeaderName::from_static("bitwarden-client-version"),
            HeaderValue::from_static(CLIENT_VERSION),
        ),
    ]);
    let builder = Client::builder()
        .default_headers(headers)
        .user_agent("myctx")
        .redirect(Policy::none())
        .no_proxy()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(TOTAL_TIMEOUT);
    let builder = match name {
        Some(name) => builder.resolve_to_addrs(name, addresses),
        None => builder,
    };
    Ok(builder.build()?)
}

pub(crate) async fn fetch<T: DeserializeOwned>(
    request: RequestBuilder,
    max_bytes: usize,
) -> Result<T, Error> {
    read_success(send(request).await?, max_bytes).await
}

async fn send(request: RequestBuilder) -> Result<Response, Error> {
    let response = request.send().await?;
    if response.status().is_redirection() {
        return Err(Error::Redirect);
    }
    Ok(response)
}

async fn read_success<T: DeserializeOwned>(
    response: Response,
    max_bytes: usize,
) -> Result<T, Error> {
    let status = response.status();
    if !status.is_success() {
        return Err(Error::Status(status.as_u16()));
    }
    read(response, max_bytes).await
}

async fn read<T: DeserializeOwned>(mut response: Response, max_bytes: usize) -> Result<T, Error> {
    let mut body = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > max_bytes {
            return Err(Error::TooLarge(max_bytes));
        }
        body.extend_from_slice(&chunk);
    }
    // The JSON parser stops at 128 levels.
    serde_json::from_slice(&body).map_err(|_may_quote_the_answer| Error::UnexpectedAnswer)
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    const CLIENT_ID: &str = "user.00000000-0000-4000-8000-000000000001";

    fn login(server: &str, email: &str, client_id: &str, secret: &str) -> Result<Login, Error> {
        let key = ApiKey {
            email: email.to_owned(),
            client_id: client_id.to_owned(),
            client_secret: secret.to_owned(),
            device: Uuid::nil(),
        };
        Login::new(server, key)
    }

    #[rstest]
    #[case(" https://vault.example.com/ ", "https://vault.example.com")]
    #[case("https://example.com:8443/vault//", "https://example.com:8443/vault")]
    fn keeps_plain_addresses(#[case] server: &str, #[case] expected: &str) -> anyhow::Result<()> {
        let login = login(server, " Alice@Example.com ", CLIENT_ID, "secret")?;
        assert_eq!(
            (login.server.as_str(), login.key.email.as_str()),
            (expected, "alice@example.com")
        );
        Ok(())
    }

    #[rstest]
    #[case("vault.example.com")]
    #[case("ftp://vault.example.com")]
    #[case("https://alice:secret@vault.example.com")]
    #[case("https://vault.example.com?a=b")]
    #[case("https://vault.example.com#a")]
    #[case("https://vault.example.com:0")]
    #[case("https://vault.example.com/\r\nX-Other: 1")]
    fn refuses_other_addresses(#[case] server: &str) {
        let refused = login(server, "alice@example.com", CLIENT_ID, "secret");
        assert!(matches!(refused, Err(Error::InvalidAddress)));
    }

    #[test]
    fn limits_the_length_that_it_saves() {
        let server = format!("https://vault.example.com/{}", "\u{e9}".repeat(90));
        let refused = login(&server, "alice@example.com", CLIENT_ID, "secret");
        assert!(matches!(refused, Err(Error::InvalidAddress)));
    }

    #[test]
    fn refuses_what_is_no_personal_login() {
        let server = "https://vault.example.com";
        ["", "alice", "alice @example.com"]
            .into_iter()
            .for_each(|email| {
                let refused = login(server, email, CLIENT_ID, "secret");
                assert!(matches!(refused, Err(Error::InvalidEmail)), "{email}");
            });
        let organization = CLIENT_ID.replace("user", "organization");
        [
            (organization.as_str(), "secret"),
            ("user.1", "secret"),
            (CLIENT_ID, " "),
        ]
        .into_iter()
        .for_each(|(id, secret)| {
            let refused = login(server, "alice@example.com", id, secret);
            assert!(matches!(refused, Err(Error::InvalidApiKey)), "{id}");
        });
    }

    #[rstest]
    #[case("https://localhost:8443", &[])]
    #[case("https://127.0.0.1", &["localhost"])]
    #[case("https://[::1]", &[])]
    #[case("https://169.254.169.254", &[])]
    #[tokio::test]
    async fn refuses_private_hosts(
        #[case] server: &str,
        #[case] allowed: &[&str],
    ) -> anyhow::Result<()> {
        let allowed = allowed
            .iter()
            .map(|host| host.parse())
            .collect::<Result<Vec<_>, _>>()?;
        let refused = Connection::open(server, &allowed).await;
        assert!(matches!(refused, Err(Error::Address(_))));
        Ok(())
    }

    #[rstest]
    #[case("http://127.0.0.1:1?a=b")]
    #[case("http://alice:secret@127.0.0.1:1")]
    #[tokio::test]
    async fn checks_the_address_again_when_it_connects(#[case] saved: &str) -> anyhow::Result<()> {
        let refused = Connection::open(saved, &["127.0.0.1".parse()?]).await;
        assert!(matches!(refused, Err(Error::InvalidAddress)));
        Ok(())
    }

    #[tokio::test]
    async fn needs_https_except_for_allowed_private_hosts() -> anyhow::Result<()> {
        let refused = Connection::open("http://vault.example.com", &[]).await;
        assert!(matches!(refused, Err(Error::NotHttps)));
        Connection::open("http://127.0.0.1:1", &["127.0.0.1".parse()?]).await?;
        Connection::open("http://[::1]:1", &["[::1]".parse()?]).await?;
        Connection::open("http://[::1]:1", &["0:0:0:0:0:0:0:1".parse()?]).await?;
        Ok(())
    }
}
