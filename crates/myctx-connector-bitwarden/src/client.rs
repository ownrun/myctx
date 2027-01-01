//! The connection to the server.

use myctx_net_guard::{Host, http_client_builder};
use myctx_secret::SecretText;
use nutype::nutype;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, RequestBuilder, Response};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use url::{Url, form_urlencoded};
use zeroize::Zeroizing;

use crate::error::Error;
use crate::login::{Login, normalize};

/// For every answer except the whole vault.
pub(crate) const MAX_ANSWER_BYTES: usize = 2 * 1024 * 1024;
/// "Linux" in the list of devices of the account. The server wants the same type in every request.
const DEVICE_TYPE: &str = "8";
const DEVICE_NAME: &str = "myctx";
/// The apps of Bitwarden up to this version cannot read accounts with the new encryption, and neither can we. So the
/// server refuses such an account at once. Without a version it refuses every account. Raise it only together with
/// support for what the newer apps can read.
const CLIENT_VERSION: &str = "2026.10.0";

/// Reads everything that the server has of the account, but all of it is encrypted.
#[nutype(constructor(visibility = private), derive(Debug, AsRef, Deserialize))]
struct AccessToken(SecretText);

pub(crate) struct Connection {
    server: String,
    client: Client,
}

impl Connection {
    pub(crate) async fn open(server: &str, allowed_private_hosts: &[Host]) -> Result<Self, Error> {
        // Again, because it can come from saved data.
        let server = normalize(server)?;
        let url = Url::parse(&server).map_err(|_not_an_address| Error::InvalidAddress)?;
        let client = http_client_builder(&url, allowed_private_hosts)
            .await?
            .default_headers(headers())
            .user_agent("myctx")
            .build()?;
        Ok(Self { server, client })
    }

    /// The person made the API key for this. It gives everything the server has, but all of it is encrypted.
    pub(crate) async fn sign_in(self, login: &Login) -> Result<Session, Error> {
        #[derive(Debug, Deserialize)]
        struct Token {
            access_token: AccessToken,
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
                ("client_id", login.key.client_id.as_ref().expose()),
                ("client_secret", login.key.client_secret.as_ref().expose()),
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
        let token = Zeroizing::new(format!("Bearer {}", token.access_token.as_ref().expose()));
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

fn headers() -> HeaderMap {
    HeaderMap::from_iter([
        (ACCEPT, HeaderValue::from_static("application/json")),
        (
            HeaderName::from_static("device-type"),
            HeaderValue::from_static(DEVICE_TYPE),
        ),
        (
            HeaderName::from_static("bitwarden-client-version"),
            HeaderValue::from_static(CLIENT_VERSION),
        ),
    ])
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
}
