use std::time::Duration;

use myctx_connector_api::{ConnectorError, Failure, Reason};
use myctx_net_guard::{AddressError, ConnectError, Host, ServerAddress, http_client_builder};
use myctx_types::PaperlessLogin;
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderValue};
use reqwest::{Client, Method, RequestBuilder, Response, StatusCode, Url};

use crate::doc_id::PaperlessDocId;
use crate::login::authorization;

pub const TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_JSON_BYTES: usize = 4 * 1024 * 1024;

/// One Paperless-ngx server with the token that a person entered for it. No request goes to another server.
pub struct Server {
    address: ServerAddress,
    client: Client,
    authorization: HeaderValue,
}

impl Server {
    /// Looks up the host, but sends nothing yet.
    pub async fn connect(
        base_url: &str,
        login: &PaperlessLogin,
        allowed_private_hosts: &[Host],
    ) -> Result<Self, ConnectorError> {
        let address: ServerAddress = base_url.parse().map_err(wrong_address)?;
        let authorization = authorization(login)?;
        let client = http_client_builder(address.as_ref(), allowed_private_hosts)
            .await
            .map_err(not_connected)?
            .retry(reqwest::retry::never())
            .timeout(TIMEOUT)
            .build()
            .map_err(|error| {
                anyhow::Error::new(error).context("Failed initializing Paperless-ngx HTTP client.")
            })?;
        Ok(Self {
            address,
            client,
            authorization,
        })
    }

    /// The first page of a list, which every server has.
    pub async fn first_page(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<Vec<u8>, ConnectorError> {
        self.json(path, query).await.map_err(|error| match error {
            ConnectorError::NotFound => ConnectorError::Invalid(format!(
                "Paperless-ngx was not found: `api/{path}` is missing below this URL. Check the URL in Settings."
            )),
            error => error,
        })
    }

    /// The JSON at a path below `/api/`.
    pub async fn json(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<Vec<u8>, ConnectorError> {
        let mut url = api(&self.address, path);
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        let response = self.get(url, "application/json").await?;
        read_body(response, MAX_JSON_BYTES).await?.ok_or_else(|| {
            ConnectorError::TooLarge(format!(
                "The answer of Paperless-ngx is larger than {}.",
                size(MAX_JSON_BYTES)
            ))
        })
    }

    /// The PDF of a document. It has the name of the original file, and not the one in the header, which old versions of
    /// Paperless-ngx damage.
    pub async fn pdf(
        &self,
        doc_id: PaperlessDocId,
        max_bytes: u64,
    ) -> Result<Vec<u8>, ConnectorError> {
        let max_bytes = usize::try_from(max_bytes).unwrap_or(usize::MAX);
        let url = api(&self.address, &format!("documents/{doc_id}/download/"));
        let response = self.get(url, "application/pdf, */*").await?;
        let bytes = read_body(response, max_bytes).await?.ok_or_else(|| {
            ConnectorError::TooLarge(format!(
                "The PDF is larger than {}. Import the document without it.",
                size(max_bytes)
            ))
        })?;
        if !bytes.starts_with(b"%PDF-") {
            return Err(ConnectorError::WrongFile(
                "Downloaded Paperless-ngx file is not a valid PDF document (missing %PDF- header)."
                    .to_owned(),
            ));
        }
        Ok(bytes)
    }

    pub(crate) fn link(&self, id: PaperlessDocId) -> String {
        format!(
            "{}/documents/{id}",
            self.address.as_str().trim_end_matches('/')
        )
    }

    pub(crate) fn change(&self, method: Method, path: &str) -> RequestBuilder {
        self.client
            .request(method, api(&self.address, path))
            .header(AUTHORIZATION, self.authorization.clone())
            .header(ACCEPT, "application/json")
    }

    async fn get(&self, url: Url, accept: &'static str) -> Result<Response, ConnectorError> {
        let response = self
            .client
            .get(url)
            .header(AUTHORIZATION, self.authorization.clone())
            .header(ACCEPT, accept)
            .send()
            .await
            .map_err(no_answer)?;
        check_status(response.status())?;
        Ok(response)
    }
}

fn not_connected(error: ConnectError) -> ConnectorError {
    let reason = match error {
        ConnectError::NotHttps => {
            return ConnectorError::Invalid(format!("Paperless-ngx: {error}."));
        }
        ConnectError::TimedOut(_) => Reason::TimedOut,
        _ => Reason::Other,
    };
    let text = format!("Paperless-ngx connection failed: {error}.");
    ConnectorError::Unavailable(Failure::new(
        reason,
        anyhow::Error::new(error).context(text),
    ))
}

/// The server can be below a path.
fn api(address: &ServerAddress, path: &str) -> Url {
    let mut url = address.as_ref().clone();
    url.set_path(&format!("{}/api/{path}", url.path().trim_end_matches('/')));
    url
}

pub fn wrong_address(error: AddressError) -> ConnectorError {
    ConnectorError::Invalid(format!("Paperless-ngx: {error}."))
}

/// Without the cause, which can name the address that the host led to.
fn no_answer(error: reqwest::Error) -> ConnectorError {
    if error.is_timeout() {
        ConnectorError::unavailable(Reason::TimedOut, "Paperless-ngx request timed out.")
    } else if error.is_connect() {
        ConnectorError::unavailable(Reason::Other, "Paperless-ngx connection failed.")
    } else {
        ConnectorError::unavailable(Reason::Other, "Paperless-ngx HTTP request failed.")
    }
}

/// A definite refusal. In particular a gateway timeout can follow a successful change.
pub(crate) fn refused(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::METHOD_NOT_ALLOWED
            | StatusCode::PAYLOAD_TOO_LARGE
            | StatusCode::UNSUPPORTED_MEDIA_TYPE
    )
}

fn check_status(status: StatusCode) -> Result<(), ConnectorError> {
    let code = status.as_u16();
    match status {
        _ if status.is_success() => Ok(()),
        _ if status.is_redirection() => Err(ConnectorError::unavailable(
            Reason::Redirected,
            "Paperless-ngx server returned an HTTP redirect; configure the final canonical server URL directly.",
        )),
        // Paperless-ngx answers a wrong token with 401. This is a user without a right, for example to see tags, or a proxy.
        StatusCode::FORBIDDEN => Err(ConnectorError::Refused(format!(
            "Paperless-ngx or a proxy in front of it does not allow this (HTTP {code}). Check the rights of the user of the API token, and the proxy if there is one."
        ))),
        StatusCode::UNAUTHORIZED => Err(ConnectorError::unavailable(
            Reason::LoginRefused,
            format!("Paperless-ngx rejected the API token (HTTP {code})."),
        )),
        StatusCode::NOT_FOUND => Err(ConnectorError::NotFound),
        _ => Err(ConnectorError::unavailable(
            Reason::Other,
            format!("Paperless-ngx request failed (HTTP {code})."),
        )),
    }
}

/// `None` if the answer is larger.
pub(crate) async fn read_body(
    mut response: Response,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, ConnectorError> {
    if response
        .content_length()
        .is_some_and(|declared| declared > max_bytes as u64)
    {
        return Ok(None);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(no_answer)? {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

/// A limit as a person writes it.
pub fn size(bytes: usize) -> String {
    const MIB: usize = 1024 * 1024;
    if bytes.is_multiple_of(MIB) {
        format!("{} MiB", bytes / MIB)
    } else {
        format!("{bytes} bytes")
    }
}

#[cfg(test)]
mod tests {
    use myctx_connector_api::Connector as _;

    use super::*;
    use crate::PaperlessConnector;
    use crate::fake_server::{TOKEN, address_of, connect, login};

    #[tokio::test]
    async fn a_private_host_needs_permission() -> anyhow::Result<()> {
        let login = login(TOKEN);
        let refused = Server::connect("https://localhost:8000", &login, &[]).await;
        assert!(refused.is_err_and(|error| error.to_string().contains("private/reserved address")));
        Server::connect("http://[::1]:8000", &login, &["[::1]".parse()?]).await?;
        Ok(())
    }

    #[tokio::test]
    async fn a_public_server_without_https_is_a_wrong_setting() -> anyhow::Result<()> {
        let refused = Server::connect("http://paperless.example.com", &login(TOKEN), &[]).await;
        let Err(refused @ ConnectorError::Invalid(_)) = refused else {
            anyhow::bail!("a public server was accepted without https");
        };
        assert_eq!(
            refused.to_string(),
            "Paperless-ngx: the address must start with https, unless its host is an allowed private host."
        );
        assert_eq!(
            PaperlessConnector.explain(&refused),
            "Check the URL and the API token of Paperless-ngx in Settings. The URL must start with https, unless the server allows its private host. If you change the URL, enter the API token again."
        );
        Ok(())
    }

    #[test]
    fn requests_stay_below_the_path_of_the_server() -> anyhow::Result<()> {
        let url = |entered: &str| anyhow::Ok(api(&entered.parse()?, "tags/").to_string());
        assert_eq!(
            url("https://paperless.example.com")?,
            "https://paperless.example.com/api/tags/"
        );
        assert_eq!(
            url("https://docs.example.com:8443/my%20scans//")?,
            "https://docs.example.com:8443/my%20scans/api/tags/"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_redirect_is_not_followed() -> anyhow::Result<()> {
        let server = connect(|_| (302, Vec::new())).await?;
        let refused = server.json("tags/", &[]).await;
        assert!(
            matches!(&refused, Err(ConnectorError::Unavailable(why)) if why.reason == Reason::Redirected),
            "{refused:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_refused_token_is_not_shown() -> anyhow::Result<()> {
        let base_url = address_of(|_| (200, b"{}".to_vec())).await?;
        let hosts = ["127.0.0.1".parse()?];
        let server = Server::connect(&base_url, &login("horse-battery"), &hosts).await?;
        let Err(ConnectorError::Unavailable(refused)) = server.json("tags/", &[]).await else {
            anyhow::bail!("expected a refused login");
        };
        assert_eq!(refused.reason, Reason::LoginRefused);
        assert_eq!(
            format!("{:#}", refused.error),
            "Paperless-ngx rejected the API token (HTTP 401)."
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_missing_right_is_not_a_wrong_token() -> anyhow::Result<()> {
        let server = connect(|_| (403, Vec::new())).await?;
        let Err(refused @ ConnectorError::Refused(_)) = server.json("tags/", &[]).await else {
            anyhow::bail!("expected a missing right");
        };
        assert!(
            PaperlessConnector
                .explain(&refused)
                .contains("the proxy if there is one")
        );
        Ok(())
    }

    #[tokio::test]
    async fn an_answer_has_a_size_limit() -> anyhow::Result<()> {
        let server = connect(|path| {
            let size = MAX_JSON_BYTES + usize::from(path.ends_with("tags/"));
            (200, vec![b' '; size])
        })
        .await?;
        assert_eq!(server.json("documents/", &[]).await?.len(), MAX_JSON_BYTES);
        let refused = server.json("tags/", &[]).await;
        assert!(
            matches!(&refused, Err(ConnectorError::TooLarge(text)) if text.contains("larger than 4 MiB")),
            "{refused:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn only_a_pdf_is_a_pdf() -> anyhow::Result<()> {
        let server = connect(|path| {
            let file = if path.contains("/418/") {
                "%PDF-1.7"
            } else {
                "<html>"
            };
            (200, file.as_bytes().to_vec())
        })
        .await?;
        assert_eq!(
            server.pdf(PaperlessDocId::try_new(418)?, 8).await?,
            b"%PDF-1.7"
        );
        let refused = server.pdf(PaperlessDocId::try_new(419)?, 8).await;
        assert!(matches!(refused, Err(ConnectorError::WrongFile(_))));
        let refused = server.pdf(PaperlessDocId::try_new(418)?, 7).await;
        assert!(
            matches!(&refused, Err(ConnectorError::TooLarge(text)) if text.contains("larger than 7 bytes")),
            "{refused:?}"
        );
        Ok(())
    }
}
