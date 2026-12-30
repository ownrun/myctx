use std::time::Duration;

use myctx_net_guard::{ConnectError, Host, http_client_builder};
use myctx_plugin_api::{Failure, PluginError, Reason};
use myctx_types::{PaperlessDocId, PaperlessLogin};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_DISPOSITION, HeaderValue};
use reqwest::{Client, Response, StatusCode, Url};

use crate::address::Address;
use crate::login::authorization;

pub const TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_JSON_BYTES: usize = 4 * 1024 * 1024;
const MAX_PDF_BYTES: usize = 25 * 1024 * 1024;

/// One Paperless-ngx server with the token that a person entered for it. No request goes to another server.
pub struct Server {
    address: Address,
    client: Client,
    authorization: HeaderValue,
}

impl Server {
    /// Looks up the host, but sends nothing yet.
    pub async fn connect(
        base_url: &str,
        login: &PaperlessLogin,
        allowed_private_hosts: &[Host],
    ) -> Result<Self, PluginError> {
        let address: Address = base_url.parse()?;
        let authorization = authorization(login)?;
        let client = http_client_builder(address.as_ref(), allowed_private_hosts)
            .await
            .map_err(not_connected)?
            .timeout(TIMEOUT)
            .build()
            .map_err(|error| {
                anyhow::Error::new(error).context("Failed initializing Paperless HTTP client.")
            })?;
        Ok(Self {
            address,
            client,
            authorization,
        })
    }

    /// The JSON at a path below `/api/`.
    pub async fn json(&self, path: &str, query: &[(&str, String)]) -> Result<Vec<u8>, PluginError> {
        let mut url = self.address.api(path);
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        let response = self.get(url, "application/json").await?;
        read_body(response, MAX_JSON_BYTES, "Paperless JSON response").await
    }

    /// The PDF of a document, and its name if the server says one.
    pub async fn pdf(
        &self,
        doc_id: PaperlessDocId,
    ) -> Result<(Option<String>, Vec<u8>), PluginError> {
        let url = self.address.api(&format!("documents/{doc_id}/download/"));
        let response = self.get(url, "application/pdf, */*").await?;
        let name = response
            .headers()
            .get(CONTENT_DISPOSITION)
            .and_then(|header| header.to_str().ok())
            .and_then(filename);
        let bytes = read_body(response, MAX_PDF_BYTES, "Paperless PDF download").await?;
        if !bytes.starts_with(b"%PDF-") {
            return Err(PluginError::WrongFile(
                "Downloaded Paperless file is not a valid PDF document (missing %PDF- header)."
                    .to_owned(),
            ));
        }
        Ok((name, bytes))
    }

    async fn get(&self, url: Url, accept: &'static str) -> Result<Response, PluginError> {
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

fn not_connected(error: ConnectError) -> PluginError {
    let reason = match error {
        ConnectError::InvalidUrl => {
            return PluginError::Invalid("Paperless server URL has no valid host and port.".into());
        }
        ConnectError::NotHttps => return PluginError::Invalid(format!("Paperless: {error}.")),
        ConnectError::TimedOut(_) => Reason::TimedOut,
        _ => Reason::Other,
    };
    let text = format!("Paperless connection failed: {error}.");
    PluginError::Unavailable(Failure {
        reason,
        error: anyhow::Error::new(error).context(text),
    })
}

/// Without the cause, which can name the address that the host led to.
fn no_answer(error: reqwest::Error) -> PluginError {
    if error.is_timeout() {
        PluginError::unavailable(Reason::TimedOut, "Paperless-ngx request timed out.")
    } else if error.is_connect() {
        PluginError::unavailable(Reason::Other, "Paperless-ngx connection failed.")
    } else {
        PluginError::unavailable(Reason::Other, "Paperless-ngx HTTP request failed.")
    }
}

fn check_status(status: StatusCode) -> Result<(), PluginError> {
    let code = status.as_u16();
    match status {
        _ if status.is_success() => Ok(()),
        _ if status.is_redirection() => Err(PluginError::unavailable(
            Reason::Redirected,
            "Paperless-ngx server returned an HTTP redirect; configure the final canonical server URL directly.",
        )),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(PluginError::unavailable(
            Reason::LoginRefused,
            format!("Paperless-ngx rejected the API token (HTTP {code})."),
        )),
        StatusCode::NOT_FOUND => Err(PluginError::NotFound),
        _ => Err(PluginError::unavailable(
            Reason::Other,
            format!("Paperless-ngx request failed (HTTP {code})."),
        )),
    }
}

async fn read_body(
    mut response: Response,
    max_bytes: usize,
    what: &str,
) -> Result<Vec<u8>, PluginError> {
    if let Some(declared) = response.content_length()
        && declared > max_bytes as u64
    {
        return Err(PluginError::TooLarge(format!(
            "{what} ({declared} bytes) exceeds maximum allowed size ({max_bytes} bytes)."
        )));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(no_answer)? {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(PluginError::TooLarge(format!(
                "{what} exceeds maximum allowed size ({max_bytes} bytes)."
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn filename(disposition: &str) -> Option<String> {
    disposition.split(';').find_map(|part| {
        let part = part.trim();
        let name = part
            .strip_prefix("filename=")
            .or_else(|| part.strip_prefix("FILENAME="))?;
        let name = name.trim().trim_matches('"').trim_matches('\'');
        (!name.is_empty()).then(|| name.to_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::explain::explain;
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
        let Err(refused @ PluginError::Invalid(_)) = refused else {
            anyhow::bail!("a public server was accepted without https");
        };
        assert_eq!(
            refused.to_string(),
            "Paperless: the address must start with https, unless its host is an allowed private host."
        );
        assert_eq!(
            explain(&refused),
            "Check the URL and the API token of Paperless-ngx in Settings. The URL must start with https, unless the server allows its private host. If you change the URL, enter the API token again."
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_redirect_is_not_followed() -> anyhow::Result<()> {
        let server = connect(|_| (302, Vec::new())).await?;
        let refused = server.json("tags/", &[]).await;
        assert!(
            matches!(&refused, Err(PluginError::Unavailable(why)) if why.reason == Reason::Redirected),
            "{refused:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_refused_token_is_not_shown() -> anyhow::Result<()> {
        let base_url = address_of(|_| (200, b"{}".to_vec())).await?;
        let hosts = ["127.0.0.1".parse()?];
        let server = Server::connect(&base_url, &login("horse-battery"), &hosts).await?;
        let Err(PluginError::Unavailable(refused)) = server.json("tags/", &[]).await else {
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
    async fn an_answer_has_a_size_limit() -> anyhow::Result<()> {
        let server = connect(|path| {
            let size = MAX_JSON_BYTES + usize::from(path.ends_with("tags/"));
            (200, vec![b' '; size])
        })
        .await?;
        assert_eq!(server.json("documents/", &[]).await?.len(), MAX_JSON_BYTES);
        let refused = server.json("tags/", &[]).await;
        assert!(matches!(refused, Err(PluginError::TooLarge(_))));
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
        let (name, bytes) = server.pdf(PaperlessDocId::try_new(418)?).await?;
        assert_eq!((name, bytes), (None, b"%PDF-1.7".to_vec()));
        let refused = server.pdf(PaperlessDocId::try_new(419)?).await;
        assert!(matches!(refused, Err(PluginError::WrongFile(_))));
        Ok(())
    }

    #[test]
    fn a_header_can_name_the_file() {
        assert_eq!(
            filename(r#"attachment; filename="lease 2026.pdf""#).as_deref(),
            Some("lease 2026.pdf")
        );
        assert_eq!(filename("attachment"), None);
    }
}
