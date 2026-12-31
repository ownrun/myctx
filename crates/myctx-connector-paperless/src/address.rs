use std::str::FromStr;

use myctx_connector_api::ConnectorError;
use myctx_net_guard::Host;
use nutype::nutype;
use url::Url;

/// Where a person has a Paperless-ngx server.
#[nutype(validate(with = check, error = AddressError), derive(AsRef))]
pub struct Address(Url);

/// It does not show what was entered, because that can have a password.
#[derive(Debug, thiserror::Error)]
pub enum AddressError {
    #[error(
        "Paperless-ngx server URL must be a valid http:// or https:// URL without whitespace or control characters."
    )]
    Characters,
    #[error("Paperless-ngx server URL must be a valid http:// or https:// URL.")]
    NoUrl,
    #[error("Paperless-ngx server URL must use http:// or https://.")]
    Scheme,
    #[error("Paperless-ngx server URL has no valid host.")]
    Host,
    #[error("Paperless-ngx server URL must not contain embedded credentials.")]
    Credentials,
    #[error("Paperless-ngx server URL must not contain query parameters or fragments.")]
    QueryOrFragment,
    #[error("Paperless-ngx server URL must not have port 0.")]
    PortZero,
}

impl From<AddressError> for ConnectorError {
    fn from(error: AddressError) -> Self {
        Self::Invalid(error.to_string())
    }
}

impl FromStr for Address {
    type Err = AddressError;

    fn from_str(entered: &str) -> Result<Self, AddressError> {
        let entered = entered.trim();
        // The parser drops some of them without a word.
        if entered.is_empty() || entered.contains(|c: char| c.is_control() || c.is_whitespace()) {
            return Err(AddressError::Characters);
        }
        Self::try_new(Url::parse(entered).map_err(|_not_a_url| AddressError::NoUrl)?)
    }
}

/// The parser accepts hosts that nobody can look up, so the host is checked as for the connection.
fn check(url: &Url) -> Result<(), AddressError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(AddressError::Scheme);
    }
    if url
        .host_str()
        .is_none_or(|host| host.parse::<Host>().is_err())
    {
        return Err(AddressError::Host);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AddressError::Credentials);
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(AddressError::QueryOrFragment);
    }
    if url.port() == Some(0) {
        return Err(AddressError::PortZero);
    }
    Ok(())
}

impl Address {
    /// As the settings keep it. The saved login names it too, so this text must stay the same.
    pub fn saved(&self) -> &str {
        self.as_ref().as_str().trim_end_matches('/')
    }

    /// The server can be below a path.
    pub fn api(&self, path: &str) -> Url {
        let mut url = self.as_ref().clone();
        url.set_path(&format!("{}/api/{path}", url.path().trim_end_matches('/')));
        url
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_saved_without_a_slash_at_the_end() -> anyhow::Result<()> {
        let saved = |entered: &str| anyhow::Ok(entered.parse::<Address>()?.saved().to_owned());
        assert_eq!(
            saved("https://paperless.example.com/")?,
            "https://paperless.example.com"
        );
        assert_eq!(
            saved("  https://docs.example.com:8443/paperless///  ")?,
            "https://docs.example.com:8443/paperless"
        );
        assert_eq!(saved("http://127.0.0.1:8000")?, "http://127.0.0.1:8000");
        Ok(())
    }

    #[test]
    fn requests_stay_below_the_path_of_the_server() -> anyhow::Result<()> {
        let api = |entered: &str| anyhow::Ok(entered.parse::<Address>()?.api("tags/").to_string());
        assert_eq!(
            api("https://paperless.example.com")?,
            "https://paperless.example.com/api/tags/"
        );
        assert_eq!(
            api("https://docs.example.com:8443/my%20scans//")?,
            "https://docs.example.com:8443/my%20scans/api/tags/"
        );
        Ok(())
    }

    #[test]
    fn a_wrong_address_is_refused() {
        [
            "",
            "   ",
            "ftp://paperless.example.com",
            "file:///etc/passwd",
            "https://",
            "https://user:pass@paperless.example.com",
            "https://user@paperless.example.com",
            "https://paperless.example.com?foo=bar",
            "https://paperless.example.com#section",
            "https://paperless.example.com:0",
            "https://paperless..example.com",
            "https://paperless.example.com/\r\nX-Injected: 1",
            "https://paperless.example.com/with space",
            "paperless.example.com",
        ]
        .into_iter()
        .for_each(|bad| assert!(bad.parse::<Address>().is_err(), "{bad:?}"));
    }
}
