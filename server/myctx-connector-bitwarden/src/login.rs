//! Where the vault is, and the API key of its owner.

use myctx_net_guard::Host;
use myctx_types::{BitwardenClientId, BitwardenClientSecret};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;
use zeroize::ZeroizeOnDrop;

use crate::error::Error;

pub(crate) const MAX_TEXT: usize = 512;

/// Where the vault is, and the personal API key of its owner.
#[derive(Debug)]
pub(crate) struct Login {
    pub(crate) server: String,
    pub(crate) key: ApiKey,
}

/// The personal API key of an account. It is wiped.
#[derive(Debug, Serialize, Deserialize, ZeroizeOnDrop)]
pub(crate) struct ApiKey {
    /// It must come from the person: `start` says why.
    pub(crate) email: String,
    // The server seals the key as JSON.
    #[serde(serialize_with = "myctx_secret::expose_in_json")]
    #[zeroize(skip)] // It wipes itself.
    pub(crate) client_id: BitwardenClientId,
    #[serde(serialize_with = "myctx_secret::expose_in_json")]
    #[zeroize(skip)]
    pub(crate) client_secret: BitwardenClientSecret,
    /// A random ID that stays the same for a key, because the server lists each one as a device of the account.
    #[serde(default = "Uuid::now_v7")]
    #[zeroize(skip)]
    pub(crate) device: Uuid,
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
        let is_personal = self
            .client_id
            .as_ref()
            .expose()
            .strip_prefix("user.")
            .is_some_and(|user| Uuid::parse_str(user).is_ok());
        let secret = self.client_secret.as_ref().expose();
        if !is_personal || secret.is_empty() || secret.len() > MAX_TEXT {
            return Err(Error::InvalidApiKey);
        }
        Ok(self)
    }
}

impl Login {
    pub(crate) fn new(server: &str, key: ApiKey) -> Result<Self, Error> {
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
        // The parser accepts hosts that nobody can look up, so the host is checked as for the connection.
        && url.host_str().is_some_and(|host| host.parse::<Host>().is_ok())
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.port() != Some(0);
    if !is_plain || server.contains(char::is_control) {
        return Err(Error::InvalidAddress);
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    const CLIENT_ID: &str = "user.00000000-0000-4000-8000-000000000001";

    fn login(server: &str, email: &str, client_id: &str, secret: &str) -> Result<Login, Error> {
        let key = ApiKey {
            email: email.to_owned(),
            client_id: BitwardenClientId::new(client_id.into()),
            client_secret: BitwardenClientSecret::new(secret.into()),
            device: Uuid::nil(),
        };
        Login::new(server, key)
    }

    #[rstest]
    #[case(" https://vault.example.com/ ", "https://vault.example.com")]
    #[case("https://example.com:8443/vault//", "https://example.com:8443/vault")]
    #[case("http://[fd00::1]:8080", "http://[fd00::1]:8080")]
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
    #[case("https://vault..example.com")]
    #[case("https://vault.example.com/\r\nX-Other: 1")]
    fn refuses_other_addresses(#[case] server: &str) {
        let refused = login(server, "alice@example.com", CLIENT_ID, "secret");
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
}
