//! Where the vault is, and the API key of its owner.

use myctx_net_guard::ServerAddress;
use myctx_types::{BitwardenClientId, BitwardenClientSecret};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::ZeroizeOnDrop;

use crate::error::Error;

pub(crate) const MAX_TEXT: usize = 512;

/// Where the vault is, and the personal API key of its owner.
#[derive(Debug)]
pub(crate) struct Login {
    pub(crate) server: ServerAddress,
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
            server: server.parse()?,
            key: key.checked()?,
        })
    }
}

#[cfg(test)]
mod tests {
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

    #[test]
    fn upper_case_in_the_email_address_makes_no_difference() -> anyhow::Result<()> {
        let login = login(
            "https://vault.example.com",
            " Alice@Example.com ",
            CLIENT_ID,
            "secret",
        )?;
        assert_eq!(login.key.email, "alice@example.com");
        Ok(())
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
