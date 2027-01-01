use anyhow::Context as _;
use myctx_secret::SecretBytes;
use nutype::nutype;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::ConnectorError;

/// The login of one connection, as the JSON that is sealed in the database. Only its system reads the fields.
#[nutype(constructor(visibility = private), derive(Debug, Clone, AsRef))]
pub struct Login(SecretBytes);

impl Login {
    /// The fields keep their order, because a login that did not change must seal to the same value.
    pub fn of(login: &impl Serialize) -> Result<Self, ConnectorError> {
        let json = serde_json::to_vec(login).context("the login has no JSON")?;
        Ok(Self::new(json.into()))
    }

    pub fn from_json(json: SecretBytes) -> Self {
        Self::new(json)
    }

    pub fn as_json(&self) -> &[u8] {
        self.as_ref().expose()
    }

    pub fn read<T: DeserializeOwned>(&self) -> Result<T, ConnectorError> {
        // The error of the parser can repeat a part of the login.
        serde_json::from_slice(self.as_json())
            .map_err(|_repeats_the_login| anyhow::anyhow!("the login is damaged").into())
    }
}

pub trait Usernames {
    fn name(&self, login: &Login) -> Result<String, ConnectorError>;

    /// The same secret for another username.
    fn rename(&self, login: &Login, name: &str) -> Result<Login, ConnectorError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_login_shows_nothing_of_itself() -> anyhow::Result<()> {
        let login = Login::of(&serde_json::json!({"token": "secret-token"}))?;
        assert!(!format!("{login:?}").contains("secret-token"));
        let wrong = login.read::<u8>().map_err(|err| format!("{err:?}"));
        assert!(wrong.is_err_and(|text| !text.contains("secret-token")));
        Ok(())
    }
}
