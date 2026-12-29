use std::fmt;

use anyhow::Context as _;
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::PluginError;

/// The login of one connection, as the JSON that is sealed in the database. Only its system reads the fields.
#[derive(Clone)]
pub struct Login(Zeroizing<Vec<u8>>);

impl Login {
    /// The fields keep their order, because a login that did not change must seal to the same value.
    pub fn of(login: &impl Serialize) -> Result<Self, PluginError> {
        let json = serde_json::to_vec(login).context("the login has no JSON")?;
        Ok(Self::from_json(Zeroizing::new(json)))
    }

    pub fn from_json(json: Zeroizing<Vec<u8>>) -> Self {
        Self(json)
    }

    pub fn as_json(&self) -> &[u8] {
        &self.0
    }

    pub fn read<T: DeserializeOwned>(&self) -> Result<T, PluginError> {
        // The error of the parser can repeat a part of the login.
        serde_json::from_slice(&self.0)
            .map_err(|_repeats_the_login| anyhow::anyhow!("the login is damaged").into())
    }
}

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Login([REDACTED])")
    }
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
