//! The logins of connected services, encrypted with the database key.
use std::fmt;

use anyhow::Context;
use myctx_caller::ServiceError;
use myctx_db::Keys;
use myctx_plugin_api::PluginError;
use myctx_sealing::LoginPlace;
use myctx_types::{SealedValue, SourceUuid, UserId};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::store::SourceConfig;

/// Whose login it is and where it is sent. A login opens only for the same source, owner and server, so a changed row
/// cannot send a password elsewhere.
#[derive(Debug, Clone)]
pub struct LoginBinding {
    source: SourceUuid,
    owner: String,
    endpoint: String,
}

impl LoginBinding {
    pub fn new(source: SourceUuid, owner: UserId, config: &SourceConfig) -> Self {
        Self {
            source,
            owner: owner.to_string(),
            endpoint: config.login_endpoint(),
        }
    }

    pub fn place(&self) -> LoginPlace<'_> {
        LoginPlace {
            source: self.source,
            owner: &self.owner,
            endpoint: &self.endpoint,
        }
    }

    pub fn seal<T: Serialize>(&self, keys: &Keys, login: &T) -> Result<SealedValue, ServiceError> {
        let json = Zeroizing::new(
            serde_json::to_vec(login).map_err(|e| ServiceError::Internal(e.into()))?,
        );
        keys.seal_login(&self.place(), &json)
    }

    pub fn open<T: DeserializeOwned>(
        &self,
        keys: &Keys,
        sealed: &SealedValue,
    ) -> Result<T, ServiceError> {
        let json = keys.open_login(&self.place(), sealed)?;
        serde_json::from_slice(&json)
            .with_context(|| format!("the login of source {} is damaged", self.source))
            .map_err(ServiceError::Internal)
    }
}

/// Decrypted Paperless-ngx API token credentials (zeroized on drop; token never logged).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PaperlessCredentials {
    pub api_token: String,
}

impl fmt::Debug for PaperlessCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PaperlessCredentials")
            .field("api_token", &"[REDACTED]")
            .finish()
    }
}

impl PaperlessCredentials {
    pub fn validate(&self) -> Result<(), PluginError> {
        let trimmed = self.api_token.trim();
        if trimmed.is_empty() {
            return Err(PluginError::Invalid("API token must not be empty".into()));
        }
        if trimmed.len() > 1024 || trimmed.chars().any(char::is_control) {
            return Err(PluginError::Invalid(
                "API token contains invalid control characters or is too long".into(),
            ));
        }
        Ok(())
    }
}

/// Decrypted IMAP login credentials (zeroized on drop; password never logged).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ImapCredentials {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for ImapCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImapCredentials")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl ImapCredentials {
    pub fn validate(&self) -> Result<(), PluginError> {
        if self.username.trim().is_empty() {
            return Err(PluginError::Invalid("username must not be empty".into()));
        }
        if self.username.len() > 254 || self.username.chars().any(char::is_control) {
            return Err(PluginError::Invalid(
                "username is invalid or too long".into(),
            ));
        }
        if self.password.is_empty() {
            return Err(PluginError::Invalid("password must not be empty".into()));
        }
        if self.password.len() > 1024
            || self
                .password
                .chars()
                .any(|c| matches!(c, '\r' | '\n' | '\0'))
        {
            return Err(PluginError::Invalid(
                "password contains invalid control characters or is too long".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_shows_no_password_or_token() {
        let login = ImapCredentials {
            username: "alice@example.org".to_string(),
            password: "super-secret-value".to_string(),
        };
        let shown = format!("{login:?}");
        assert!(shown.contains("alice@example.org") && !shown.contains("super-secret-value"));
        let login = PaperlessCredentials {
            api_token: "plx-secret-token".to_string(),
        };
        assert!(!format!("{login:?}").contains("plx-secret-token"));
    }

    #[test]
    fn a_token_must_be_one_line_of_text() {
        let check = |token: &str| {
            PaperlessCredentials {
                api_token: token.to_string(),
            }
            .validate()
        };
        assert!(check("plx-secret-token").is_ok());
        assert!(check("   ").is_err());
        assert!(check("tok\r\nX-Injected: 1").is_err());
    }
}
