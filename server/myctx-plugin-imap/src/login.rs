use std::fmt;

use myctx_plugin_api::PluginError;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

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
    fn debug_shows_no_password() {
        let login = ImapCredentials {
            username: "alice@example.org".to_string(),
            password: "super-secret-value".to_string(),
        };
        let shown = format!("{login:?}");
        assert!(shown.contains("alice@example.org") && !shown.contains("super-secret-value"));
    }
}
