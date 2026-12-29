use std::fmt;

use myctx_plugin_api::PluginError;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_shows_no_token() {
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
