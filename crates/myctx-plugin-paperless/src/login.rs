use myctx_plugin_api::PluginError;
use myctx_types::PaperlessLogin;
use reqwest::header::HeaderValue;

const MAX_TOKEN_BYTES: usize = 1024;

/// What each request sends. It also checks a token that a person entered, so nobody saves one that cannot be sent.
pub fn authorization(login: &PaperlessLogin) -> Result<HeaderValue, PluginError> {
    let token = login.api_token.as_ref().expose();
    if token.is_empty() {
        return Err(PluginError::Invalid("API token must not be empty".into()));
    }
    let mut header = (token.len() <= MAX_TOKEN_BYTES && !token.contains(char::is_control))
        .then(|| HeaderValue::from_str(&format!("Token {token}")).ok())
        .flatten()
        .ok_or_else(|| {
            PluginError::Invalid(
                "API token has characters that are not allowed, or is too long".into(),
            )
        })?;
    header.set_sensitive(true);
    Ok(header)
}

#[cfg(test)]
mod tests {
    use myctx_types::PaperlessToken;

    use super::*;

    fn header(token: &str) -> Result<HeaderValue, PluginError> {
        authorization(&PaperlessLogin {
            api_token: PaperlessToken::new(token.into()),
        })
    }

    #[test]
    fn a_token_must_be_one_line_of_text() {
        assert!(header("   ").is_err());
        assert!(header("tok\r\nX-Injected: 1").is_err());
        assert!(header("café").is_err());
        assert!(header(&"t".repeat(MAX_TOKEN_BYTES)).is_ok());
        assert!(header(&"t".repeat(MAX_TOKEN_BYTES + 1)).is_err());
    }

    #[test]
    fn the_header_hides_the_token() -> anyhow::Result<()> {
        let header = header(" horse-battery ")?;
        assert_eq!(header, "Token horse-battery");
        assert!(!format!("{header:?}").contains("horse"));
        Ok(())
    }
}
