use myctx_connector_api::ConnectorError;
use myctx_types::PaperlessLogin;
use reqwest::header::HeaderValue;

const MAX_TOKEN_BYTES: usize = 1024;

/// What each request sends. It also checks a token that a person entered, so nobody saves one that cannot be sent.
pub fn authorization(login: &PaperlessLogin) -> Result<HeaderValue, ConnectorError> {
    let token = login.api_token.as_ref().expose();
    if token.is_empty() {
        return Err(ConnectorError::Invalid(
            "API token must not be empty".into(),
        ));
    }
    if token.len() > MAX_TOKEN_BYTES {
        return Err(ConnectorError::Invalid(format!(
            "API token must have at most {MAX_TOKEN_BYTES} bytes, not {}",
            token.len()
        )));
    }
    let mut header = (!token.contains(char::is_control))
        .then(|| HeaderValue::from_str(&format!("Token {token}")).ok())
        .flatten()
        .ok_or_else(|| {
            ConnectorError::Invalid("API token has characters that are not allowed".into())
        })?;
    header.set_sensitive(true);
    Ok(header)
}

#[cfg(test)]
mod tests {
    use myctx_types::PaperlessToken;

    use super::*;

    fn header(token: &str) -> Result<HeaderValue, ConnectorError> {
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
        let refused = header(&"t".repeat(MAX_TOKEN_BYTES + 1)).map_err(|error| error.to_string());
        assert_eq!(
            refused,
            Err("API token must have at most 1024 bytes, not 1025".to_owned())
        );
    }

    #[test]
    fn the_header_hides_the_token() -> anyhow::Result<()> {
        let header = header(" horse-battery ")?;
        assert_eq!(header, "Token horse-battery");
        assert!(!format!("{header:?}").contains("horse"));
        Ok(())
    }
}
