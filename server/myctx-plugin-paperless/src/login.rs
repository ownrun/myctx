use myctx_plugin_api::PluginError;
use myctx_types::PaperlessLogin;

pub fn validate(login: &PaperlessLogin) -> Result<(), PluginError> {
    let trimmed = login.api_token.trim();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_shows_no_token() {
        let login = PaperlessLogin {
            api_token: "plx-secret-token".to_string(),
        };
        assert!(!format!("{login:?}").contains("plx-secret-token"));
    }

    #[test]
    fn a_token_must_be_one_line_of_text() {
        let check = |token: &str| {
            validate(&PaperlessLogin {
                api_token: token.to_string(),
            })
        };
        assert!(check("plx-secret-token").is_ok());
        assert!(check("   ").is_err());
        assert!(check("tok\r\nX-Injected: 1").is_err());
    }
}
