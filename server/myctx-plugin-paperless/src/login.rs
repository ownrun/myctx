use myctx_plugin_api::PluginError;
use myctx_types::PaperlessLogin;

pub fn validate(login: &PaperlessLogin) -> Result<(), PluginError> {
    let token = login.api_token.as_ref().expose();
    if token.is_empty() {
        return Err(PluginError::Invalid("API token must not be empty".into()));
    }
    if token.len() > 1024 || token.chars().any(char::is_control) {
        return Err(PluginError::Invalid(
            "API token contains invalid control characters or is too long".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use myctx_types::PaperlessToken;

    use super::*;

    #[test]
    fn a_token_must_be_one_line_of_text() {
        let check = |token: &str| {
            validate(&PaperlessLogin {
                api_token: PaperlessToken::new(token.into()),
            })
        };
        assert!(check("plx-secret-token").is_ok());
        assert!(check("   ").is_err());
        assert!(check("tok\r\nX-Injected: 1").is_err());
    }
}
