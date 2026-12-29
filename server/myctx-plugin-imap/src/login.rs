use myctx_plugin_api::PluginError;
use myctx_types::MailLogin;

pub fn validate(login: &MailLogin) -> Result<(), PluginError> {
    if login.username.trim().is_empty() {
        return Err(PluginError::Invalid("username must not be empty".into()));
    }
    if login.username.len() > 254 || login.username.chars().any(char::is_control) {
        return Err(PluginError::Invalid(
            "username is invalid or too long".into(),
        ));
    }
    if login.password.is_empty() {
        return Err(PluginError::Invalid("password must not be empty".into()));
    }
    if login.password.len() > 1024
        || login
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
