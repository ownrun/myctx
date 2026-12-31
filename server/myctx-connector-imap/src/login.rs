use myctx_connector_api::ConnectorError;
use myctx_types::MailLogin;

pub fn validate(login: &MailLogin) -> Result<(), ConnectorError> {
    if login.username.trim().is_empty() {
        return Err(ConnectorError::Invalid("username must not be empty".into()));
    }
    if login.username.len() > 254 || login.username.chars().any(char::is_control) {
        return Err(ConnectorError::Invalid(
            "username is invalid or too long".into(),
        ));
    }
    let password = login.password.as_ref().expose();
    if password.is_empty() {
        return Err(ConnectorError::Invalid("password must not be empty".into()));
    }
    if password.len() > 1024 || password.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err(ConnectorError::Invalid(
            "password contains invalid control characters or is too long".into(),
        ));
    }
    Ok(())
}
