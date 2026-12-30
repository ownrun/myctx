use myctx_plugin_api::PluginError;
use url::Url;

/// Validate and normalize a Paperless-ngx base URL:
/// - `http://` or `https://` scheme only
/// - non-empty host
/// - no username/password userinfo, query string, or fragment
/// - trimmed trailing `/`
pub fn validate_and_normalize_base_url(raw: &str) -> Result<String, PluginError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(PluginError::Invalid(
            "Paperless server URL must be a valid http:// or https:// URL without whitespace or control characters."
                .to_string(),
        ));
    }

    let parsed = Url::parse(trimmed).map_err(|_not_a_url| {
        PluginError::Invalid(
            "Paperless server URL must be a valid http:// or https:// URL.".to_string(),
        )
    })?;

    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(PluginError::Invalid(
            "Paperless server URL must use http:// or https://.".to_string(),
        ));
    }

    let Some(host) = parsed.host_str() else {
        return Err(PluginError::Invalid(
            "Paperless server URL must include a hostname.".to_string(),
        ));
    };
    if host.is_empty() {
        return Err(PluginError::Invalid(
            "Paperless server URL must include a hostname.".to_string(),
        ));
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(PluginError::Invalid(
            "Paperless server URL must not contain embedded credentials.".to_string(),
        ));
    }

    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(PluginError::Invalid(
            "Paperless server URL must not contain query parameters or fragments.".to_string(),
        ));
    }

    if parsed.port() == Some(0) {
        return Err(PluginError::Invalid(
            "Paperless server URL must not have port 0.".to_string(),
        ));
    }

    let normalized = parsed.as_str().trim_end_matches('/').to_string();
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_and_normalize_base_url_enforces_strict_rules() -> anyhow::Result<()> {
        assert_eq!(
            validate_and_normalize_base_url("https://paperless.example.com/")?,
            "https://paperless.example.com"
        );
        assert_eq!(
            validate_and_normalize_base_url("  https://docs.example.com:8443/paperless///  ")?,
            "https://docs.example.com:8443/paperless"
        );
        assert_eq!(
            validate_and_normalize_base_url("http://127.0.0.1:8000")?,
            "http://127.0.0.1:8000"
        );

        let bad_urls = [
            "",
            "   ",
            "ftp://paperless.example.com",
            "file:///etc/passwd",
            "https://user:pass@paperless.example.com",
            "https://user@paperless.example.com",
            "https://paperless.example.com?foo=bar",
            "https://paperless.example.com#section",
            "https://paperless.example.com:0",
            "https://paperless.example.com/\r\nX-Injected: 1",
            "https://paperless.example.com/with space",
            "paperless.example.com",
        ];
        bad_urls.into_iter().for_each(|bad| {
            assert!(
                validate_and_normalize_base_url(bad).is_err(),
                "expected invalid base_url to be rejected: {bad:?}"
            );
        });
        Ok(())
    }
}
