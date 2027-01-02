use anyhow::Result;
use myctx_config::Config;
use myctx_mcp::options::McpOptions;
use url::Origin;

/// rmcp requires an explicit port, even for the default port of the scheme.
pub(crate) fn rmcp_allowed_origins(origins: &[Origin]) -> Result<Vec<String>> {
    origins
        .iter()
        .map(|origin| match origin {
            Origin::Tuple(scheme, host, port) => Ok(format!("{scheme}://{host}:{port}")),
            Origin::Opaque(_) => anyhow::bail!("origin missing host"),
        })
        .collect()
}

pub fn mcp_options(config: &Config) -> Result<McpOptions> {
    let server = &config.server;
    Ok(McpOptions {
        public_base_url: server.public_base_url_trimmed().to_owned(),
        allowed_host: server.public_host()?,
        allowed_origins: rmcp_allowed_origins(&server.allowed_origins)?,
        max_request_body_bytes: server.mcp_max_request_body_bytes,
        slow_search_time: server.mcp_request_timeout.into_inner() * 2 / 3,
        allow_inline_images: config.files.allow_inline_images,
        max_inline_image_bytes: config.files.max_inline_image_bytes,
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use myctx_config::RuntimeSecrets;

    use super::*;

    // No value here is the default, and similar ones differ.
    const SETTINGS: &str = r#"
[server]
public_base_url = "https://ctx.example.com:8443/"
mcp_max_request_body_bytes = 3000001
mcp_request_timeout = "42s"

[server.origins]
base = "none"
additional = ["https://chat.example.com", "http://127.0.0.1:3000"]

[auth.provider]
id = "first"
issuer = "https://first.example.com"
client_id = "first-client"

[files]
blob_dir = "/tmp/myctx-files"
max_blob_bytes = 9000002
max_direct_upload_bytes = 1000003
max_inline_image_bytes = 1000004
allow_inline_images = false
"#;

    #[test]
    fn only_rmcp_needs_explicit_default_ports() -> Result<()> {
        let settings = SETTINGS.replace(
            r#"additional = ["https://chat.example.com", "http://127.0.0.1:3000"]"#,
            r#"additional = ["https://app.example.com/", "https://app.example.com:443", "https://demo@App.example.com", "http://[::1]", "https://[::1]:8443"]"#,
        );
        let config = Config::from_toml_and_secrets(&settings, RuntimeSecrets::default())?;
        assert_eq!(
            mcp_options(&config)?.allowed_origins,
            [
                "https://app.example.com:443",
                "http://[::1]:80",
                "https://[::1]:8443"
            ]
        );
        assert_eq!(
            crate::options::http_options(&config).mcp_allowed_origins,
            [
                "https://app.example.com",
                "http://[::1]",
                "https://[::1]:8443"
            ]
        );
        Ok(())
    }

    #[test]
    fn options_have_every_value_of_the_settings() -> Result<()> {
        let config = Config::from_toml_and_secrets(SETTINGS, RuntimeSecrets::default())?;
        let McpOptions {
            public_base_url,
            allowed_host,
            allowed_origins,
            max_request_body_bytes,
            slow_search_time,
            allow_inline_images,
            max_inline_image_bytes,
        } = mcp_options(&config)?;
        assert_eq!(public_base_url, "https://ctx.example.com:8443");
        assert_eq!(allowed_host, "ctx.example.com:8443");
        assert_eq!(
            allowed_origins,
            ["https://chat.example.com:443", "http://127.0.0.1:3000"]
        );
        assert_eq!(max_request_body_bytes, 3_000_001);
        assert_eq!(slow_search_time, Duration::from_secs(28));
        assert!(!allow_inline_images);
        assert_eq!(max_inline_image_bytes, 1_000_004);
        Ok(())
    }
}
