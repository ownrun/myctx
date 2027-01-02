use anyhow::{Context, Result};
use myctx_config::{Config, DEFAULT_OIDC_PROVIDER_ID, RuntimeSecrets};
use rstest::rstest;

use crate::fixtures::test_config;

#[test]
fn server_origins_none_and_additional_work() -> Result<()> {
    let toml = r#"
[server]
public_base_url = "http://localhost:8090"

[server.origins]
base = "none"
additional = ["https://app.example.com/", "https://app.example.com:443", "https://demo@App.example.com"]

[auth.provider]
issuer = "http://localhost:8085/auth/v1"
client_id = "myctx-console"
internal_url = "http://rauthy:8085"
forward_public_host = true
"#;
    let cfg = Config::from_toml_and_secrets(toml, RuntimeSecrets::default())?;
    assert_eq!(
        cfg.server.canonical_allowed_origins(),
        &["https://app.example.com".to_string()]
    );
    assert_eq!(
        cfg.server.rmcp_allowed_origins()?,
        vec!["https://app.example.com:443".to_string()]
    );
    assert_eq!(cfg.auth.providers[0].id_str(), DEFAULT_OIDC_PROVIDER_ID);
    assert_eq!(
        cfg.auth.providers[0].internal_url_trimmed(),
        Some("http://rauthy:8085")
    );
    assert!(cfg.auth.providers[0].forward_public_host);
    Ok(())
}

#[rstest]
#[case::number("7341", "invalid server.db_url: must be a text in quotes")]
#[case::empty("\"\"", "invalid server.db_url: it is empty")]
fn a_wrong_address_of_the_database_is_refused(
    #[case] entered: &str,
    #[case] reason: &str,
) -> Result<()> {
    let error = test_config(
        &format!("db_url = {entered}"),
        "",
        RuntimeSecrets::default(),
    );
    let shown = format!("{:#}", error.err().context("it was accepted")?);
    assert!(shown.contains(reason) && !shown.contains("7341"), "{shown}");
    Ok(())
}

#[test]
fn typed_url_config_fields_preserve_canonical_origin_and_host() -> Result<()> {
    let toml = r#"
[server]
public_base_url = "https://Ctx.Example.com:8443///"

[auth.provider]
id = "rauthy"
issuer = "https://id.example.com/auth/v1"
internal_url = "http://127.0.0.1:8080/"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
introspect = true
introspection_url = "http://127.0.0.1:8080/oauth/introspect"
introspection_client_id = "myctx-rs"
introspection_client_secret = "DEMO-introspect"
scopes_supported = ["openid", "email", "groups"]
required_scopes = ["openid"]
"#;
    let cfg = Config::from_toml_and_secrets(toml, RuntimeSecrets::default())?;

    assert_eq!(
        cfg.server.public_base_url_trimmed(),
        "https://ctx.example.com:8443"
    );
    assert_eq!(cfg.server.public_host()?, "ctx.example.com:8443");
    assert_eq!(
        cfg.auth.providers[0].internal_url_trimmed(),
        Some("http://127.0.0.1:8080")
    );
    assert_eq!(
        cfg.auth
            .external_as
            .introspection_url
            .as_ref()
            .map(|url| url.as_ref().as_str()),
        Some("http://127.0.0.1:8080/oauth/introspect")
    );
    Ok(())
}
