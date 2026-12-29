//! Opens the stores and makes the options of the search, which the server and the commands of the owner both need.
//!
//! The options of a service that only the server uses are made where the server is put together.

pub mod search;
pub mod stores;

/// Settings with these lines in `[server]` and these sections.
#[cfg(test)]
fn test_config(
    server: &str,
    sections: &str,
    secrets: crate::RuntimeSecrets,
) -> anyhow::Result<crate::Config> {
    let toml = format!(
        r#"
[server]
bind_addr = "127.0.0.1:8090"
public_base_url = "https://ctx.example.com"
{server}

[auth.provider]
id = "rauthy"
display_name = "Rauthy"
issuer = "https://id.ts.example.com/auth/v1"
client_id = "myctx-console"

[auth.external_as]
provider = "rauthy"
scopes_supported = ["context:read", "context:write", "vault:read", "vault:write"]
required_scopes = ["context:read"]

{sections}
"#
    );
    crate::Config::from_toml_and_secrets(&toml, secrets)
}
