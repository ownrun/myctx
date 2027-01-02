use myctx_config::Config;
use myctx_web_server::options::{
    ConnectedAccountDefaults, ExternalAsOptions, HttpOptions, SignInProvider,
};

use crate::options::{mcp_resource_uri, texts};

pub fn http_options(config: &Config) -> HttpOptions {
    let Config { server, auth, .. } = config;
    HttpOptions {
        public_base_url: server.public_base_url_trimmed().to_owned(),
        mcp_resource: mcp_resource_uri(server),
        mcp_allowed_origins: server
            .allowed_origins
            .iter()
            .map(url::Origin::ascii_serialization)
            .collect(),
        mcp_max_concurrent: server.mcp_max_concurrent.into_inner(),
        mcp_request_timeout: server.mcp_request_timeout.into_inner(),
        public_tool_list: server.public_tool_list,
        providers: auth
            .providers()
            .iter()
            .map(|provider| SignInProvider {
                id: provider.id.clone(),
                display_name: provider.display_name.as_ref().to_owned(),
                issuer: provider.issuer.clone(),
                registration: provider.registration,
            })
            .collect(),
        external_as: ExternalAsOptions {
            issuer: auth.external_as.issuer.clone(),
            scopes_supported: texts(&auth.external_as.scopes_supported),
            required_scopes: texts(&auth.external_as.required_scopes),
        },
        session_absolute_ttl: auth.sessions.absolute_ttl.into_inner(),
        fresh_auth_ttl: auth.sessions.fresh_auth_ttl.into_inner(),
        max_save_request_bytes: server.mcp_max_request_body_bytes,
        file_request_timeout: server.file_request_timeout.into_inner(),
        trash_days: server.trash_days,
        connected_account_defaults: ConnectedAccountDefaults {
            max_initial_messages: config.connectors.max_initial_messages.into_inner(),
            poll_interval: config.connectors.default_poll_interval.into_inner(),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use myctx_config::RuntimeSecrets;
    use myctx_types::ProviderRegistrationMode;

    use super::*;

    // No value here is the default, and similar ones differ.
    const SETTINGS: &str = r#"
[server]
public_base_url = "https://ctx.example.com/"
public_tool_list = true
mcp_max_request_body_bytes = 3000001
mcp_max_concurrent = 45
mcp_request_timeout = "41s"
file_request_timeout = "42s"
trash_days = 43

[server.origins]
base = "none"
additional = ["https://chat.example.com"]

[[auth.providers]]
id = "first"
display_name = "First"
issuer = "https://first.example.com/auth"
client_id = "first-client"
registration = "group"
allowed_groups = ["family"]

[[auth.providers]]
id = "second"
display_name = "Second"
issuer = "https://second.example.com"
client_id = "second-client"

[auth.external_as]
provider = "second"
scopes_supported = ["openid", "context:read", "vault:read"]
required_scopes = ["vault:read"]

[auth.sessions]
idle_ttl = "61m"
absolute_ttl = "62m"
eligibility_recheck_ttl = "3m"
fresh_auth_ttl = "4m"

[files]
blob_dir = "/tmp/myctx-files"

[connectors]
default_poll_interval = "7m"
max_initial_messages = 44
"#;

    fn config() -> anyhow::Result<Config> {
        Config::from_toml_and_secrets(SETTINGS, RuntimeSecrets::default())
    }

    #[test]
    fn options_have_every_value_of_the_settings() -> anyhow::Result<()> {
        let HttpOptions {
            public_base_url,
            mcp_resource,
            mcp_allowed_origins,
            mcp_max_concurrent,
            mcp_request_timeout,
            public_tool_list,
            providers,
            external_as:
                ExternalAsOptions {
                    issuer,
                    scopes_supported,
                    required_scopes,
                },
            session_absolute_ttl,
            fresh_auth_ttl,
            max_save_request_bytes,
            file_request_timeout,
            trash_days,
            connected_account_defaults:
                ConnectedAccountDefaults {
                    max_initial_messages,
                    poll_interval,
                },
        } = http_options(&config()?);
        assert_eq!(public_base_url, "https://ctx.example.com");
        assert_eq!(mcp_resource, "https://ctx.example.com/mcp");
        assert_eq!(mcp_allowed_origins, ["https://chat.example.com"]);
        assert_eq!(mcp_max_concurrent, 45);
        assert_eq!(mcp_request_timeout, Duration::from_secs(41));
        assert!(public_tool_list);
        let providers: Vec<_> = providers
            .iter()
            .map(|p| {
                let (id, name) = (p.id.as_str(), p.display_name.as_str());
                (id, name, p.issuer.as_str(), p.registration)
            })
            .collect();
        assert_eq!(
            providers,
            [
                (
                    "first",
                    "First",
                    "https://first.example.com/auth",
                    ProviderRegistrationMode::Group
                ),
                (
                    "second",
                    "Second",
                    "https://second.example.com",
                    ProviderRegistrationMode::InviteOnly
                ),
            ]
        );
        assert_eq!(issuer.as_str(), "https://second.example.com");
        assert_eq!(scopes_supported, ["openid", "context:read", "vault:read"]);
        assert_eq!(required_scopes, ["vault:read"]);
        assert_eq!(session_absolute_ttl, Duration::from_mins(62));
        assert_eq!(fresh_auth_ttl, Duration::from_mins(4));
        assert_eq!(max_save_request_bytes, 3_000_001);
        assert_eq!(file_request_timeout, Duration::from_secs(42));
        assert_eq!(trash_days, 43);
        assert_eq!(max_initial_messages, 44);
        assert_eq!(poll_interval, Duration::from_mins(7));
        Ok(())
    }
}
