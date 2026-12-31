use myctx_config::Config;
use myctx_web_server::options::{
    ConnectedAccountDefaults, ExternalAsOptions, HttpOptions, SignInProvider,
};

pub fn http_options(config: &Config) -> HttpOptions {
    let Config { server, auth, .. } = config;
    HttpOptions {
        public_base_url: server.public_base_url_trimmed().to_owned(),
        mcp_resource: server.mcp_resource_uri(),
        mcp_allowed_origins: server.canonical_allowed_origins().to_vec(),
        mcp_max_concurrent: server.mcp_max_concurrent,
        mcp_request_timeout: server.mcp_request_timeout,
        public_tool_list: server.public_tool_list,
        providers: auth
            .providers()
            .iter()
            .map(|provider| SignInProvider {
                id: provider.id.clone(),
                display_name: provider.display_name.clone(),
                issuer: provider.issuer.clone(),
                registration: provider.registration,
            })
            .collect(),
        external_as: ExternalAsOptions {
            issuer: auth.external_as.issuer.clone(),
            scopes_supported: auth.external_as.scopes_supported.clone(),
            required_scopes: auth.external_as.required_scopes.clone(),
        },
        session_absolute_ttl: auth.sessions.absolute_ttl.into_inner(),
        fresh_auth_ttl: auth.sessions.fresh_auth_ttl.into_inner(),
        max_save_request_bytes: server.mcp_max_request_body_bytes,
        file_request_timeout: server.file_request_timeout,
        trash_days: server.trash_days,
        accepts_files: config
            .files
            .default_store_config()
            .is_some_and(|store| store.is_writable()),
        connected_account_defaults: ConnectedAccountDefaults {
            max_initial_messages: config.connectors.max_initial_messages.into_inner(),
            poll_interval: config.connectors.default_poll_interval.into_inner(),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use myctx_config::{
        EncryptionMode, LocalEncryptedConfig, RecipientPolicy, RuntimeSecrets, StoreConfig,
        StoreEncryptionConfig,
    };
    use myctx_types::{GenerationId, ProviderRegistrationMode, StoreId, StoreName};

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
        Config::from_toml_and_secrets(
            SETTINGS,
            RuntimeSecrets::empty_for_db_url(
                "postgres://myctx_mcp:db-password@127.0.0.1/context".into(),
            ),
        )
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
            accepts_files,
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
        assert!(accepts_files);
        assert_eq!(max_initial_messages, 44);
        assert_eq!(poll_interval, Duration::from_mins(7));
        Ok(())
    }

    #[test]
    fn a_store_with_old_keys_accepts_no_files() -> anyhow::Result<()> {
        let mut config = config()?;
        let name = StoreName::try_new("old")?;
        let store = StoreConfig::LocalEncrypted(Box::new(LocalEncryptedConfig {
            blob_dir: "/tmp/myctx-files-old".into(),
            encryption: StoreEncryptionConfig {
                mode: EncryptionMode::Encrypted,
                recipient_policy: RecipientPolicy::LegacyReadOnly,
                recipients: vec![],
                store_id: Some(StoreId::now_v7()),
                active_gen: Some(GenerationId::FIRST),
                min_next_gen: Some(2),
                generations: vec![],
            },
        }));
        config.files.stores.insert(name.clone(), store);
        // Only the store for new files counts.
        assert!(http_options(&config).accepts_files);
        config.files.default_store = name;
        assert!(!http_options(&config).accepts_files);
        Ok(())
    }
}
