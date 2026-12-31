use myctx_config::Config;
use myctx_connector_host::options::SyncOptions;

pub fn sync_options(config: &Config) -> SyncOptions {
    let connectors = &config.connectors;
    SyncOptions {
        poll_tick: connectors.poll_tick.into_inner(),
        max_message_bytes: connectors.max_message_bytes.into_inner(),
        max_blob_bytes: config.files.max_blob_bytes.into_inner(),
        max_connected_accounts_per_user: connectors.max_connected_accounts_per_user.into_inner(),
        allowed_private_hosts: connectors.allowed_private_hosts.clone(),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use myctx_config::RuntimeSecrets;

    use super::*;

    // No value here is the default, and similar ones differ.
    const SETTINGS: &str = r#"
[server]
public_base_url = "https://ctx.example.com"

[auth.provider]
id = "first"
issuer = "https://first.example.com"
client_id = "first-client"

[files]
blob_dir = "/tmp/myctx-files"
max_blob_bytes = 9000001

[connectors]
poll_tick = "11s"
default_poll_interval = "12m"
max_message_bytes = 1000002
max_initial_messages = 21
max_connected_accounts_per_user = 22
allowed_private_hosts = ["mail.example.com", "10.0.0.7"]
"#;

    #[test]
    fn options_have_every_value_of_the_settings() -> anyhow::Result<()> {
        let config = Config::from_toml_and_secrets(
            SETTINGS,
            RuntimeSecrets::empty_for_db_url(
                "postgres://myctx_mcp:db-password@127.0.0.1/context".into(),
            ),
        )?;
        let SyncOptions {
            poll_tick,
            max_message_bytes,
            max_blob_bytes,
            max_connected_accounts_per_user,
            allowed_private_hosts,
        } = sync_options(&config);
        assert_eq!(poll_tick, Duration::from_secs(11));
        assert_eq!(max_message_bytes, 1_000_002);
        assert_eq!(max_blob_bytes, 9_000_001);
        assert_eq!(max_connected_accounts_per_user, 22);
        assert_eq!(
            allowed_private_hosts,
            ["mail.example.com".parse()?, "10.0.0.7".parse()?]
        );
        Ok(())
    }
}
