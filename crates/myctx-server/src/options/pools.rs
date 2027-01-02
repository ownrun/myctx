//! Turns the settings of the database and the quotas into the options of `myctx-database`.

use anyhow::{Context as _, Result};
use myctx_config::{Config, QuotasConfig};
use myctx_database::options::{DatabaseUrl, PoolOptions};

/// The options for [`DbPools::connect`](myctx_database::db::DbPools::connect).
pub fn pool_options(config: &Config) -> Result<PoolOptions> {
    let url = config.server.db_url.as_ref();
    let url = url.context("server.db_url is missing in config.toml")?;
    Ok(PoolOptions {
        url: DatabaseUrl::try_new(url.clone())
            .map_err(|_secret| anyhow::anyhow!("invalid server.db_url"))?,
        max_connections: config.server.db_max_connections.into_inner(),
        file_max_connections: config.server.db_file_pool_connections.into_inner(),
        statement_timeout: config.server.db_statement_timeout.into_inner(),
        file_statement_timeout: config.server.db_file_statement_timeout.into_inner(),
        quotas: quotas_text(&config.quotas)?,
    })
}

/// None if there is no limit.
fn quotas_text(quotas: &QuotasConfig) -> Result<Option<String>> {
    if quotas == &QuotasConfig::default() {
        return Ok(None);
    }
    Ok(Some(serde_json::to_string(quotas)?))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use myctx_config::RuntimeSecrets;
    use serde_json::json;

    use super::*;

    const URL: &str = "postgres://myctx_runtime:db-password@127.0.0.1:5432/context";

    /// Settings with these lines in `[server]` and these sections.
    fn test_config(server: &str, sections: &str) -> Result<Config> {
        let toml = format!(
            r#"
[server]
public_base_url = "https://ctx.example.com"
{server}

[auth.provider]
id = "first"
issuer = "https://first.example.com"
client_id = "first-client"

{sections}
"#
        );
        Config::from_toml_and_secrets(&toml, RuntimeSecrets::default())
    }

    /// No value here is the default, so a setting that gets lost on its way changes the result.
    fn options() -> Result<PoolOptions> {
        pool_options(&test_config(
            r#"
db_url = "postgres://myctx_runtime:db-password@127.0.0.1:5432/context"
db_max_connections = 9
db_file_pool_connections = 3
db_statement_timeout = "11s"
db_file_statement_timeout = "47s"
"#,
            r#"
[quotas]
period = "day"
[quotas.server]
file_bytes = 1000
[quotas.per_user]
documents = 5
[quotas.users.alice]
content_bytes = 70
"#,
        )?)
    }

    #[test]
    fn every_setting_of_the_pools_arrives() -> Result<()> {
        let PoolOptions {
            url,
            max_connections,
            file_max_connections,
            statement_timeout,
            file_statement_timeout,
            quotas,
        } = options()?;
        assert_eq!(url.as_ref().expose(), URL);
        assert_eq!((max_connections, file_max_connections), (9, 3));
        assert_eq!(statement_timeout, Duration::from_secs(11));
        assert_eq!(file_statement_timeout, Duration::from_secs(47));
        let quotas: serde_json::Value = serde_json::from_str(&quotas.unwrap_or_default())?;
        assert_eq!(quotas["period"], "day");
        assert_eq!(quotas["server"]["file_bytes"], json!(1000));
        assert_eq!(quotas["per_user"]["documents"], json!(5));
        assert_eq!(quotas["users"]["alice"]["content_bytes"], json!(70));
        Ok(())
    }

    #[test]
    fn without_limits_there_is_no_text() -> Result<()> {
        let config = test_config(&format!("db_url = {URL:?}"), "")?;
        assert_eq!(pool_options(&config)?.quotas, None);
        Ok(())
    }

    #[test]
    fn a_server_without_an_address_says_where_it_belongs() -> Result<()> {
        let error = pool_options(&test_config("", "")?).err();
        let shown = error.context("it was accepted")?.to_string();
        assert_eq!(shown, "server.db_url is missing in config.toml");
        Ok(())
    }

    #[test]
    fn debug_output_has_no_secret() -> Result<()> {
        let shown = format!("{:?}", options()?);
        assert!(shown.contains("file_max_connections: 3"), "{shown}");
        assert!(!shown.contains("db-password"), "{shown}");
        Ok(())
    }
}
