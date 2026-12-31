//! Turns the settings of the database and the quotas into the options of `myctx-db`.

use anyhow::{Context as _, Result};
use myctx_config::{Config, QuotasConfig};
use myctx_db::options::{DatabaseUrl, PoolOptions};

/// The options for [`DbPools::connect`](myctx_db::db::DbPools::connect).
pub fn pool_options(config: &Config) -> Result<PoolOptions> {
    Ok(PoolOptions {
        url: DatabaseUrl::try_new(config.secrets.db_url.clone())
            .context("cannot use MYCTX_DB_URL or MYCTX_DB_URL_FILE")?,
        max_connections: config.server.db_max_connections.into_inner(),
        file_max_connections: config.server.db_file_pool_connections.into_inner(),
        statement_timeout: config.server.db_statement_timeout.into_inner(),
        file_statement_timeout: config.server.db_file_statement_timeout.into_inner(),
        main_key: config.secrets.main_key.clone(),
        quotas: quotas_text(&config.quotas)?,
    })
}

/// Empty if there is no limit. PostgreSQL and `quotas` in `myctx-records` read it.
fn quotas_text(quotas: &QuotasConfig) -> Result<String> {
    if quotas == &QuotasConfig::default() {
        return Ok(String::new());
    }
    Ok(serde_json::to_string(quotas)?)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use myctx_age_keys::{AgeIdentities, ClassicalKeys, new_identity};
    use myctx_config::RuntimeSecrets;
    use serde_json::json;

    use super::*;

    const URL: &str = "postgres://myctx_mcp:db-password@127.0.0.1:5432/context";

    /// Settings with these lines in `[server]` and these sections.
    fn test_config(server: &str, sections: &str, secrets: RuntimeSecrets) -> Result<Config> {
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
        Config::from_toml_and_secrets(&toml, secrets)
    }

    /// No value here is the default, so a setting that gets lost on its way changes the result.
    fn options(main_key: &AgeIdentities) -> Result<PoolOptions> {
        let mut secrets = RuntimeSecrets::empty_for_db_url(URL.into());
        secrets.main_key = Some(main_key.clone());
        pool_options(&test_config(
            r#"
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
            secrets,
        )?)
    }

    #[test]
    fn every_setting_of_the_pools_arrives() -> Result<()> {
        let (private, public) = new_identity()?;
        let PoolOptions {
            url,
            max_connections,
            file_max_connections,
            statement_timeout,
            file_statement_timeout,
            main_key,
            quotas,
        } = options(&AgeIdentities::parse(
            private.as_ref(),
            ClassicalKeys::Refused,
        )?)?;
        assert_eq!(url.as_ref().expose(), URL);
        assert_eq!((max_connections, file_max_connections), (9, 3));
        assert_eq!(statement_timeout, Duration::from_secs(11));
        assert_eq!(file_statement_timeout, Duration::from_secs(47));
        let main_key = main_key.context("no main key")?;
        assert_eq!(main_key.recipients()?, [public]);
        let quotas: serde_json::Value = serde_json::from_str(&quotas)?;
        assert_eq!(quotas["period"], "day");
        assert_eq!(quotas["server"]["file_bytes"], json!(1000));
        assert_eq!(quotas["per_user"]["documents"], json!(5));
        assert_eq!(quotas["users"]["alice"]["content_bytes"], json!(70));
        Ok(())
    }

    #[test]
    fn without_limits_the_text_is_empty() -> Result<()> {
        let config = test_config("", "", RuntimeSecrets::empty_for_db_url(URL.into()))?;
        assert_eq!(pool_options(&config)?.quotas, "");
        Ok(())
    }

    #[test]
    fn debug_output_has_no_secret() -> Result<()> {
        let (private, _public) = new_identity()?;
        let main_key = AgeIdentities::parse(private.as_ref(), ClassicalKeys::Refused)?;
        let shown = format!("{:?}", options(&main_key)?);
        assert!(shown.contains("file_max_connections: 3"), "{shown}");
        ["db-password", private.as_ref().expose()]
            .into_iter()
            .for_each(|secret| assert!(!shown.contains(secret), "{shown}"));
        Ok(())
    }
}
