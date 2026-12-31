//! Turns the settings of embeddings into the options of `myctx-search`.

use myctx_search::options::SearchOptions;

use crate::Config;

pub fn search_options(config: &Config) -> SearchOptions {
    SearchOptions {
        mode: config.embeddings.mode,
        profiles: config.secrets.embedding_profiles.clone(),
        limits_embeddings: config.quotas.limits_embeddings(),
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use rstest::rstest;

    use super::*;
    use crate::RuntimeSecrets;
    use crate::tests::test_config;

    fn secrets() -> RuntimeSecrets {
        RuntimeSecrets::empty_for_db_url("postgres://myctx_mcp:pw@127.0.0.1:5432/context".into())
    }

    #[rstest]
    #[case::none("", false)]
    #[case::server("[quotas.server]\nembedding_bytes = 5", true)]
    #[case::everybody("[quotas.per_user]\nembedding_bytes = 0", true)]
    #[case::one_person("[quotas.users.alice]\nembedding_bytes = 0", true)]
    #[case::files("[quotas.users.alice]\nfile_bytes = 0", false)]
    #[case::documents("[quotas.server]\ndocuments = 1", false)]
    fn a_limit_for_anybody_counts(#[case] settings: &str, #[case] expected: bool) -> Result<()> {
        let config = test_config("", settings, secrets())?;
        assert_eq!(search_options(&config).limits_embeddings, expected);
        Ok(())
    }
}
