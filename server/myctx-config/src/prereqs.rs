use anyhow::Result;
use myctx_search::options::EmbeddingMode;

use crate::Config;

impl Config {
    pub fn verify_runtime_prereqs(&self) -> Result<()> {
        if self.embeddings.mode != EmbeddingMode::Off && self.embeddings.profiles.is_empty() {
            anyhow::bail!(
                "embeddings require a provider in config.toml, in [embeddings.profiles.default]"
            );
        }

        if self.connectors.enabled == Some(true) && self.secrets.main_key.is_none() {
            anyhow::bail!(
                "connectors.enabled = true requires MYCTX_MAIN_KEY_FILE or MYCTX_MAIN_KEY (before: MYCTX_SERVER_KEY)"
            );
        }

        Ok(())
    }
}
