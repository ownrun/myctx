use std::path::PathBuf;

use anyhow::{Result, ensure};
use lifecontext_types::validated::UserId;
use serde::Deserialize;

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EmbeddingMode {
    #[default]
    Off,
    Fallback,
    Hybrid,
}

/// Explicit personal-space enrollment. Never infer consent from a circle membership.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct EmbeddingsConfig {
    pub mode: EmbeddingMode,
    pub user_ids: Vec<UserId>,
    pub account_id: String,
    pub token_file: PathBuf,
}

impl EmbeddingsConfig {
    pub fn enabled_for(&self, id: UserId) -> bool {
        self.mode != EmbeddingMode::Off && self.user_ids.contains(&id)
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.mode != EmbeddingMode::Off {
            ensure!(
                !self.user_ids.is_empty(),
                "embeddings.user_ids must explicitly list enrolled users"
            );
            ensure!(
                self.account_id.len() == 32
                    && self.account_id.bytes().all(|b| b.is_ascii_hexdigit()),
                "embeddings.account_id must be a Cloudflare account ID"
            );
            ensure!(
                self.token_file.is_absolute(),
                "embeddings.token_file must be an absolute path"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_processing_requires_explicit_enrollment() -> Result<()> {
        let id = UserId::parse("01900000-0000-7000-8000-000000000001")?;
        let mut cfg: EmbeddingsConfig = toml::from_str("")?;
        assert!(!cfg.enabled_for(id));
        cfg.mode = EmbeddingMode::Fallback;
        assert!(cfg.validate().is_err());
        cfg.user_ids.push(id);
        cfg.token_file = "/run/secrets/cloudflare".into();
        cfg.account_id = "a".repeat(32);
        cfg.validate()?;
        assert!(cfg.enabled_for(id));
        assert!(!cfg.enabled_for(UserId::parse("01900000-0000-7000-8000-000000000002")?));
        cfg.mode = EmbeddingMode::Off;
        assert!(!cfg.enabled_for(id));
        assert!(toml::from_str::<EmbeddingsConfig>("mode='auto'").is_err());
        Ok(())
    }
}
