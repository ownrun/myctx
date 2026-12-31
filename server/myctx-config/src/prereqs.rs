use anyhow::Result;
use myctx_search::options::EmbeddingMode;

use crate::Config;
use crate::auth::ClientAuthMethod;

impl Config {
    pub fn verify_runtime_prereqs(&self) -> Result<()> {
        if self.embeddings.mode != EmbeddingMode::Off {
            if self.secrets.embedding_profiles.is_empty() {
                anyhow::bail!("embeddings require a provider in the service environment");
            }
            self.secrets
                .embedding_profiles
                .values()
                .try_for_each(|provider| {
                    if let Some(file) = provider.token_file() {
                        (file.read)(&file.path)?;
                    }
                    anyhow::Ok(())
                })?;
        }
        self.auth.providers.iter().try_for_each(|provider| {
            if provider.client_auth != ClientAuthMethod::None {
                let secret = self
                    .secrets
                    .oidc_client_secret(provider.id_str())
                    .filter(|s| !s.expose().trim().is_empty());
                if secret.is_none() {
                    anyhow::bail!(
                        "provider {:?} uses client_auth = {:?} but its client secret is missing or empty",
                        provider.id,
                        provider.client_auth
                    );
                }
            }
            anyhow::Ok(())
        })?;

        if self.auth.external_as.introspect {
            let secret = self
                .secrets
                .introspection_client_secret()
                .filter(|s| !s.expose().trim().is_empty());
            if secret.is_none() {
                anyhow::bail!(
                    "auth.external_as.introspect = true requires a non-empty introspection client secret"
                );
            }
        }

        if self.connectors.enabled == Some(true) && self.secrets.main_key.is_none() {
            anyhow::bail!(
                "connectors.enabled = true requires MYCTX_MAIN_KEY_FILE or MYCTX_MAIN_KEY (before: MYCTX_SERVER_KEY)"
            );
        }

        Ok(())
    }
}
