use anyhow::Result;
use secrecy::ExposeSecret;

use crate::Config;
use crate::auth::ClientAuthMethod;
use crate::search::read_token_file;

impl Config {
    pub fn verify_runtime_prereqs(&self) -> Result<()> {
        if self.embeddings.mode != crate::EmbeddingMode::Off {
            if self.secrets.embedding_profiles.is_empty() {
                anyhow::bail!("embeddings require a provider in the service environment");
            }
            self.secrets
                .embedding_profiles
                .values()
                .try_for_each(|backend| {
                    if let Some(file) = backend.token_file() {
                        read_token_file(file)?;
                    }
                    anyhow::Ok(())
                })?;
        }
        self.auth.providers.iter().try_for_each(|provider| {
            if provider.client_auth != ClientAuthMethod::None {
                let secret = self
                    .secrets
                    .oidc_client_secret(provider.id_str())
                    .filter(|s| !s.expose_secret().trim().is_empty());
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
                .filter(|s| !s.expose_secret().trim().is_empty());
            if secret.is_none() {
                anyhow::bail!(
                    "auth.external_as.introspect = true requires a non-empty introspection client secret"
                );
            }
        }

        if self.plugins.enabled == Some(true) && self.secrets.server_key.is_none() {
            anyhow::bail!(
                "plugins.enabled = true requires MYCTX_SERVER_KEY_FILE or MYCTX_SERVER_KEY"
            );
        }

        Ok(())
    }
}
