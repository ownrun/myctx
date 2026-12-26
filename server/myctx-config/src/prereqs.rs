use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use myctx_types::StoreName;
use secrecy::ExposeSecret;

use crate::Config;
use crate::auth::ClientAuthMethod;
use crate::secrets::S3Credentials;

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
                        check_owner_only_file_mode(file, "embedding token")?;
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

        #[cfg(unix)]
        self.secrets.oidc_client_secret_paths.iter().try_for_each(
            |(provider_id, secret_path)| {
                let label = format!("OIDC client secret file for provider {provider_id:?}");
                check_private_key_file_mode(secret_path, &label)?;
                anyhow::Ok(())
            },
        )?;

        #[cfg(unix)]
        if let Some(ref introspect_path) = self.secrets.introspection_client_secret_path {
            check_private_key_file_mode(introspect_path, "introspection client secret file")?;
        }

        if self.sources.enabled {
            let key = self.secrets.parse_sources_key()?;
            if key.is_none() {
                anyhow::bail!(
                    "sources.enabled = true requires MYCTX_SOURCES_KEY_FILE or MYCTX_SOURCES_KEY"
                );
            }
        } else if self.secrets.sources_key.is_some() {
            let _ = self.secrets.parse_sources_key()?;
        }

        #[cfg(unix)]
        if let Some(ref key_path) = self.secrets.sources_key_path {
            check_private_key_file_mode(key_path, "sources encryption key file")?;
        }

        // Only `serve` and `doctor` require this key. Other commands do not read secrets.
        let _ = self.secrets.parse_secrets_key()?;

        #[cfg(unix)]
        if let Some(ref key_path) = self.secrets.secrets_key_path {
            check_private_key_file_mode(key_path, "secrets encryption key file")?;
        }

        self.secrets
            .store_secrets
            .iter()
            .try_for_each(|(store_name, store_sec)| {
                if let Some(ref creds) = store_sec.s3 {
                    verify_s3_credentials_file_modes(store_name, creds)?;
                }
                if let Some(ref id_path) = store_sec.identities_path {
                    let label = format!("age identities file for store {store_name:?}");
                    check_owner_only_file_mode(id_path, &label)?;
                }
                anyhow::Ok(())
            })?;

        Ok(())
    }
}

/// Verify that a secret or key file has owner-only permissions (`mode & 0o077 == 0`) on Unix.
pub fn check_owner_only_file_mode(path: &Path, label: &str) -> Result<()> {
    #[cfg(unix)]
    {
        check_private_key_file_mode(path, label)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, label);
        Ok(())
    }
}

/// Verify that all file-backed S3 credential paths have owner-only permissions (`mode & 0o077 == 0`).
pub fn verify_s3_credentials_file_modes(
    store_name: &StoreName,
    creds: &S3Credentials,
) -> Result<()> {
    if let Some(ref p) = creds.access_key_id_path {
        let label = format!("S3 access_key_id file for store {store_name:?}");
        check_owner_only_file_mode(p, &label)?;
    }
    if let Some(ref p) = creds.secret_access_key_path {
        let label = format!("S3 secret_access_key file for store {store_name:?}");
        check_owner_only_file_mode(p, &label)?;
    }
    if let Some(ref p) = creds.session_token_path {
        let label = format!("S3 session_token file for store {store_name:?}");
        check_owner_only_file_mode(p, &label)?;
    }
    Ok(())
}

#[cfg(unix)]
fn check_private_key_file_mode(path: &Path, label: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta =
        fs::metadata(path).with_context(|| format!("failed to stat {label} {}", path.display()))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        anyhow::bail!(
            "{label} {} has overly permissive mode {:04o}; expected 0600 or stricter",
            path.display(),
            mode
        );
    }
    Ok(())
}
