use std::fs;
use std::io;
use std::path::Path;

use anyhow::{Context, Result};
use myctx_types::validated::StoreName;
use secrecy::ExposeSecret;

use crate::Config;
use crate::auth::ClientAuthMethod;
use crate::files::{LOCAL_STORE_MARKER_FILE, StoreConfig};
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

        // Pass 1 (pre-mutation): fail-closed format & downgrade checks across ALL local stores
        // BEFORE any create_dir_all, chmod, or probe write (RFC 0008 Section 3.3).
        self.files.stores.iter().try_for_each(|(store_name, cfg)| {
            match cfg {
                StoreConfig::LocalPlaintext(local) => {
                    check_local_plaintext_pre_mutation(store_name, &local.blob_dir)?;
                }
                StoreConfig::LocalEncrypted(local) => {
                    check_local_encrypted_pre_mutation(store_name, &local.blob_dir)?;
                }
                StoreConfig::S3Encrypted(_) => {}
            }
            anyhow::Ok(())
        })?;

        // Pass 2: initialize private directories ONLY for the legacy LocalPlaintext store
        // (LocalEncrypted stores are never auto-created or mutated by serve).
        if let Some((_, local)) = self.files.legacy_cas_store() {
            ensure_private_dir(&local.blob_dir)?;
            ensure_private_dir(&local.blob_dir.join("sha256"))?;
            ensure_private_dir(&local.blob_dir.join(".tmp"))?;
        }

        Ok(())
    }
}

/// Returns `Ok(true)` if `path` exists (including as a dangling symlink), `Ok(false)` on `NotFound`,
/// and `Err` on other I/O errors so store format checks always fail closed.
fn path_exists_lstat(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).with_context(|| {
            format!(
                "failed to inspect {} (lstat) during store format check",
                path.display()
            )
        }),
    }
}

/// Pre-mutation downgrade guard for `LocalPlaintext` stores (RFC 0008 Section 3.3).
///
/// Uses `symlink_metadata` (`lstat`) BEFORE any `create_dir_all`, `chmod`, or `.tmp` sweep,
/// failing closed if `.myctx-store`, `keys`, or `blobs` exists (including dangling symlinks).
pub fn check_local_plaintext_no_encrypted_artifacts(root: &Path) -> Result<()> {
    [LOCAL_STORE_MARKER_FILE, "keys", "blobs"].into_iter().try_for_each(|forbidden| {
        let sentinel = root.join(forbidden);
        if path_exists_lstat(&sentinel)? {
            anyhow::bail!(
                "refusing to open plaintext local CAS store at {}: found encrypted-store entry {forbidden:?}; restore [encryption] config or use a separate directory",
                root.display()
            );
        }
        Ok(())
    })
}

/// Pre-mutation guard for `LocalEncrypted` openers and `keys init` (RFC 0008 Section 3.3).
///
/// Uses `symlink_metadata` (`lstat`) BEFORE any mutation, failing closed if `sha256` exists
/// (including as a dangling symlink).
pub fn check_local_encrypted_no_cas_artifacts(root: &Path) -> Result<()> {
    if path_exists_lstat(&root.join("sha256"))? {
        anyhow::bail!(
            "refusing to open or initialize encrypted local store at {}: found plaintext CAS entry \"sha256\"; encrypted local stores must use a dedicated directory",
            root.display()
        );
    }
    Ok(())
}

fn check_local_plaintext_pre_mutation(store_name: &StoreName, blob_dir: &Path) -> Result<()> {
    match fs::symlink_metadata(blob_dir) {
        Ok(_) => check_local_plaintext_no_encrypted_artifacts(blob_dir),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| {
            format!(
                "failed to inspect local store {store_name:?} directory {} before initialization",
                blob_dir.display()
            )
        }),
    }
}

fn check_local_encrypted_pre_mutation(store_name: &StoreName, blob_dir: &Path) -> Result<()> {
    let root_meta = match fs::symlink_metadata(blob_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            anyhow::bail!(
                "encrypted local store {store_name:?} directory {} does not exist (run `myctx keys --store {store_name} init` first or check volume mount)",
                blob_dir.display()
            );
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed to inspect encrypted local store {store_name:?} directory {}",
                    blob_dir.display()
                )
            });
        }
    };
    if root_meta.file_type().is_symlink() {
        anyhow::bail!(
            "encrypted local store {store_name:?} directory {} must not be a symlink",
            blob_dir.display()
        );
    }
    if !root_meta.is_dir() {
        anyhow::bail!(
            "encrypted local store {store_name:?} path {} is not a directory",
            blob_dir.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = root_meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            anyhow::bail!(
                "encrypted local store {store_name:?} directory {} has overly permissive mode {:04o}; expected 0700",
                blob_dir.display(),
                mode
            );
        }
    }

    check_local_encrypted_no_cas_artifacts(blob_dir)?;

    let marker_path = blob_dir.join(LOCAL_STORE_MARKER_FILE);
    let marker_meta = match fs::symlink_metadata(&marker_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            anyhow::bail!(
                "encrypted local store {store_name:?} at {} is missing {LOCAL_STORE_MARKER_FILE} marker (run `myctx keys --store {store_name} init` first or check volume mount)",
                blob_dir.display()
            );
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed to inspect {LOCAL_STORE_MARKER_FILE} marker for store {store_name:?} at {}",
                    marker_path.display()
                )
            });
        }
    };
    if marker_meta.file_type().is_symlink() || !marker_meta.is_file() {
        anyhow::bail!(
            "encrypted local store {store_name:?} marker {} must be a regular file (not a symlink or directory)",
            marker_path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = marker_meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            anyhow::bail!(
                "encrypted local store {store_name:?} marker {} has overly permissive mode {:04o}; expected 0600 or stricter",
                marker_path.display(),
                mode
            );
        }
    }

    Ok(())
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

fn ensure_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)
        .with_context(|| format!("failed to create directory {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(path)
            .with_context(|| format!("failed to stat directory {}", path.display()))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o700 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).with_context(|| {
                format!("failed to set mode 0700 on directory {}", path.display())
            })?;
        }
    }
    let probe = path.join(format!(".probe-{}", uuid::Uuid::now_v7()));
    fs::write(&probe, b"")
        .with_context(|| format!("directory {} is not writable", path.display()))?;
    if let Err(err) = fs::remove_file(&probe) {
        tracing::warn!(path = %probe.display(), error = %err, "failed to remove write probe");
    }
    Ok(())
}
