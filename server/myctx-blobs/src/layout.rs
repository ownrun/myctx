//! The names inside a local store folder. Only this crate knows them.

use std::io::ErrorKind;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;

use anyhow::{Context as _, Result};
#[cfg(unix)]
use myctx_config::StoreConfig;
#[cfg(unix)]
use myctx_types::StoreName;

#[cfg(unix)]
use crate::crypto::MAX_GEN_ENVELOPE_BYTES;
#[cfg(unix)]
use crate::local_encrypted_store::read_and_validate_marker;
#[cfg(unix)]
use crate::safe_fs::SafeDir;

/// Written last when an encrypted local store is initialized.
pub(crate) const LOCAL_STORE_MARKER_FILE: &str = ".myctx-store";

/// Also true for a symlink that points nowhere. Any other error stops the caller.
fn exists(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).with_context(|| format!("failed to inspect {}", path.display())),
    }
}

/// Refuse a plaintext store in the folder of an encrypted one. Call it before any change.
pub(crate) fn check_local_plaintext_no_encrypted_artifacts(root: &Path) -> Result<()> {
    [LOCAL_STORE_MARKER_FILE, "keys", "blobs"].into_iter().try_for_each(|entry| {
        if exists(&root.join(entry))? {
            anyhow::bail!(
                "refusing to open plaintext local CAS store at {}: found encrypted-store entry {entry:?}; restore [encryption] config or use a separate directory",
                root.display()
            );
        }
        Ok(())
    })
}

/// Refuse an encrypted store in the folder of a plaintext one. Call it before any change.
pub(crate) fn check_local_encrypted_no_cas_artifacts(root: &Path) -> Result<()> {
    if exists(&root.join("sha256"))? {
        anyhow::bail!(
            "refusing to open or initialize encrypted local store at {}: found plaintext CAS entry \"sha256\"; encrypted local stores must use a dedicated directory",
            root.display()
        );
    }
    Ok(())
}

/// Check a local store without changing it, and return what a backup must contain. An S3 store has
/// no local paths.
#[cfg(unix)]
pub fn local_store_backup_paths(name: &StoreName, store: &StoreConfig) -> Result<Vec<PathBuf>> {
    match store {
        StoreConfig::LocalPlaintext(local) => {
            check_local_plaintext_no_encrypted_artifacts(&local.blob_dir)?;
            SafeDir::open_root(&local.blob_dir, false)?.open_child_dir("sha256", false)?;
            Ok(vec![local.blob_dir.join("sha256")])
        }
        StoreConfig::LocalEncrypted(local) => {
            check_local_encrypted_no_cas_artifacts(&local.blob_dir)?;
            let root = SafeDir::open_root(&local.blob_dir, false)?;
            read_and_validate_marker(&root, local.encryption.require_store_id()?, name, false)?;
            let keys = root.open_child_dir("keys", false)?;
            root.open_child_dir("blobs", false)?;
            local
                .encryption
                .generations
                .iter()
                .try_for_each(|generation| {
                    let file = format!("gen-{}.age", generation.id);
                    let path = keys.path().join(&file);
                    let Some((_, stat)) = keys
                        .open_regular_file_readonly(&file)
                        .with_context(|| format!("failed to open key {}", path.display()))?
                    else {
                        anyhow::bail!("key {} is missing", path.display());
                    };
                    if stat.st_size == 0 {
                        anyhow::bail!("key {} is empty", path.display());
                    }
                    if stat.st_size > MAX_GEN_ENVELOPE_BYTES as i64 {
                        anyhow::bail!(
                            "key {} exceeds maximum envelope size of {MAX_GEN_ENVELOPE_BYTES} bytes",
                            path.display()
                        );
                    }
                    Ok(())
                })?;
            Ok([LOCAL_STORE_MARKER_FILE, "keys", "blobs"]
                .map(|entry| local.blob_dir.join(entry))
                .to_vec())
        }
        StoreConfig::S3Encrypted(_) => Ok(Vec::new()),
    }
}
