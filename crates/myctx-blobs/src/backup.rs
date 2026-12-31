//! What a backup of a local store must contain.

use std::path::{Path, PathBuf};

use myctx_types::StoreName;

use crate::crypto::MAX_GEN_ENVELOPE_BYTES;
use crate::layout::{
    LOCAL_STORE_MARKER_FILE, LocalStoreError, check_local_encrypted_no_cas_artifacts,
    check_local_plaintext_no_encrypted_artifacts,
};
use crate::local_encrypted_store::read_and_validate_marker;
use crate::options::EncryptionOptions;
use crate::pinned_dir::{DirError, SafeDir};

/// Check a local store without changing it, and return what a backup must contain. A plaintext store
/// has no `encryption`.
pub fn local_store_backup_paths(
    name: &StoreName,
    blob_dir: &Path,
    encryption: Option<&EncryptionOptions>,
) -> Result<Vec<PathBuf>, LocalStoreError> {
    let Some(encryption) = encryption else {
        check_local_plaintext_no_encrypted_artifacts(blob_dir)?;
        SafeDir::open_root(blob_dir, false)?.open_child_dir("sha256", false)?;
        return Ok(vec![blob_dir.join("sha256")]);
    };
    check_local_encrypted_no_cas_artifacts(blob_dir)?;
    let root = SafeDir::open_root(blob_dir, false)?;
    read_and_validate_marker(&root, encryption.store_id, name, false)?;
    let keys = root.open_child_dir("keys", false)?;
    root.open_child_dir("blobs", false)?;
    encryption.generations.iter().try_for_each(|generation| {
        let file = format!("gen-{}.age", generation.id);
        let path = keys.path().join(&file);
        let Some((_, stat)) = keys
            .open_regular_file_readonly(&file)
            .map_err(|err| DirError::io("opening key", &path, err))?
        else {
            return Err(LocalStoreError::NoKey(path));
        };
        if stat.st_size == 0 {
            return Err(LocalStoreError::EmptyKey(path));
        }
        if stat.st_size > MAX_GEN_ENVELOPE_BYTES as i64 {
            return Err(LocalStoreError::KeyTooLong(path));
        }
        Ok(())
    })?;
    Ok([LOCAL_STORE_MARKER_FILE, "keys", "blobs"]
        .map(|entry| blob_dir.join(entry))
        .to_vec())
}
