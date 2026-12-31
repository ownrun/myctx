//! What a backup of a local store must contain.

use std::path::{Path, PathBuf};

use myctx_file_encryption::MAX_KEY_FILE_BYTES;
use myctx_pinned_dir::{DirError, PinnedDir};
use myctx_types::StoreName;

use crate::encrypted_store::local::read_and_validate_marker;
use crate::local_folder::layout::{
    LOCAL_STORE_MARKER_FILE, LocalStoreError, refuse_encrypted_store, refuse_plaintext_store,
};
use crate::options::EncryptionOptions;

/// Check a local store without changing it, and return what a backup must contain. A plaintext store
/// has no `encryption`.
pub fn local_store_backup_paths(
    name: &StoreName,
    blob_dir: &Path,
    encryption: Option<&EncryptionOptions>,
) -> Result<Vec<PathBuf>, LocalStoreError> {
    let Some(encryption) = encryption else {
        refuse_encrypted_store(blob_dir)?;
        PinnedDir::open_root(blob_dir, false)?.open_child_dir("sha256", false)?;
        return Ok(vec![blob_dir.join("sha256")]);
    };
    refuse_plaintext_store(blob_dir)?;
    let root = PinnedDir::open_root(blob_dir, false)?;
    read_and_validate_marker(&root, encryption.store_id, name, false)?;
    let keys = root.open_child_dir("keys", false)?;
    root.open_child_dir("blobs", false)?;
    encryption.generations.iter().try_for_each(|generation| {
        let file = generation.id.file_name();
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
        if stat.st_size > MAX_KEY_FILE_BYTES as i64 {
            return Err(LocalStoreError::KeyTooLong(path));
        }
        Ok(())
    })?;
    Ok([LOCAL_STORE_MARKER_FILE, "keys", "blobs"]
        .map(|entry| blob_dir.join(entry))
        .to_vec())
}
