//! What a backup of a local store must contain.

use std::path::{Path, PathBuf};

use myctx_file_encryption::MAX_KEY_FILE_BYTES;
use myctx_pinned_dir::{DirError, OtherModes, PinnedDir};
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
        PinnedDir::open(blob_dir, OtherModes::Allowed)?
            .open_child_dir("sha256", OtherModes::Allowed)?;
        return Ok(vec![blob_dir.join("sha256")]);
    };
    refuse_plaintext_store(blob_dir)?;
    let root = PinnedDir::open(blob_dir, OtherModes::Allowed)?;
    read_and_validate_marker(&root, encryption.store_id, name, false)?;
    let keys = root.open_child_dir("keys", OtherModes::Allowed)?;
    root.open_child_dir("blobs", OtherModes::Allowed)?;
    encryption.generations.iter().try_for_each(|generation| {
        let file = generation.id.file_name();
        let path = keys.path().join(&file);
        let Some(key) = keys.open_regular_file_readonly(&file)? else {
            return Err(LocalStoreError::NoKey(path));
        };
        let bytes = key
            .metadata()
            .map_err(|err| DirError::io("reading the size of key", &path, err))?
            .len();
        if bytes == 0 {
            return Err(LocalStoreError::EmptyKey(path));
        }
        if bytes > MAX_KEY_FILE_BYTES as u64 {
            return Err(LocalStoreError::KeyTooLong(path));
        }
        Ok(())
    })?;
    Ok([LOCAL_STORE_MARKER_FILE, "keys", "blobs"]
        .map(|entry| blob_dir.join(entry))
        .to_vec())
}
