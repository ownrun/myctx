//! The names inside a local store folder. Only this crate knows them.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use myctx_types::{StoreId, StoreName};

use crate::crypto::MAX_GEN_ENVELOPE_BYTES;
use crate::local_encrypted_store::{
    LOCAL_MARKER_FORMAT, LOCAL_MARKER_VERSION, read_and_validate_marker,
};
use crate::options::EncryptionOptions;
use crate::safe_fs::{DirError, SafeDir};

/// Written last when an encrypted local store is initialized.
pub(crate) const LOCAL_STORE_MARKER_FILE: &str = ".myctx-store";

/// Why the folder of a local store cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum LocalStoreError {
    #[error(transparent)]
    Dir(#[from] DirError),
    #[error(
        "refusing to open plaintext local CAS store at {}: found encrypted-store entry {entry:?}; \
         restore [encryption] config or use a separate directory",
        root.display()
    )]
    EncryptedEntry { root: PathBuf, entry: &'static str },
    #[error(
        "refusing to open or initialize encrypted local store at {}: found plaintext CAS entry \
         \"sha256\"; encrypted local stores must use a dedicated directory",
        .0.display()
    )]
    PlaintextEntry(PathBuf),
    #[error(
        "the folder {} of encrypted local store {name:?} cannot be opened{}",
        root.display(),
        if source.is_missing() { not_a_store_hint(name) } else { String::new() }
    )]
    Root {
        name: StoreName,
        root: PathBuf,
        #[source]
        source: DirError,
    },
    // A backup does not contain `.tmp`.
    #[error(
        "the folder {} of encrypted local store {name:?} cannot be opened{}",
        path.display(),
        if source.is_missing() && path.ends_with(".tmp") {
            ". After a restore, stop the server and create it empty, with the mode 0700 and the \
             owner of the other folders"
        } else {
            ""
        }
    )]
    Folder {
        name: StoreName,
        path: PathBuf,
        #[source]
        source: DirError,
    },
    #[error(
        "the folder {} of encrypted local store {name:?} has no {LOCAL_STORE_MARKER_FILE}{}",
        root.display(),
        not_a_store_hint(name)
    )]
    NoMarker { name: StoreName, root: PathBuf },
    #[error("failed parsing JSON in {}", marker.display())]
    MarkerJson {
        marker: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error(
        "unsupported marker_version {found} in {} (expected {LOCAL_MARKER_VERSION})",
        marker.display()
    )]
    MarkerVersion { marker: PathBuf, found: u32 },
    #[error(
        "unsupported format {found:?} in {} (expected {LOCAL_MARKER_FORMAT:?})",
        marker.display()
    )]
    MarkerFormat { marker: PathBuf, found: String },
    #[error(
        "encrypted local store {name:?} at {} marker store_id {found} does not match configured \
         store_id {expected}",
        root.display()
    )]
    OtherId {
        name: StoreName,
        root: PathBuf,
        expected: StoreId,
        found: StoreId,
    },
    #[error(
        "refusing destructive operation on store {name:?} at {}: marker initial_store_name \
         {initial:?} does not match configured store name {name:?} (store rename + name reuse guard)",
        root.display()
    )]
    Renamed {
        name: StoreName,
        root: PathBuf,
        initial: StoreName,
    },
    #[error("key {} is missing", .0.display())]
    NoKey(PathBuf),
    #[error("key {} is empty", .0.display())]
    EmptyKey(PathBuf),
    #[error(
        "key {} exceeds maximum envelope size of {MAX_GEN_ENVELOPE_BYTES} bytes",
        .0.display()
    )]
    KeyTooLong(PathBuf),
}

/// The empty folder below a disk that is not mounted looks like a new store.
fn not_a_store_hint(name: &StoreName) -> String {
    format!(
        ". Check that its disk is mounted and the path is right. Only if this is a new store, run \
         `myctx keys --store {name} init`"
    )
}

/// Also true for a symlink that points nowhere. Any other error stops the caller.
fn exists(path: &Path) -> Result<bool, DirError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(DirError::io("inspecting", path, err)),
    }
}

/// Refuse a plaintext store in the folder of an encrypted one. Call it before any change.
pub(crate) fn check_local_plaintext_no_encrypted_artifacts(
    root: &Path,
) -> Result<(), LocalStoreError> {
    [LOCAL_STORE_MARKER_FILE, "keys", "blobs"]
        .into_iter()
        .try_for_each(|entry| {
            if exists(&root.join(entry))? {
                return Err(LocalStoreError::EncryptedEntry {
                    root: root.to_path_buf(),
                    entry,
                });
            }
            Ok(())
        })
}

/// Refuse an encrypted store in the folder of a plaintext one. Call it before any change.
pub(crate) fn check_local_encrypted_no_cas_artifacts(root: &Path) -> Result<(), LocalStoreError> {
    if exists(&root.join("sha256"))? {
        return Err(LocalStoreError::PlaintextEntry(root.to_path_buf()));
    }
    Ok(())
}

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

/// Whether `name` is one of the two-digit folders that the files of a store are divided into.
pub(crate) fn is_shard_name(name: &str) -> bool {
    name.len() == 2 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::digits("09", true)]
    #[case::letters("af", true)]
    #[case::one("a", false)]
    #[case::three("abc", false)]
    #[case::capitals("AF", false)]
    #[case::other_letters("zz", false)]
    fn a_shard_has_two_lowercase_hex_digits(#[case] name: &str, #[case] expected: bool) {
        assert_eq!(is_shard_name(name), expected);
    }
}
