//! The file `.myctx-store`, which says which store a folder is.

use std::path::Path;

use jiff::Timestamp;
use myctx_pinned_dir::PinnedDir;
use myctx_types::{StoreId, StoreName};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::local_folder::layout::{
    LOCAL_MARKER_FORMAT, LOCAL_MARKER_VERSION, LOCAL_STORE_MARKER_FILE, LocalStoreError,
    refuse_plaintext_store,
};

/// Maximum accepted byte size of `.myctx-store` JSON marker (`16 KiB`).
const MAX_MARKER_BYTES: usize = 16 * 1024;

/// Immutable operational identity marker written as the final commit step of
/// `myctx keys --store <name> init`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalStoreMarker {
    pub marker_version: u32,
    pub format: String,
    pub store_id: StoreId,
    pub initial_store_name: StoreName,
    pub created_at: Timestamp,
}

/// Read and parse `<root>/.myctx-store` without mutating disk (`Ok(None)` if absent).
pub fn read_marker_from_dir(root: &PinnedDir) -> Result<Option<LocalStoreMarker>, LocalStoreError> {
    let Some(raw) =
        root.read_owner_only_regular_file_bounded(LOCAL_STORE_MARKER_FILE, MAX_MARKER_BYTES)?
    else {
        return Ok(None);
    };
    let path = || root.path().join(LOCAL_STORE_MARKER_FILE);
    let marker: LocalStoreMarker =
        serde_json::from_slice(&raw).map_err(|source| LocalStoreError::MarkerJson {
            marker: path(),
            source,
        })?;
    if marker.marker_version != LOCAL_MARKER_VERSION {
        return Err(LocalStoreError::MarkerVersion {
            marker: path(),
            found: marker.marker_version,
        });
    }
    if marker.format != LOCAL_MARKER_FORMAT {
        return Err(LocalStoreError::MarkerFormat {
            marker: path(),
            found: marker.format,
        });
    }
    Ok(Some(marker))
}

/// Read and validate `<root>/.myctx-store` against expected `store_id` and `store_name`.
///
/// When `strict_store_name` is `true` (destructive `gc-blobs` via [`LocalEncryptedGcStore`]),
/// a mismatch between `marker.initial_store_name` and `expected_store_name` fails closed.
/// When `false` (`serve`, `verify-blobs`, `doctor`), emits a prominent warning while still
/// requiring exact `store_id` match.
pub fn read_and_validate_marker(
    root: &PinnedDir,
    expected_store_id: StoreId,
    expected_store_name: &StoreName,
    strict_store_name: bool,
) -> Result<LocalStoreMarker, LocalStoreError> {
    let Some(marker) = read_marker_from_dir(root)? else {
        return Err(LocalStoreError::NoMarker {
            name: expected_store_name.clone(),
            root: root.path().to_path_buf(),
        });
    };
    if marker.store_id != expected_store_id {
        return Err(LocalStoreError::OtherId {
            name: expected_store_name.clone(),
            root: root.path().to_path_buf(),
            expected: expected_store_id,
            found: marker.store_id,
        });
    }
    if &marker.initial_store_name != expected_store_name {
        if strict_store_name {
            return Err(LocalStoreError::Renamed {
                name: expected_store_name.clone(),
                root: root.path().to_path_buf(),
                initial: marker.initial_store_name,
            });
        }
        tracing::warn!(
            store = %expected_store_name,
            initial_store_name = %marker.initial_store_name,
            store_id = %marker.store_id,
            root = %root.path().display(),
            "encrypted local store marker initial_store_name differs from configured store name \
             (store_id matches; destructive gc-blobs will fail closed until names align)"
        );
    }
    Ok(marker)
}

/// Stage and atomically publish `<root>/.myctx-store` (`0600`) without replacing an existing
/// marker (fails closed on `EEXIST`). Stages strictly inside `<root>/` (same mount).
pub fn write_marker_exclusive(root: &PinnedDir, marker: &LocalStoreMarker) -> anyhow::Result<()> {
    let tmp_name = format!("{LOCAL_STORE_MARKER_FILE}.tmp-{}", Uuid::now_v7());
    let mut payload = serde_json::to_vec_pretty(marker)?;
    payload.push(b'\n');
    let _ = root.write_and_publish_no_replace_0600(&tmp_name, LOCAL_STORE_MARKER_FILE, &payload)?;
    Ok(())
}

/// Open and verify a `LocalEncrypted` root directory (`lstat` downgrade check + `0700` `PinnedDir` +
/// `.myctx-store` marker validation).
pub fn open_verified_local_root(
    root: &Path,
    store_name: &StoreName,
    expected_store_id: StoreId,
    strict_store_name: bool,
) -> Result<(PinnedDir, LocalStoreMarker), LocalStoreError> {
    refuse_plaintext_store(root)?;
    let root_dir = PinnedDir::open_root(root, true).map_err(|source| LocalStoreError::Root {
        name: store_name.clone(),
        root: root.to_path_buf(),
        source,
    })?;
    let marker =
        read_and_validate_marker(&root_dir, expected_store_id, store_name, strict_store_name)?;
    Ok((root_dir, marker))
}

/// Open a folder of a store that [`open_verified_local_root`] has opened.
pub fn open_store_folder(
    root: &PinnedDir,
    store_name: &StoreName,
    folder: &str,
) -> Result<PinnedDir, LocalStoreError> {
    root.open_child_dir(folder, true)
        .map_err(|source| LocalStoreError::Folder {
            name: store_name.clone(),
            path: root.path().join(folder),
            source,
        })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use anyhow::Result;
    use myctx_test_basics::TestTempDir;
    use rstest::rstest;

    use super::*;

    #[test]
    fn the_marker_file_keeps_its_bytes() -> Result<()> {
        let dir = TestTempDir::new("marker")?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        let root = PinnedDir::open_root(dir.path(), true)?;
        let marker = LocalStoreMarker {
            marker_version: LOCAL_MARKER_VERSION,
            format: LOCAL_MARKER_FORMAT.to_owned(),
            store_id: StoreId::parse("01950a1b-0000-7000-8000-000000000001")?,
            initial_store_name: StoreName::try_new("photos")?,
            created_at: "2026-12-10T09:00:00.123456789Z".parse()?,
        };
        write_marker_exclusive(&root, &marker)?;
        assert_eq!(
            fs::read_to_string(dir.join(".myctx-store"))?,
            include_str!("../../../tests/stores/saved/marker.json")
        );
        assert_eq!(read_marker_from_dir(&root)?, Some(marker));
        Ok(())
    }

    #[rstest]
    #[case::version("\"marker_version\": 1", "\"marker_version\": 2", |err: &LocalStoreError| matches!(err, LocalStoreError::MarkerVersion { found: 2, .. }))]
    #[case::format("local-lcb2-v1", "local-lcb2-v2", |err: &LocalStoreError| matches!(err, LocalStoreError::MarkerFormat { found, .. } if found == "local-lcb2-v2"))]
    #[case::unknown_field("{", "{ \"other\": 1,", |err: &LocalStoreError| matches!(err, LocalStoreError::MarkerJson { .. }))]
    #[case::id("-000000000001", "-000000000002", |err: &LocalStoreError| matches!(err, LocalStoreError::OtherId { .. }))]
    #[case::name("photos", "scans", |err: &LocalStoreError| matches!(err, LocalStoreError::Renamed { initial, .. } if initial == "scans"))]
    fn a_marker_that_does_not_fit_is_refused(
        #[case] text: &str,
        #[case] other: &str,
        #[case] expected: fn(&LocalStoreError) -> bool,
    ) -> Result<()> {
        let dir = TestTempDir::new("marker-refused")?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
        let root = PinnedDir::open_root(dir.path(), true)?;
        let id = StoreId::parse("01950a1b-0000-7000-8000-000000000001")?;
        let name = StoreName::try_new("photos")?;
        let read = || read_and_validate_marker(&root, id, &name, true);
        assert!(matches!(read(), Err(LocalStoreError::NoMarker { .. })));

        let saved = include_str!("../../../tests/stores/saved/marker.json");
        let file = dir.join(".myctx-store");
        fs::write(&file, saved)?;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
        read()?;
        assert!(saved.contains(text));
        fs::write(&file, saved.replace(text, other))?;
        let refused = read().err();
        assert!(refused.as_ref().is_some_and(expected), "{refused:?}");
        Ok(())
    }
}
