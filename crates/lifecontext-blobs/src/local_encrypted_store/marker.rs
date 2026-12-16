use anyhow::{Context as _, Result, bail};
use chrono::{DateTime, Utc};
use lifecontext_config::LOCAL_STORE_MARKER_FILE;
use lifecontext_types::validated::{StoreId, StoreName};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::safe_fs::SafeDir;

/// Current schema version of `<blob_dir>/.lifecontext-store`.
pub const LOCAL_MARKER_VERSION: u32 = 1;

/// Current format identifier of `<blob_dir>/.lifecontext-store`.
pub const LOCAL_MARKER_FORMAT: &str = "local-lcb2-v1";

/// Maximum accepted byte size of `.lifecontext-store` JSON marker (`16 KiB`).
const MAX_MARKER_BYTES: usize = 16 * 1024;

/// Immutable operational identity marker written as the final commit step of
/// `lifecontext keys --store <name> init` (RFC 0008 Section 3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalStoreMarker {
    pub marker_version: u32,
    pub format: String,
    pub store_id: StoreId,
    pub initial_store_name: StoreName,
    pub created_at: DateTime<Utc>,
}

/// Read and parse `<root>/.lifecontext-store` without mutating disk (`Ok(None)` if absent).
pub fn read_marker_from_dir(root: &SafeDir) -> Result<Option<LocalStoreMarker>> {
    let Some(raw) = root
        .read_owner_only_regular_file_bounded(LOCAL_STORE_MARKER_FILE, MAX_MARKER_BYTES)
        .with_context(|| {
            format!(
                "failed reading marker file {}",
                root.path().join(LOCAL_STORE_MARKER_FILE).display()
            )
        })?
    else {
        return Ok(None);
    };
    let marker: LocalStoreMarker = serde_json::from_slice(&raw).with_context(|| {
        format!(
            "failed parsing JSON in {}",
            root.path().join(LOCAL_STORE_MARKER_FILE).display()
        )
    })?;
    if marker.marker_version != LOCAL_MARKER_VERSION {
        bail!(
            "unsupported marker_version {} in {} (expected {LOCAL_MARKER_VERSION})",
            marker.marker_version,
            root.path().join(LOCAL_STORE_MARKER_FILE).display()
        );
    }
    if marker.format != LOCAL_MARKER_FORMAT {
        bail!(
            "unsupported format {:?} in {} (expected {:?})",
            marker.format,
            root.path().join(LOCAL_STORE_MARKER_FILE).display(),
            LOCAL_MARKER_FORMAT
        );
    }
    Ok(Some(marker))
}

/// Read and validate `<root>/.lifecontext-store` against expected `store_id` and `store_name`.
///
/// When `strict_store_name` is `true` (destructive `gc-blobs` via [`LocalEncryptedAdminStore`]),
/// a mismatch between `marker.initial_store_name` and `expected_store_name` fails closed.
/// When `false` (`serve`, `verify-blobs`, `doctor`), emits a prominent warning while still
/// requiring exact `store_id` match.
pub fn read_and_validate_marker(
    root: &SafeDir,
    expected_store_id: StoreId,
    expected_store_name: &StoreName,
    strict_store_name: bool,
) -> Result<LocalStoreMarker> {
    let Some(marker) = read_marker_from_dir(root)? else {
        bail!(
            "encrypted local store {:?} at {} is missing {} (uninitialized root or missing mount; \
             run `lifecontext keys --store {} init` first)",
            expected_store_name,
            root.path().display(),
            LOCAL_STORE_MARKER_FILE,
            expected_store_name
        );
    };
    if marker.store_id != expected_store_id {
        bail!(
            "encrypted local store {:?} at {} marker store_id {} does not match configured store_id {}",
            expected_store_name,
            root.path().display(),
            marker.store_id,
            expected_store_id
        );
    }
    if &marker.initial_store_name != expected_store_name {
        if strict_store_name {
            bail!(
                "refusing destructive operation on store {:?} at {}: marker initial_store_name \
                 {:?} does not match configured store name {:?} (store rename + name reuse guard)",
                expected_store_name,
                root.path().display(),
                marker.initial_store_name,
                expected_store_name
            );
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

/// Stage and atomically publish `<root>/.lifecontext-store` (`0600`) without replacing an existing
/// marker (fails closed on `EEXIST`). Stages strictly inside `<root>/` (same mount).
pub fn write_marker_exclusive(root: &SafeDir, marker: &LocalStoreMarker) -> Result<()> {
    let tmp_name = format!("{LOCAL_STORE_MARKER_FILE}.tmp-{}", Uuid::now_v7());
    let mut payload = serde_json::to_vec_pretty(marker)
        .context("failed serializing .lifecontext-store marker JSON")?;
    payload.push(b'\n');
    let _ = root.write_and_publish_no_replace_0600(&tmp_name, LOCAL_STORE_MARKER_FILE, &payload)?;
    Ok(())
}
