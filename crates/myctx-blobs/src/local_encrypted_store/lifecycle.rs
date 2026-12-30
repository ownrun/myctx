use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use jiff::Timestamp;
use myctx_age_keys::AgeIdentities;
use myctx_types::{GenerationCommitment, StoreId, StoreName};

use crate::crypto::{GenKekEnvelope, decrypt_gen_kek_envelope_bootstrap};
use crate::key_files::{EnvelopeVersion, KeyEnvelopeBackend, LocalKeyEnvelopeBackend};
use crate::layout::{
    LOCAL_MARKER_FORMAT, LOCAL_MARKER_VERSION, LOCAL_STORE_MARKER_FILE, LocalStoreError,
    check_local_encrypted_no_cas_artifacts,
};
use crate::local_encrypted_store::marker::{
    LocalStoreMarker, open_store_folder, open_verified_local_root, read_marker_from_dir,
    write_marker_exclusive,
};
use crate::overlap::validate_opened_local_store_dirfd_overlaps;
use crate::pinned_dir::{SafeDir, open_or_create_root_dir_and_sync_parent};

/// Result of [`recover_existing_local_encrypted_store`] (`keys init --recover-existing`).
#[derive(Debug)]
pub struct LocalRecoverResult {
    pub marker: LocalStoreMarker,
    pub envelope: GenKekEnvelope,
    pub commitment: GenerationCommitment,
    /// `true` when `.myctx-store` was missing (interrupted init) and newly committed;
    /// `false` when `.myctx-store` already existed and matched `envelope.store_id`.
    pub marker_created: bool,
}

/// Result of [`inspect_local_encrypted_store`] (`keys inspect`).
#[derive(Debug)]
pub struct LocalInspectResult {
    /// Where the key file is.
    pub location: String,
    pub marker: Option<LocalStoreMarker>,
    pub envelope: GenKekEnvelope,
    pub commitment: GenerationCommitment,
}

/// Initialize a new `LocalEncrypted` store root with strict commit ordering:
/// 1. Pre-check BEFORE mutation: fail closed if `sha256` exists (including symlink).
/// 2. Open existing `<blob_dir>` (without modifying permissions) or create `<blob_dir>` (`0700`,
///    syncing parents), then validate the pinned [`SafeDir`] and its ancestor `(st_dev, st_ino)`
///    identities against `sibling_local_roots` BEFORE creating subdirectories or publishing artifacts.
/// 3. Enforce `0700` on the validated `SafeDir`, create `keys/`, `blobs/` and `.tmp/` (`0700`).
/// 4. Recheck preconditions: fail closed if `sha256`, `.myctx-store`, or `keys/gen-1.age` already
///    exists (NEVER overwrites or regenerates, even with `--force`).
/// 5. Commit step A: publish `keys/gen-1.age` atomically (`EEXIST` fails closed).
/// 6. Commit step B: publish `.myctx-store` atomically LAST (commit point).
///
/// Returns where the key file is, and its version.
pub async fn init_local_encrypted_store(
    root: &Path,
    store_name: &StoreName,
    store_id: StoreId,
    gen1_envelope_bytes: &[u8],
    sibling_local_roots: &[(StoreName, PathBuf)],
) -> Result<(String, EnvelopeVersion)> {
    check_local_encrypted_no_cas_artifacts(root)?;

    let mut opened_root = open_or_create_root_dir_and_sync_parent(root)?;

    // Post-open overlap check on the pinned `root_dir` descriptor BEFORE chmod or
    // creating any store subdirectories, `keys/gen-1.age`, or `.myctx-store`.
    if let Err(err) = validate_opened_local_store_dirfd_overlaps(
        store_name,
        &opened_root.dir,
        sibling_local_roots,
    ) {
        if let Err(err) = opened_root.remove_created_leaf()
            && err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(error = %err, "failed to clean up temporary path");
        }
        return Err(err).with_context(|| {
            format!(
                "refusing to initialize local encrypted store {:?} at {}: post-open overlap check failed",
                store_name,
                root.display()
            )
        });
    }

    let root_dir = opened_root.finalize_0700()?;

    let keys_dir = root_dir.ensure_child_dir_0700("keys")?;
    let _blobs_dir = root_dir.ensure_child_dir_0700("blobs")?;
    let _tmp_dir = root_dir.ensure_child_dir_0700(".tmp")?;

    root_dir.sync()?;

    // For a clear message. Of two commands at once, only one can publish the files below.
    if root_dir.child_exists_lstat("sha256")? {
        anyhow::bail!(
            "refusing to initialize encrypted local store {:?} at {}: plaintext sha256 entry exists",
            store_name,
            root.display()
        );
    }
    if root_dir.child_exists_lstat(LOCAL_STORE_MARKER_FILE)? {
        anyhow::bail!(
            "encrypted local store {:?} at {} is already initialized ({} exists); \
             never overwriting existing store (use `keys --store {} inspect` to view config snippet)",
            store_name,
            root.display(),
            LOCAL_STORE_MARKER_FILE,
            store_name
        );
    }
    if keys_dir.child_exists_lstat("gen-1.age")? {
        anyhow::bail!(
            "encrypted local store {:?} at {} already contains keys/gen-1.age without {} \
             (interrupted init); refusing to regenerate or overwrite existing KEK envelope \
             -- run `myctx keys --store {} init --recover-existing --identity <path>`",
            store_name,
            root.display(),
            LOCAL_STORE_MARKER_FILE,
            store_name
        );
    }

    // Commit step A: `keys/gen-1.age` first.
    let backend = LocalKeyEnvelopeBackend::new(keys_dir);
    let version = backend
        .create_envelope_exclusive(1, gen1_envelope_bytes)
        .await
        .with_context(|| {
            format!(
                "failed committing keys/gen-1.age for store {:?} at {}",
                store_name,
                root.display()
            )
        })?;

    // Commit step B: `.myctx-store` last (initialization commit point).
    let marker = LocalStoreMarker {
        marker_version: LOCAL_MARKER_VERSION,
        format: LOCAL_MARKER_FORMAT.to_string(),
        store_id,
        initial_store_name: store_name.clone(),
        created_at: Timestamp::now(),
    };
    write_marker_exclusive(&root_dir, &marker)?;

    Ok((backend.envelope_location(1), version))
}

/// Recover an interrupted `keys init` (envelope-only root) or inspect an already-initialized root.
///
/// Validates the pinned target [`SafeDir`] against `sibling_local_roots` before touching
/// subdirectories or `.myctx-store`, then uses
/// [`decrypt_gen_kek_envelope_bootstrap`] to recover `store_id` and recompute the generation 1
/// SHA-256 commitment from `keys/gen-1.age`:
/// - If `.myctx-store` is missing, atomically commits it with `envelope.store_id`.
/// - If `.myctx-store` already exists, asserts `marker.store_id == envelope.store_id`.
pub async fn recover_existing_local_encrypted_store(
    root: &Path,
    store_name: &StoreName,
    identities: &AgeIdentities,
    sibling_local_roots: &[(StoreName, PathBuf)],
) -> Result<LocalRecoverResult> {
    check_local_encrypted_no_cas_artifacts(root)?;

    let root_dir = SafeDir::open_root(root, true).with_context(|| {
        format!(
            "cannot recover local encrypted store {:?} at {}: root missing or not 0700",
            store_name,
            root.display()
        )
    })?;
    // Post-open overlap check on the pinned `root_dir` descriptor BEFORE touching
    // subdirectories or `.myctx-store`.
    validate_opened_local_store_dirfd_overlaps(store_name, &root_dir, sibling_local_roots)
        .with_context(|| {
            format!(
                "refusing to recover local encrypted store {:?} at {}: post-open overlap check failed",
                store_name,
                root.display()
            )
        })?;

    let keys_dir = root_dir.open_child_dir("keys", true).with_context(|| {
        format!(
            "cannot recover local encrypted store {:?} at {}: keys/ missing or not 0700",
            store_name,
            root.display()
        )
    })?;
    let _blobs_dir = root_dir.ensure_child_dir_0700("blobs")?;
    let _tmp_dir = root_dir.ensure_child_dir_0700(".tmp")?;

    if root_dir.child_exists_lstat("sha256")? {
        anyhow::bail!(
            "refusing to recover encrypted local store {:?} at {}: plaintext sha256 entry exists",
            store_name,
            root.display()
        );
    }

    let backend = LocalKeyEnvelopeBackend::new(keys_dir);
    let versioned = backend.read_envelope(1).await.with_context(|| {
        format!(
            "cannot recover local encrypted store {:?} at {}: keys/gen-1.age missing or unreadable",
            store_name,
            root.display()
        )
    })?;
    let (envelope, _kek, commitment) =
        decrypt_gen_kek_envelope_bootstrap(&versioned.bytes, identities, Some(1))
            .context("failed decrypting keys/gen-1.age during --recover-existing")?;

    if let Some(existing_marker) = read_marker_from_dir(&root_dir)? {
        if existing_marker.store_id != envelope.store_id {
            anyhow::bail!(
                "corrupted local store at {}: marker store_id {} does not match keys/gen-1.age store_id {}",
                root.display(),
                existing_marker.store_id,
                envelope.store_id
            );
        }
        return Ok(LocalRecoverResult {
            marker: existing_marker,
            envelope,
            commitment,
            marker_created: false,
        });
    }

    let marker = LocalStoreMarker {
        marker_version: LOCAL_MARKER_VERSION,
        format: LOCAL_MARKER_FORMAT.to_string(),
        store_id: envelope.store_id,
        initial_store_name: store_name.clone(),
        created_at: Timestamp::now(),
    };
    write_marker_exclusive(&root_dir, &marker)?;

    Ok(LocalRecoverResult {
        marker,
        envelope,
        commitment,
        marker_created: true,
    })
}

/// Strictly read-only inspection of a `LocalEncrypted` store's `keys/gen-<gen_id>.age` envelope
/// and optional `.myctx-store` marker.
///
/// Never mutates disk. If `.myctx-store` is present, asserts
/// `marker.store_id == envelope.store_id`.
pub async fn inspect_local_encrypted_store(
    root: &Path,
    gen_id: u32,
    identities: &AgeIdentities,
) -> Result<LocalInspectResult> {
    check_local_encrypted_no_cas_artifacts(root)?;
    let root_dir = SafeDir::open_root(root, false).with_context(|| {
        format!(
            "failed opening local encrypted store root {} for inspect",
            root.display()
        )
    })?;
    let marker = read_marker_from_dir(&root_dir)?;
    let keys_dir = root_dir
        .open_child_dir("keys", false)
        .with_context(|| format!("failed opening keys/ in {} for inspect", root.display()))?;
    let backend = LocalKeyEnvelopeBackend::new(keys_dir);
    let versioned = backend.read_envelope(gen_id).await?;
    let (envelope, _kek, commitment) =
        decrypt_gen_kek_envelope_bootstrap(&versioned.bytes, identities, Some(gen_id))?;

    if let Some(ref m) = marker
        && m.store_id != envelope.store_id
    {
        anyhow::bail!(
            "marker store_id {} in {} does not match keys/gen-{gen_id}.age store_id {}",
            m.store_id,
            root.display(),
            envelope.store_id
        );
    }

    Ok(LocalInspectResult {
        location: backend.envelope_location(gen_id),
        marker,
        envelope,
        commitment,
    })
}

/// Open a [`LocalKeyEnvelopeBackend`] for maintenance (`keys rewrap`, `keys rotate-gen --init-only`)
/// after validating `.myctx-store`.
pub fn open_local_key_envelope_backend_for_maintenance(
    root: &Path,
    store_name: &StoreName,
    expected_store_id: StoreId,
) -> Result<LocalKeyEnvelopeBackend, LocalStoreError> {
    let (root_dir, _marker) = open_verified_local_root(root, store_name, expected_store_id, false)?;
    let keys_dir = open_store_folder(&root_dir, store_name, "keys")?;
    Ok(LocalKeyEnvelopeBackend::new(keys_dir))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use myctx_test_basics::TestTempDir;
    use sha2::{Digest as _, Sha256};

    use super::*;
    use crate::key_files::tests::new_key;

    #[tokio::test]
    async fn init_and_recover_enforce_post_open_stage2_overlap_checks() -> Result<()> {
        let base = TestTempDir::new("local-enc-post-open-init-recover")?;
        let sibling_root = base.join("sibling_cas");
        fs::create_dir_all(&sibling_root)?;
        fs::set_permissions(&sibling_root, fs::Permissions::from_mode(0o755))?;

        let (parsed_ids, store_id, env_ct) = new_key()?;
        let enc_name = StoreName::try_new("local_enc")?;
        let sib_name = StoreName::try_new("local")?;

        // 1. Newly created target nested inside a sibling store fails post-open validation
        //    without creating keys/, blobs/, .tmp/, or .myctx-store.
        let nested_new = sibling_root.join("nested_new");
        let err_new = init_local_encrypted_store(
            &nested_new,
            &enc_name,
            store_id,
            &env_ct,
            &[(sib_name.clone(), sibling_root.clone())],
        )
        .await
        .err()
        .context("nested newly created target must fail post-open overlap check")?;
        assert!(
            format!("{err_new:#}").contains("post-open overlap check failed"),
            "unexpected error: {err_new:#}"
        );
        assert!(
            !nested_new.exists(),
            "failed post-open check must remove newly created empty leaf dir"
        );

        // 2. Existing non-0700 target aliasing a sibling store fails post-open validation
        //    BEFORE chmodding or creating store artifacts.
        let err_existing = init_local_encrypted_store(
            &sibling_root,
            &enc_name,
            store_id,
            &env_ct,
            &[(sib_name.clone(), sibling_root.clone())],
        )
        .await
        .err()
        .context("existing overlapping target must fail post-open overlap check")?;
        assert!(
            format!("{err_existing:#}").contains("post-open overlap check failed"),
            "unexpected error: {err_existing:#}"
        );
        assert_eq!(
            fs::metadata(&sibling_root)?.permissions().mode() & 0o777,
            0o755,
            "overlapping sibling directory permissions must not be mutated"
        );
        assert!(!sibling_root.join("keys").exists());
        assert!(!sibling_root.join(".myctx-store").exists());

        // 3. Disjoint newly created and existing targets succeed with sibling roots passed.
        let disjoint_new = base.join("disjoint_new");
        let (location, version) = init_local_encrypted_store(
            &disjoint_new,
            &enc_name,
            store_id,
            &env_ct,
            &[(sib_name.clone(), sibling_root.clone())],
        )
        .await?;
        assert_eq!(fs::read(&location)?, env_ct);
        assert_eq!(
            version,
            EnvelopeVersion::LocalSha256(hex::encode(Sha256::digest(&env_ct)))
        );
        assert!(Path::new(&location).starts_with(&disjoint_new));

        let disjoint_existing = base.join("disjoint_existing");
        fs::create_dir_all(&disjoint_existing)?;
        fs::set_permissions(&disjoint_existing, fs::Permissions::from_mode(0o755))?;
        let (location, _) = init_local_encrypted_store(
            &disjoint_existing,
            &enc_name,
            store_id,
            &env_ct,
            &[(sib_name.clone(), sibling_root.clone())],
        )
        .await?;
        assert!(Path::new(&location).starts_with(&disjoint_existing));
        assert_eq!(
            fs::metadata(&disjoint_existing)?.permissions().mode() & 0o777,
            0o700
        );

        // 4. `recover_existing_local_encrypted_store` rejects an envelope-only
        //    root that overlaps a sibling (including via symlinked parent) BEFORE creating
        //    blobs/, .tmp/, or .myctx-store.
        let env_only = base.join("env_only");
        fs::create_dir_all(env_only.join("keys"))?;
        fs::set_permissions(&env_only, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(env_only.join("keys"), fs::Permissions::from_mode(0o700))?;
        fs::write(env_only.join("keys/gen-1.age"), &env_ct)?;
        fs::set_permissions(
            env_only.join("keys/gen-1.age"),
            fs::Permissions::from_mode(0o600),
        )?;
        let parent_alias = base.join("parent_alias");
        symlink(base.path(), &parent_alias)?;

        let err_recover = recover_existing_local_encrypted_store(
            &parent_alias.join("env_only"),
            &enc_name,
            &parsed_ids,
            &[(sib_name.clone(), env_only.clone())],
        )
        .await
        .err()
        .context("overlapping recover target must fail post-open overlap check")?;
        assert!(
            format!("{err_recover:#}").contains("post-open overlap check failed"),
            "unexpected recover error: {err_recover:#}"
        );
        assert!(!env_only.join(".myctx-store").exists());
        assert!(!env_only.join("blobs").exists());
        assert!(!env_only.join(".tmp").exists());

        // 5. Recovery succeeds when sibling roots are disjoint.
        let rec_ok = recover_existing_local_encrypted_store(
            &env_only,
            &enc_name,
            &parsed_ids,
            &[(sib_name, sibling_root)],
        )
        .await?;
        assert!(rec_ok.marker_created);
        assert_eq!(rec_ok.envelope.store_id, store_id);
        assert!(env_only.join(".myctx-store").exists());

        Ok(())
    }
}
