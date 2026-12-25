use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use jiff::Timestamp;
use myctx_config::LOCAL_STORE_MARKER_FILE;
use myctx_types::validated::{GenerationCommitment, StoreId, StoreName};
use rustix::io::Errno;
use serde::Serialize;
use uuid::Uuid;

use super::envelopes::LocalKeyEnvelopeBackend;
use super::marker::{
    LOCAL_MARKER_FORMAT, LOCAL_MARKER_VERSION, LocalStoreMarker, read_marker_from_dir,
    write_marker_exclusive,
};
use super::store::open_verified_local_root;
use crate::crypto::{GenKekEnvelope, ParsedIdentities, decrypt_gen_kek_envelope_bootstrap};
use crate::encrypted_store::KeyEnvelopeBackend;
use crate::safe_fs::{
    DEFAULT_LOCK_TIMEOUT, PublishMethod, SafeDir, SafeEntryGuard, StoreLockGuard, StoreLockMode,
    acquire_store_lock, check_local_encrypted_no_cas_artifacts,
    check_local_plaintext_no_encrypted_artifacts, create_root_dir_0700_and_sync_parent,
    open_or_create_root_dir_and_sync_parent, sync_fd, validate_opened_local_store_dirfd_overlaps,
};

/// Result of [`recover_existing_local_encrypted_store`] (`keys init --recover-existing`).
#[derive(Debug, Clone)]
pub struct LocalRecoverResult {
    pub marker: LocalStoreMarker,
    pub envelope: GenKekEnvelope,
    pub commitment: GenerationCommitment,
    /// `true` when `.myctx-store` was missing (interrupted init) and newly committed;
    /// `false` when `.myctx-store` already existed and matched `envelope.store_id`.
    pub marker_created: bool,
}

/// Result of [`inspect_local_encrypted_store`] (`keys inspect`).
#[derive(Debug, Clone)]
pub struct LocalInspectResult {
    pub marker: Option<LocalStoreMarker>,
    pub envelope: GenKekEnvelope,
    pub commitment: GenerationCommitment,
}

/// Individual probe outcome returned by [`run_local_filesystem_qualification`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalQualifyCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

impl LocalQualifyCheck {
    fn from_result(name: &str, res: Result<String>) -> Self {
        match res {
            Ok(detail) => Self {
                name: name.to_string(),
                passed: true,
                detail,
            },
            Err(err) => Self {
                name: name.to_string(),
                passed: false,
                detail: format!("{err:#}"),
            },
        }
    }
}

/// Aggregate report returned by [`run_local_filesystem_qualification`] (`myctx local-qualify`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalQualifyReport {
    pub root: PathBuf,
    pub is_encrypted: bool,
    pub passed: bool,
    pub checks: Vec<LocalQualifyCheck>,
}

/// Initialize a new `LocalEncrypted` store root with strict commit ordering (RFC 0008 Section 5.5):
/// 1. Pre-check BEFORE mutation: fail closed if `sha256` exists (including symlink).
/// 2. Open existing `<blob_dir>` (without modifying permissions) or create `<blob_dir>` (`0700`,
///    syncing parents), then validate the pinned [`SafeDir`] and its ancestor `(st_dev, st_ino)`
///    identities against `sibling_local_roots` BEFORE creating subdirectories or publishing artifacts.
/// 3. Enforce `0700` on the validated `SafeDir`, create `keys/`, `blobs/`, `.tmp/` (`0700`), and
///    `.maintenance.lock` (`0600`), then acquire exclusive `.maintenance.lock`.
/// 4. Under exclusive lock, recheck preconditions: fail closed if `sha256`, `.myctx-store`,
///    or `keys/gen-1.age` already exists (NEVER overwrites or regenerates, even with `--force`).
/// 5. Commit step A: publish `keys/gen-1.age` atomically (`EEXIST` fails closed).
/// 6. Commit step B: publish `.myctx-store` atomically LAST (commit point).
pub async fn init_local_encrypted_store(
    root: &Path,
    store_name: &StoreName,
    store_id: StoreId,
    gen1_envelope_bytes: &[u8],
    sibling_local_roots: &[(StoreName, PathBuf)],
) -> Result<LocalStoreMarker> {
    check_local_encrypted_no_cas_artifacts(root)?;

    let mut opened_root = open_or_create_root_dir_and_sync_parent(root)?;

    // Post-open Stage 2 overlap check on the pinned `root_dir` descriptor BEFORE chmod or
    // creating any store subdirectories, lock file, `keys/gen-1.age`, or `.myctx-store`.
    if let Err(err) = validate_opened_local_store_dirfd_overlaps(
        store_name,
        &opened_root.dir,
        sibling_local_roots,
    ) {
        if opened_root.leaf_created
            && let Err(err) = opened_root.remove_created_leaf()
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

    let lock = acquire_store_lock(
        &root_dir,
        store_name,
        StoreLockMode::Exclusive,
        DEFAULT_LOCK_TIMEOUT,
        true,
    )
    .await
    .map_err(|e| anyhow::anyhow!("keys init failed acquiring exclusive lock: {e}"))?;
    root_dir.sync()?;

    // Recheck all preconditions under exclusive lock.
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
    let backend = LocalKeyEnvelopeBackend::with_lock(keys_dir, &lock);
    let _ = backend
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

    Ok(marker)
}

/// Recover an interrupted `keys init` (envelope-only root) or inspect an already-initialized root
/// under exclusive `.maintenance.lock` (RFC 0008 Section 5.5).
///
/// Validates the pinned target [`SafeDir`] against `sibling_local_roots` before touching
/// subdirectories, lock files, or `.myctx-store`, then uses
/// [`decrypt_gen_kek_envelope_bootstrap`] to recover `store_id` and recompute the generation 1
/// SHA-256 commitment from `keys/gen-1.age`:
/// - If `.myctx-store` is missing, atomically commits it with `envelope.store_id`.
/// - If `.myctx-store` already exists, asserts `marker.store_id == envelope.store_id`.
pub async fn recover_existing_local_encrypted_store(
    root: &Path,
    store_name: &StoreName,
    identities: &ParsedIdentities,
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
    // Post-open Stage 2 overlap check on the pinned `root_dir` descriptor BEFORE touching
    // subdirectories, `.maintenance.lock`, or `.myctx-store`.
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

    let _lock = acquire_store_lock(
        &root_dir,
        store_name,
        StoreLockMode::Exclusive,
        DEFAULT_LOCK_TIMEOUT,
        true,
    )
    .await
    .map_err(|e| anyhow::anyhow!("keys init --recover-existing failed acquiring lock: {e}"))?;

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
/// and optional `.myctx-store` marker (RFC 0008 Section 5.5).
///
/// Never mutates disk or creates lock files. If `.myctx-store` is present, asserts
/// `marker.store_id == envelope.store_id`.
pub async fn inspect_local_encrypted_store(
    root: &Path,
    gen_id: u32,
    identities: &ParsedIdentities,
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
        marker,
        envelope,
        commitment,
    })
}

/// Open a [`LocalKeyEnvelopeBackend`] for maintenance (`keys rewrap`, `keys rotate-gen --init-only`)
/// after validating `.myctx-store` and acquiring the exclusive `.maintenance.lock`.
pub async fn open_local_key_envelope_backend_for_maintenance(
    root: &Path,
    store_name: &StoreName,
    expected_store_id: StoreId,
) -> Result<(LocalKeyEnvelopeBackend, StoreLockGuard)> {
    let (root_dir, _marker) = open_verified_local_root(
        root,
        store_name,
        expected_store_id,
        false,
        &format!(
            "failed opening local encrypted store {:?} at {} for key maintenance",
            store_name,
            root.display()
        ),
    )?;
    let keys_dir = root_dir.open_child_dir("keys", true).with_context(|| {
        format!("failed opening 0700 keys/ in local encrypted store {store_name:?}")
    })?;
    let lock = acquire_store_lock(
        &root_dir,
        store_name,
        StoreLockMode::Exclusive,
        DEFAULT_LOCK_TIMEOUT,
        false,
    )
    .await
    .map_err(|e| anyhow::anyhow!("failed acquiring exclusive maintenance lock: {e}"))?;
    Ok((LocalKeyEnvelopeBackend::with_lock(keys_dir, &lock), lock))
}

fn probe_publish_between(src_dir: &SafeDir, dst_dir: &SafeDir, label: &str) -> LocalQualifyCheck {
    let probe_id = Uuid::now_v7();
    let res = (|| -> Result<String> {
        let s1 = format!(".qualify-src1-{probe_id}");
        let s2 = format!(".qualify-src2-{probe_id}");
        let dst = format!(".qualify-dst-{probe_id}");

        let (mut f1, mut g_s1) = src_dir.create_exclusive_temp_file_0600(s1.clone())?;
        f1.write_all(b"immutable-1")?;
        sync_fd(&f1)?;
        drop(f1);

        // Arm destination cleanup guard BEFORE publish so any post-publish dir-sync or
        // source-unlink failure inside `publish_no_replace_and_sync` still removes `dst`.
        let mut g_dst = SafeEntryGuard::file(dst_dir.clone(), dst.clone());
        let method = match SafeDir::publish_no_replace_and_sync(
            src_dir,
            &s1,
            dst_dir,
            &dst,
            Some(&mut g_s1),
        ) {
            Ok(m) => m,
            Err(err)
                if err
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.raw_os_error() == Some(Errno::XDEV.raw_os_error())) =>
            {
                g_dst.disarm();
                anyhow::bail!(
                    "cross-device link (EXDEV) publishing from {} into {}: staging and \
                     destination directories must reside on the same filesystem mount",
                    src_dir.path().display(),
                    dst_dir.path().display()
                );
            }
            Err(err)
                if err
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == ErrorKind::AlreadyExists) =>
            {
                g_dst.disarm();
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        if method == PublishMethod::RenameNoReplace {
            src_dir.sync()?;
        }

        let (mut f2, mut g_s2) = src_dir.create_exclusive_temp_file_0600(s2.clone())?;
        f2.write_all(b"immutable-2")?;
        sync_fd(&f2)?;
        drop(f2);

        let collision = SafeDir::publish_no_replace(src_dir, &s2, dst_dir, &dst);
        if matches!(collision, Ok(PublishMethod::RenameNoReplace)) {
            g_s2.disarm();
        }

        src_dir.unlink_child(&s2).with_context(|| {
            format!(
                "failed cleaning up qualification collision staging file {}",
                src_dir.path().join(&s2).display()
            )
        })?;
        g_s2.disarm();
        dst_dir.unlink_child(&dst).with_context(|| {
            format!(
                "failed cleaning up qualification destination file {}",
                dst_dir.path().join(&dst).display()
            )
        })?;
        g_dst.disarm();
        src_dir.sync()?;
        dst_dir.sync()?;

        match collision {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(format!(
                "atomic no-replace ({method:?}), EEXIST guard, and sync_fd verified from {} into {}",
                src_dir.path().display(),
                dst_dir.path().display()
            )),
            other => anyhow::bail!("expected AlreadyExists collision error, got {other:?}"),
        }
    })();

    LocalQualifyCheck::from_result(label, res)
}

fn probe_publish_into_temp_shard(
    src_dir: &SafeDir,
    blobs_parent: &SafeDir,
    label: &str,
) -> LocalQualifyCheck {
    let shard_name = format!(".qualify-shard-{}", Uuid::now_v7());
    let probe_shard = match blobs_parent.ensure_child_dir_0700(&shard_name) {
        Ok(dir) => dir,
        Err(err) => {
            return LocalQualifyCheck::from_result(
                label,
                Err(err).with_context(|| {
                    format!(
                        "failed creating temporary qualification shard under {}",
                        blobs_parent.path().display()
                    )
                }),
            );
        }
    };
    let mut shard_guard = SafeEntryGuard::dir(blobs_parent.clone(), shard_name.clone());
    let mut check = probe_publish_between(src_dir, &probe_shard, label);
    drop(probe_shard);

    if let Err(err) = blobs_parent
        .rmdir_child(&shard_name)
        .with_context(|| {
            format!(
                "failed removing temporary qualification shard {}",
                blobs_parent.path().join(&shard_name).display()
            )
        })
        .and_then(|_| {
            shard_guard.disarm();
            blobs_parent.sync().with_context(|| {
                format!(
                    "failed syncing {} after removing temporary qualification shard",
                    blobs_parent.path().display()
                )
            })
        })
    {
        check.passed = false;
        check.detail = format!("{}; cleanup error: {err:#}", check.detail);
    }

    check
}

/// Explicitly run POSIX filesystem qualification probes for `myctx local-qualify`
/// (RFC 0008 Section 6.3).
///
/// Works pre-init and post-init without requiring PostgreSQL, OAuth, or `age` identities,
/// while honoring pre-mutation downgrade guards and cleaning up all probe artifacts.
pub fn run_local_filesystem_qualification(
    root: &Path,
    is_encrypted: bool,
) -> Result<LocalQualifyReport> {
    if is_encrypted {
        check_local_encrypted_no_cas_artifacts(root)?;
    } else {
        check_local_plaintext_no_encrypted_artifacts(root)?;
    }

    let mut checks = Vec::new();
    let root_existed = std::fs::symlink_metadata(root).is_ok();
    let probe_id = Uuid::now_v7();

    // 1. Root 0700 dir creation/permissions
    let safe_root = match if root_existed {
        SafeDir::open_root(root, true)
    } else {
        create_root_dir_0700_and_sync_parent(root)
    } {
        Ok(dir) => {
            checks.push(LocalQualifyCheck::from_result(
                "root_dir_0700",
                Ok(format!(
                    "opened 0700 non-symlink root {}",
                    dir.path().display()
                )),
            ));
            dir
        }
        Err(err) => {
            checks.push(LocalQualifyCheck::from_result("root_dir_0700", Err(err)));
            return Ok(LocalQualifyReport {
                root: root.to_path_buf(),
                is_encrypted,
                passed: false,
                checks,
            });
        }
    };

    let probe_dir_name = format!(".qualify-probe-{probe_id}");
    let probe_dir = safe_root.ensure_child_dir_0700(&probe_dir_name)?;
    let mut probe_dir_guard = SafeEntryGuard::dir(safe_root.clone(), probe_dir_name.clone());

    // 2. openat(O_NOFOLLOW) symlink rejection
    let symlink_check = (|| -> Result<String> {
        let target_name = "target.bin";
        let link_name = "link.bin";
        let (mut f, mut g_target) =
            probe_dir.create_exclusive_temp_file_0600(target_name.to_string())?;
        f.write_all(b"qualify")?;
        sync_fd(&f)?;
        drop(f);
        std::os::unix::fs::symlink(
            probe_dir.path().join(target_name),
            probe_dir.path().join(link_name),
        )?;
        let mut g_link = SafeEntryGuard::file(probe_dir.clone(), link_name.to_string());
        let res = probe_dir.open_regular_file_readonly(link_name);
        probe_dir.unlink_child(link_name)?;
        g_link.disarm();
        probe_dir.unlink_child(target_name)?;
        g_target.disarm();
        match res {
            Err(_) => Ok("openat(O_NOFOLLOW) rejected symlink as required".to_string()),
            Ok(_) => anyhow::bail!("openat(O_NOFOLLOW) unexpectedly followed symlink"),
        }
    })();
    checks.push(LocalQualifyCheck::from_result(
        "openat_nofollow_symlink",
        symlink_check,
    ));

    // 3. Advisory flock (try_lock / try_lock_shared) across independent fds
    let lock_check = (|| -> Result<String> {
        let lock_name = "probe.lock";
        let f1 = probe_dir.open_or_create_lock_file_0600(lock_name)?;
        let mut g_lock = SafeEntryGuard::file(probe_dir.clone(), lock_name.to_string());
        let f2 = probe_dir.open_existing_lock_file(lock_name, true)?;
        let f3 = probe_dir.open_existing_lock_file(lock_name, false)?;

        f1.try_lock_shared()
            .map_err(|e| anyhow::anyhow!("f1 try_lock_shared failed: {e:?}"))?;
        f3.try_lock_shared()
            .map_err(|e| anyhow::anyhow!("concurrent f3 try_lock_shared failed: {e:?}"))?;
        match f2.try_lock() {
            Err(std::fs::TryLockError::WouldBlock) => {}
            other => {
                anyhow::bail!(
                    "expected WouldBlock for exclusive lock while shared held, got {other:?}"
                )
            }
        }
        drop(f1);
        drop(f3);
        f2.try_lock()
            .map_err(|e| anyhow::anyhow!("f2 try_lock failed after shared release: {e:?}"))?;
        let f4 = probe_dir.open_existing_lock_file(lock_name, false)?;
        match f4.try_lock_shared() {
            Err(std::fs::TryLockError::WouldBlock) => {}
            other => {
                anyhow::bail!(
                    "expected WouldBlock for shared lock while exclusive held, got {other:?}"
                )
            }
        }
        drop(f2);
        drop(f4);
        probe_dir.unlink_child(lock_name)?;
        g_lock.disarm();
        Ok("File::try_lock / try_lock_shared enforce shared & exclusive exclusion across independent fds".to_string())
    })();
    checks.push(LocalQualifyCheck::from_result("advisory_flock", lock_check));

    // 4. Atomic no-replace publish (`linkat` + `EEXIST` rejection) + `sync_fd`
    if is_encrypted {
        // For initialized encrypted stores, probe staging-to-blobs publication from actual `.tmp/`
        // into a temporary probe shard beneath actual `blobs/` so cross-mount `EXDEV` is caught!
        let blobs_target = safe_root.open_child_dir_optional("blobs", false)?;
        let tmp_target = safe_root.open_child_dir_optional(".tmp", false)?;
        let (staging_src, blobs_parent) = match (&tmp_target, &blobs_target) {
            (Some(tmp_dir), Some(blobs_dir)) => (tmp_dir, blobs_dir),
            (None, Some(blobs_dir)) => (&probe_dir, blobs_dir),
            (Some(tmp_dir), None) => (tmp_dir, &probe_dir),
            (None, None) => (&probe_dir, &probe_dir),
        };
        checks.push(probe_publish_into_temp_shard(
            staging_src,
            blobs_parent,
            "atomic_publish_blobs_and_fsync",
        ));

        // Probe inside `keys/` separately (catches separate read-only or incompatible `keys/` mount).
        if let Some(keys_target) = safe_root.open_child_dir_optional("keys", false)? {
            checks.push(probe_publish_between(
                &keys_target,
                &keys_target,
                "atomic_publish_keys_and_fsync",
            ));
        } else {
            checks.push(probe_publish_between(
                &probe_dir,
                &probe_dir,
                "atomic_publish_keys_and_fsync",
            ));
        }
    } else {
        checks.push(probe_publish_between(
            &probe_dir,
            &probe_dir,
            "atomic_publish_and_fsync",
        ));
    }

    // Explicit scope cleanup of probe directory (and newly created empty root if pre-init).
    drop(probe_dir);
    let cleanup_res = safe_root
        .rmdir_child(&probe_dir_name)
        .with_context(|| {
            format!(
                "failed removing qualification probe directory {}",
                safe_root.path().join(&probe_dir_name).display()
            )
        })
        .and_then(|_| {
            probe_dir_guard.disarm();
            safe_root.sync().with_context(|| {
                format!(
                    "failed syncing root {} after removing qualification probe directory",
                    safe_root.path().display()
                )
            })
        });
    if let Err(err) = cleanup_res {
        checks.push(LocalQualifyCheck {
            name: "probe_cleanup".to_string(),
            passed: false,
            detail: format!("{err:#}"),
        });
    } else if !root_existed
        && let Err(err) = std::fs::remove_dir(root)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(error = %err, "failed to clean up temporary path");
    }

    let passed = checks.iter().all(|c| c.passed);
    Ok(LocalQualifyReport {
        root: root.to_path_buf(),
        is_encrypted,
        passed,
        checks,
    })
}
