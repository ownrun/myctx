use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::{MetadataExt as _, symlink};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context as _, Result};
use myctx_types::validated::StoreName;
use rustix::io::Errno;

use super::dir::{
    checked_unix_timestamp, create_exclusive_file_0600_with_for_test,
    open_or_create_root_dir_and_sync_parent_with, should_fallback_fullfsync_to_fsync,
};
use super::*;
use crate::test_helpers::TestTempDir;

fn temp_dir(label: &str) -> TestTempDir {
    TestTempDir::uncreated(&format!("safefs-{label}"))
}

#[test]
fn single_component_validation_rejects_traversal_and_separators() {
    assert!(validate_single_component("gen-1.age").is_ok());
    assert!(validate_single_component(".myctx-store").is_ok());
    assert!(validate_single_component("").is_err());
    assert!(validate_single_component(".").is_err());
    assert!(validate_single_component("..").is_err());
    assert!(validate_single_component("a/b").is_err());
    assert!(validate_single_component("../x").is_err());
    assert!(validate_single_component("a\0b").is_err());
}

#[test]
fn pinned_directory_identity_rejects_a_symlink_back_to_the_same_directory() -> Result<()> {
    let base = TestTempDir::new("safefs-identity")?;
    let root = base.join("root");
    let safe = create_root_dir_0700_and_sync_parent(&root)?;
    safe.verify_mount_identity()?;
    assert_eq!(
        safe.identity(),
        DirIdentity::from_metadata(&fs::metadata(&root)?)
    );

    let moved = base.join("moved");
    fs::rename(&root, &moved)?;
    symlink(&moved, &root)?;
    assert!(safe.verify_mount_identity().is_err());
    Ok(())
}

#[test]
fn safe_dir_rejects_symlinks_and_enforces_no_replace() -> Result<()> {
    let base = TestTempDir::new("safefs-symlinks")?;
    let root = base.join("root");
    let safe = create_root_dir_0700_and_sync_parent(&root)?;

    // Symlink as child file rejected on read
    let outside = base.join("outside-target");
    fs::write(&outside, b"secret")?;
    symlink(&outside, root.join("link.bin"))?;
    assert!(safe.open_regular_file_readonly("link.bin").is_err());

    // Symlink as root rejected
    let root_link = base.join("root-link");
    symlink(&root, &root_link)?;
    assert!(SafeDir::open_root(&root_link, false).is_err());

    // Publish no-replace succeeds first time, fails closed on EEXIST second time
    let tmp = safe.ensure_child_dir_0700(".tmp")?;
    let blobs = safe.ensure_child_dir_0700("blobs")?;
    {
        use std::io::Write as _;
        let mut f1 = tmp.create_exclusive_file_0600("a.part")?;
        f1.write_all(b"first")?;
        sync_fd(&f1)?;
    }
    let m = SafeDir::publish_no_replace(&tmp, "a.part", &blobs, "obj1")?;
    if m == PublishMethod::HardLink {
        tmp.unlink_child("a.part")?;
    }

    {
        use std::io::Write as _;
        let mut f2 = tmp.create_exclusive_file_0600("b.part")?;
        f2.write_all(b"second")?;
        sync_fd(&f2)?;
    }
    let err = SafeDir::publish_no_replace(&tmp, "b.part", &blobs, "obj1")
        .err()
        .context("collision must fail closed")?;
    assert_eq!(err.kind(), ErrorKind::AlreadyExists);
    assert_eq!(fs::read(root.join("blobs/obj1"))?, b"first");

    Ok(())
}

#[test]
fn stage2_overlap_detects_identical_nested_and_symlink_aliases() -> Result<()> {
    let base = temp_dir("overlap");
    let dir_a = base.join("a");
    let dir_nested = dir_a.join("sub");
    let dir_b = base.join("b");
    let _ = create_root_dir_0700_and_sync_parent(&dir_a)?;
    let _ = create_root_dir_0700_and_sync_parent(&dir_nested)?;
    let _ = create_root_dir_0700_and_sync_parent(&dir_b)?;

    let name_a = StoreName::try_new("store_a")?;
    let name_b = StoreName::try_new("store_b")?;

    // Disjoint directories pass
    validate_local_store_dirfd_overlaps(&[
        (name_a.clone(), dir_a.clone()),
        (name_b.clone(), dir_b),
    ])?;

    // Identical directories fail
    assert!(
        validate_local_store_dirfd_overlaps(&[
            (name_a.clone(), dir_a.clone()),
            (name_b.clone(), dir_a.clone()),
        ])
        .is_err()
    );

    // Nested directory fails
    assert!(
        validate_local_store_dirfd_overlaps(&[
            (name_a.clone(), dir_a.clone()),
            (name_b.clone(), dir_nested),
        ])
        .is_err()
    );

    // Symlink pointing to store_a fails (open_root rejects root symlink)
    let alias = base.join("alias");
    symlink(&dir_a, &alias)?;
    assert!(
        validate_local_store_dirfd_overlaps(&[
            (name_a.clone(), dir_a.clone()),
            (name_b.clone(), alias),
        ])
        .is_err()
    );

    // Symlink ancestor aliasing nested path fails
    let parent_alias = base.join("parent_alias");
    symlink(&dir_a, &parent_alias)?;
    assert!(
        validate_local_store_dirfd_overlaps(
            &[(name_a, dir_a), (name_b, parent_alias.join("sub")),]
        )
        .is_err()
    );

    Ok(())
}

#[test]
fn stage2_post_open_overlap_validates_target_and_siblings() -> Result<()> {
    let base = temp_dir("post-open-overlap");
    let dir_target = base.join("target");
    let dir_sibling = base.join("sibling");
    let dir_inside_target = dir_target.join("child");
    let dir_inside_sibling = dir_sibling.join("nested");
    let target_safe = create_root_dir_0700_and_sync_parent(&dir_target)?;
    let _ = create_root_dir_0700_and_sync_parent(&dir_sibling)?;
    let _ = create_root_dir_0700_and_sync_parent(&dir_inside_target)?;
    let nested_safe = create_root_dir_0700_and_sync_parent(&dir_inside_sibling)?;

    let target_name = StoreName::try_new("local_enc")?;
    let sib_name = StoreName::try_new("local")?;

    // Disjoint existing + non-existent siblings pass, and self-entry is ignored.
    validate_opened_local_store_dirfd_overlaps(
        &target_name,
        &target_safe,
        &[
            (target_name.clone(), dir_target.clone()),
            (sib_name.clone(), dir_sibling.clone()),
            (StoreName::try_new("future")?, base.join("not_created_yet")),
        ],
    )?;

    // Same physical directory fails.
    assert!(
        validate_opened_local_store_dirfd_overlaps(
            &target_name,
            &target_safe,
            &[(sib_name.clone(), dir_target.clone())],
        )
        .is_err()
    );

    // Target nested inside sibling fails.
    assert!(
        validate_opened_local_store_dirfd_overlaps(
            &target_name,
            &nested_safe,
            &[(sib_name.clone(), dir_sibling.clone())],
        )
        .is_err()
    );

    // Existing sibling nested inside target fails.
    assert!(
        validate_opened_local_store_dirfd_overlaps(
            &target_name,
            &target_safe,
            &[(sib_name.clone(), dir_inside_target)],
        )
        .is_err()
    );

    // Not-yet-created sibling whose nearest existing ancestor is inside target fails.
    assert!(
        validate_opened_local_store_dirfd_overlaps(
            &target_name,
            &target_safe,
            &[(sib_name.clone(), dir_target.join("future_sub/deep"))],
        )
        .is_err()
    );

    // Dangling symlink sibling fails closed rather than being skipped as missing.
    let dangling = base.join("dangling_sibling");
    symlink(base.join("does_not_exist"), &dangling)?;
    assert!(
        validate_opened_local_store_dirfd_overlaps(
            &target_name,
            &target_safe,
            &[(sib_name.clone(), dangling)],
        )
        .is_err()
    );

    // Target opened via symlinked ancestor aliasing sibling fails.
    let alias_to_sib = base.join("alias_to_sib");
    symlink(&dir_sibling, &alias_to_sib)?;
    let aliased_nested = SafeDir::open_root(&alias_to_sib.join("nested"), true)?;
    assert!(
        validate_opened_local_store_dirfd_overlaps(
            &target_name,
            &aliased_nested,
            &[(sib_name, dir_sibling)],
        )
        .is_err()
    );

    Ok(())
}

#[tokio::test]
async fn maintenance_lock_shared_allows_concurrency_and_blocks_exclusive() -> Result<()> {
    let root = temp_dir("locks");
    let safe = create_root_dir_0700_and_sync_parent(root.path())?;
    let _ = safe.open_or_create_lock_file_0600(MAINTENANCE_LOCK_FILE)?;
    let store_name = StoreName::try_new("local_enc")?;

    let s1 = acquire_store_lock(
        &safe,
        &store_name,
        StoreLockMode::Shared,
        Duration::from_secs(1),
        false,
    )
    .await?;
    let s2 = acquire_store_lock(
        &safe,
        &store_name,
        StoreLockMode::Shared,
        Duration::from_secs(1),
        false,
    )
    .await?;

    // Exclusive lock must time out while shared locks are held
    let ex_blocked = acquire_store_lock(
        &safe,
        &store_name,
        StoreLockMode::Exclusive,
        Duration::from_millis(60),
        false,
    )
    .await;
    assert!(ex_blocked.is_err());

    drop(s1);
    drop(s2);

    // Now exclusive succeeds, and shared is blocked while exclusive is held
    let ex = acquire_store_lock(
        &safe,
        &store_name,
        StoreLockMode::Exclusive,
        Duration::from_secs(1),
        false,
    )
    .await?;
    let sh_blocked = acquire_store_lock(
        &safe,
        &store_name,
        StoreLockMode::Shared,
        Duration::from_millis(60),
        false,
    )
    .await;
    assert!(sh_blocked.is_err());

    drop(ex);

    Ok(())
}

#[test]
fn checked_timestamp_rejects_negative_and_overflow() {
    assert!(checked_unix_timestamp(-1, 0).is_none());
    assert!(checked_unix_timestamp(100, -1).is_none());
    assert!(checked_unix_timestamp(100, 1_000_000_000).is_none());
    assert!(checked_unix_timestamp(i128::from(u64::MAX), 0).is_none());
    let valid = checked_unix_timestamp(1_700_000_000, 500);
    assert!(valid.is_some());
    assert!(invalid_timestamp_sentinel() > SystemTime::now());
}

#[test]
fn fullfsync_fallback_matches_notsup_and_opnotsupp_only() {
    assert!(should_fallback_fullfsync_to_fsync(Errno::NOTSUP));
    assert!(should_fallback_fullfsync_to_fsync(Errno::OPNOTSUPP));
    assert!(!should_fallback_fullfsync_to_fsync(Errno::IO));
    assert!(!should_fallback_fullfsync_to_fsync(Errno::INVAL));
    assert!(!should_fallback_fullfsync_to_fsync(Errno::BADF));
    #[cfg(target_os = "macos")]
    assert_ne!(Errno::NOTSUP, Errno::OPNOTSUPP);
}

#[test]
fn create_exclusive_file_0600_unlinks_entry_if_post_create_fails() -> Result<()> {
    let root = temp_dir("create-cleanup");
    let safe = create_root_dir_0700_and_sync_parent(root.path())?;

    let err = create_exclusive_file_0600_with_for_test(&safe, "aborted.part", |_| {
        Err(io::Error::other("injected post-create fchmod failure"))
    })
    .err()
    .context("injected failure must propagate")?;
    assert_eq!(err.kind(), ErrorKind::Other);
    assert!(
        !root.join("aborted.part").exists(),
        "aborted exclusive create must unlink newly created file"
    );

    Ok(())
}

#[tokio::test]
async fn create_exclusive_temp_file_0600_cleans_up_when_spawn_blocking_cancelled() -> Result<()> {
    let root = temp_dir("create-cancel");
    let safe = create_root_dir_0700_and_sync_parent(root.path())?;
    let tmp = safe.ensure_child_dir_0700(".tmp")?;

    let (created_tx, created_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

    let tmp_clone = tmp.clone();
    let handle = tokio::task::spawn_blocking(move || {
        let pair = tmp_clone.create_exclusive_temp_file_0600("cancelled.part");
        assert!(created_tx.send(()).is_ok());
        assert!(release_rx.recv().is_ok());
        // Dropping `JoinHandle` drops `pair` inside the runtime once this closure returns.
        struct NotifyDone(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for NotifyDone {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take()
                    && tx.send(()).is_err()
                {
                    tracing::debug!("test completion receiver dropped");
                }
            }
        }
        let _notify = NotifyDone(Some(done_tx));
        pair
    });

    created_rx
        .await
        .context("blocking task did not signal file creation")?;
    assert!(root.join(".tmp/cancelled.part").exists());

    // Cancel/drop the outer JoinHandle BEFORE the blocking task returns its tuple.
    drop(handle);
    assert!(release_tx.send(()).is_ok());
    done_rx
        .await
        .context("blocking task did not finish after cancellation")?;

    // Give the blocking thread a brief moment if drop ran after `_notify` (tuple drops on
    // return value drop right after locals); poll briefly up to 200ms to be deterministic.
    let deadline = Instant::now() + Duration::from_millis(200);
    while root.join(".tmp/cancelled.part").exists() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        !root.join(".tmp/cancelled.part").exists(),
        "dropping JoinHandle must unlink cancelled staging file via SafeTempFileGuard"
    );

    Ok(())
}

#[test]
fn create_root_dir_creates_multi_level_ancestors_and_propagates_parent_open_error() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let base = temp_dir("multi-level-root");
    let deep = base.join("lvl1").join("lvl2").join("store_root");
    let safe = create_root_dir_0700_and_sync_parent(&deep)?;
    let meta = fs::symlink_metadata(&deep)?;
    assert_eq!(meta.permissions().mode() & 0o777, 0o700);
    assert_eq!(safe.path(), deep.as_path());

    // Reject relative / parent components.
    assert!(create_root_dir_0700_and_sync_parent(&base.join("a/../b")).is_err());

    // Non-root: unreadable parent directory (0300 allows mkdir, blocks openat(O_RDONLY))
    // MUST propagate the parent open error instead of silently skipping sync_fd!
    if fs::metadata(base.path())?.uid() != 0 {
        let unreadable_parent = base.join("unreadable-parent");
        fs::create_dir_all(&unreadable_parent)?;
        fs::set_permissions(&unreadable_parent, fs::Permissions::from_mode(0o300))?;
        let res = create_root_dir_0700_and_sync_parent(&unreadable_parent.join("child_root"));
        fs::set_permissions(&unreadable_parent, fs::Permissions::from_mode(0o700))?;
        assert!(
            res.is_err(),
            "create_root_dir_0700_and_sync_parent must propagate parent openat failure"
        );
    }

    Ok(())
}

#[test]
fn open_or_create_root_dir_tracks_eexist_without_chmod_or_removal() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let base = TestTempDir::new("safefs-eexist-race")?;

    // 1. Pre-existing 0755 directory: leaf_created == false, mode preserved, no removal.
    let existing = base.join("existing");
    fs::create_dir(&existing)?;
    fs::set_permissions(&existing, fs::Permissions::from_mode(0o755))?;
    let mut opened_existing = open_or_create_root_dir_and_sync_parent(&existing)?;
    assert!(!opened_existing.leaf_created);
    assert_eq!(fs::metadata(&existing)?.permissions().mode() & 0o777, 0o755);
    assert!(!opened_existing.remove_created_leaf()?);
    assert!(existing.exists());

    // 2. Concurrent creation race: initial openat gets ENOENT, then another actor creates
    //    the leaf with mode 0755 right before our leaf mkdirat (which observes EEXIST).
    //    Must report leaf_created == false, MUST NOT chmod before validation, and MUST NOT
    //    remove the directory on cleanup.
    let raced = base.join("raced_leaf");
    let raced_clone = raced.clone();
    let mut opened_raced = open_or_create_root_dir_and_sync_parent_with(&raced, move || {
        fs::create_dir(&raced_clone)?;
        fs::set_permissions(&raced_clone, fs::Permissions::from_mode(0o755))
    })?;
    assert!(
        !opened_raced.leaf_created,
        "EEXIST on leaf mkdirat must report leaf_created = false"
    );
    assert_eq!(
        fs::metadata(&raced)?.permissions().mode() & 0o777,
        0o755,
        "EEXIST raced directory must not be chmodded before overlap validation"
    );
    // Simulate overlap validation failure against a sibling aliasing `raced`.
    let target_name = StoreName::try_new("local_enc")?;
    let sib_name = StoreName::try_new("local")?;
    assert!(
        validate_opened_local_store_dirfd_overlaps(
            &target_name,
            &opened_raced.dir,
            &[(sib_name, raced.clone())],
        )
        .is_err()
    );
    assert!(
        !opened_raced.remove_created_leaf()?,
        "EEXIST raced directory must not be removed on validation failure"
    );
    assert!(raced.exists());
    assert_eq!(fs::metadata(&raced)?.permissions().mode() & 0o777, 0o755);

    // 3. Genuine leaf creation: leaf_created == true, and remove_created_leaf removes it.
    let fresh = base.join("fresh_leaf");
    let mut opened_fresh = open_or_create_root_dir_and_sync_parent(&fresh)?;
    assert!(opened_fresh.leaf_created);
    assert!(fresh.exists());
    assert!(opened_fresh.remove_created_leaf()?);
    assert!(!fresh.exists());

    Ok(())
}

#[tokio::test]
async fn lock_handle_retains_exclusive_flock_across_outer_guard_drop() -> Result<()> {
    let root = temp_dir("lock-handle");
    let safe = create_root_dir_0700_and_sync_parent(root.path())?;
    let _ = safe.open_or_create_lock_file_0600(MAINTENANCE_LOCK_FILE)?;
    let store_name = StoreName::try_new("local_enc")?;

    let guard = acquire_store_lock(
        &safe,
        &store_name,
        StoreLockMode::Exclusive,
        Duration::from_secs(1),
        false,
    )
    .await?;
    let weak = guard.downgrade();
    let handle = guard.clone_handle();

    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let blocking = tokio::task::spawn_blocking(move || {
        let _lock = handle;
        assert!(entered_tx.send(()).is_ok());
        assert!(release_rx.recv().is_ok());
    });

    entered_rx.await.context("blocking task did not enter")?;
    // Drop outer StoreLockGuard while blocking mutation is still running.
    drop(guard);

    // Exclusive lock MUST remain unavailable until the blocking task finishes!
    let blocked = acquire_store_lock(
        &safe,
        &store_name,
        StoreLockMode::Exclusive,
        Duration::from_millis(60),
        false,
    )
    .await;
    assert!(
        blocked.is_err(),
        "second exclusive acquisition must remain blocked while StoreLockHandle is alive"
    );

    assert!(release_tx.send(()).is_ok());
    blocking.await.context("blocking task failed")?;
    assert!(
        weak.upgrade().is_none(),
        "weak lock reference must expire once guard and all handles are dropped"
    );

    // Once the blocking task exits, exclusive acquisition succeeds immediately.
    let reacquired = acquire_store_lock(
        &safe,
        &store_name,
        StoreLockMode::Exclusive,
        Duration::from_secs(1),
        false,
    )
    .await?;
    drop(reacquired);

    Ok(())
}

#[test]
fn pre_create_overlap_rejects_symlink_target_and_symlinked_ancestor_inside_sibling() -> Result<()> {
    let base = crate::test_helpers::TestTempDir::new("safefs-precreate")?;
    let sib_root = base.join("sibling");
    let _ = create_root_dir_0700_and_sync_parent(&sib_root)?;
    let link_to_sib = base.join("link_to_sib");
    symlink(&sib_root, &link_to_sib)?;

    let target_name = StoreName::try_new("local_enc")?;
    let sib_name = StoreName::try_new("local")?;

    // Direct symlink target rejected
    assert!(
        validate_pre_create_local_store_dirfd_overlaps(
            &target_name,
            &link_to_sib,
            &[
                (sib_name.clone(), sib_root.clone()),
                (target_name.clone(), link_to_sib.clone()),
            ],
        )
        .is_err()
    );

    // Nonexistent target whose nearest existing ancestor is a symlink into sibling rejected
    let nested_via_link = link_to_sib.join("not-yet-created");
    assert!(
        validate_pre_create_local_store_dirfd_overlaps(
            &target_name,
            &nested_via_link,
            &[
                (sib_name.clone(), sib_root.clone()),
                (target_name.clone(), nested_via_link.clone()),
            ],
        )
        .is_err()
    );

    // Disjoint nonexistent target accepted
    let disjoint = base.join("disjoint_new");
    validate_pre_create_local_store_dirfd_overlaps(
        &target_name,
        &disjoint,
        &[
            (sib_name, sib_root),
            (target_name.clone(), disjoint.clone()),
        ],
    )?;
    Ok(())
}
