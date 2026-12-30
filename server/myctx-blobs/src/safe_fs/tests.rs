use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context as _, Result};
use myctx_test_basics::TestTempDir;
use myctx_types::StoreName;
use rustix::io::Errno;

use super::dir::{
    DirIdentity, checked_unix_timestamp, create_exclusive_file_0600_with_for_test,
    open_or_create_root_dir_and_sync_parent_with, should_fallback_fullfsync_to_fsync,
    validate_single_component,
};
use super::*;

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
    assert!(matches!(
        safe.verify_mount_identity(),
        Err(DirError::NotDirectory(_))
    ));

    // Another folder at the same path, as after a mount is gone
    fs::remove_file(&root)?;
    fs::create_dir(&root)?;
    assert!(matches!(
        safe.verify_mount_identity(),
        Err(DirError::Replaced { .. })
    ));
    Ok(())
}

#[test]
fn a_taken_name_keeps_its_file_and_leaves_no_staging_file() -> Result<()> {
    let base = TestTempDir::new("safefs-publish")?;
    let dir = create_root_dir_0700_and_sync_parent(&base.join("root"))?;
    dir.write_and_publish_no_replace_0600(".new", "key", b"first")?;
    assert!(matches!(
        dir.write_and_publish_no_replace_0600(".new", "key", b"second"),
        Err(DirError::Exists(path)) if path == dir.path().join("key")
    ));
    assert_eq!(fs::read(dir.path().join("key"))?, b"first");
    assert_eq!(dir.read_dir_names()?, ["key"]);

    // Without its staging file, the error names both files.
    assert!(matches!(
        SafeDir::publish_no_replace(&dir, ".new", &dir, "other"),
        Err(DirError::Publish { from, to, source })
            if from.ends_with(".new") && to.ends_with("other") && source.kind() == ErrorKind::NotFound
    ));
    Ok(())
}

#[test]
fn what_others_can_read_and_what_is_too_long_is_refused() -> Result<()> {
    let base = TestTempDir::new("safefs-owner-only")?;
    let safe = create_root_dir_0700_and_sync_parent(&base.join("root"))?;
    let file = base.join("root/key");
    fs::write(&file, b"four")?;
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
    let read = |max| safe.read_owner_only_regular_file_bounded("key", max);
    assert_eq!(read(4)?.as_deref(), Some(&b"four"[..]));
    assert!(matches!(read(3), Err(DirError::FileTooLong { max: 3, .. })));
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640))?;
    assert!(matches!(
        read(4),
        Err(DirError::FileMode { mode: 0o640, .. })
    ));

    fs::set_permissions(safe.path(), fs::Permissions::from_mode(0o750))?;
    assert!(matches!(
        SafeDir::open_root(safe.path(), true),
        Err(DirError::Mode { mode: 0o750, .. })
    ));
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
    assert!(matches!(
        SafeDir::open_root(&root_link, false),
        Err(DirError::Io { .. })
    ));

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
    assert!(matches!(
        SafeDir::publish_no_replace(&tmp, "b.part", &blobs, "obj1"),
        Err(DirError::Exists(path)) if path.ends_with("blobs/obj1")
    ));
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
    assert!(matches!(
        validate_local_store_dirfd_overlaps(&[
            (name_a.clone(), dir_a.clone()),
            (name_b.clone(), dir_a.clone()),
        ]),
        Err(OverlapError::Same(..))
    ));

    // Nested directory fails
    assert!(matches!(
        validate_local_store_dirfd_overlaps(&[
            (name_a.clone(), dir_a.clone()),
            (name_b.clone(), dir_nested),
        ]),
        Err(OverlapError::Nested { inner, .. }) if inner.name == name_b
    ));

    // Symlink pointing to store_a fails (open_root rejects root symlink)
    let alias = base.join("alias");
    symlink(&dir_a, &alias)?;
    assert!(matches!(
        validate_local_store_dirfd_overlaps(&[
            (name_a.clone(), dir_a.clone()),
            (name_b.clone(), alias),
        ]),
        Err(OverlapError::Symlink(_))
    ));

    // A file instead of a folder fails, and the error says why
    let file = base.join("file");
    fs::write(&file, "")?;
    assert!(matches!(
        validate_local_store_dirfd_overlaps(&[
            (name_a.clone(), dir_a.clone()),
            (name_b.clone(), file.clone()),
        ]),
        Err(OverlapError::Check { store, source: DirError::Io { .. } })
            if store.name == name_b && store.path == file
    ));

    // Symlink ancestor aliasing nested path fails
    let parent_alias = base.join("parent_alias");
    symlink(&dir_a, &parent_alias)?;
    assert!(matches!(
        validate_local_store_dirfd_overlaps(
            &[(name_a, dir_a), (name_b, parent_alias.join("sub")),]
        ),
        Err(OverlapError::Nested { .. })
    ));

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
    assert!(matches!(
        validate_opened_local_store_dirfd_overlaps(
            &target_name,
            &target_safe,
            &[(sib_name.clone(), dir_target.clone())],
        ),
        Err(OverlapError::Same(..))
    ));

    // Target nested inside sibling fails.
    assert!(matches!(
        validate_opened_local_store_dirfd_overlaps(
            &target_name,
            &nested_safe,
            &[(sib_name.clone(), dir_sibling.clone())],
        ),
        Err(OverlapError::Nested { inner, .. }) if inner.name == target_name
    ));

    // Existing sibling nested inside target fails.
    assert!(matches!(
        validate_opened_local_store_dirfd_overlaps(
            &target_name,
            &target_safe,
            &[(sib_name.clone(), dir_inside_target)],
        ),
        Err(OverlapError::Nested { inner, .. }) if inner.name == sib_name
    ));

    // Not-yet-created sibling whose nearest existing ancestor is inside target fails.
    assert!(matches!(
        validate_opened_local_store_dirfd_overlaps(
            &target_name,
            &target_safe,
            &[(sib_name.clone(), dir_target.join("future_sub/deep"))],
        ),
        Err(OverlapError::AncestorInside { inner, .. }) if inner.name == sib_name
    ));

    // Dangling symlink sibling fails closed rather than being skipped as missing.
    let dangling = base.join("dangling_sibling");
    symlink(base.join("does_not_exist"), &dangling)?;
    assert!(matches!(
        validate_opened_local_store_dirfd_overlaps(
            &target_name,
            &target_safe,
            &[(sib_name.clone(), dangling)],
        ),
        Err(OverlapError::Symlink(_))
    ));

    // Target opened via symlinked ancestor aliasing sibling fails.
    let alias_to_sib = base.join("alias_to_sib");
    symlink(&dir_sibling, &alias_to_sib)?;
    let aliased_nested = SafeDir::open_root(&alias_to_sib.join("nested"), true)?;
    assert!(matches!(
        validate_opened_local_store_dirfd_overlaps(
            &target_name,
            &aliased_nested,
            &[(sib_name, dir_sibling)],
        ),
        Err(OverlapError::Nested { .. })
    ));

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
    let base = temp_dir("multi-level-root");
    let deep = base.join("lvl1").join("lvl2").join("store_root");
    let safe = create_root_dir_0700_and_sync_parent(&deep)?;
    let meta = fs::symlink_metadata(&deep)?;
    assert_eq!(meta.permissions().mode() & 0o777, 0o700);
    assert_eq!(safe.path(), deep.as_path());

    // Reject relative / parent components.
    assert!(matches!(
        create_root_dir_0700_and_sync_parent(&base.join("a/../b")),
        Err(DirError::DotComponents(_))
    ));
    assert!(matches!(
        create_root_dir_0700_and_sync_parent(Path::new("a/b")),
        Err(DirError::Relative(_))
    ));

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

#[test]
fn pre_create_overlap_rejects_symlink_target_and_symlinked_ancestor_inside_sibling() -> Result<()> {
    let base = myctx_test_basics::TestTempDir::new("safefs-precreate")?;
    let sib_root = base.join("sibling");
    let _ = create_root_dir_0700_and_sync_parent(&sib_root)?;
    let link_to_sib = base.join("link_to_sib");
    symlink(&sib_root, &link_to_sib)?;

    let target_name = StoreName::try_new("local_enc")?;
    let sib_name = StoreName::try_new("local")?;

    // Direct symlink target rejected
    assert!(matches!(
        validate_pre_create_local_store_dirfd_overlaps(
            &target_name,
            &link_to_sib,
            &[
                (sib_name.clone(), sib_root.clone()),
                (target_name.clone(), link_to_sib.clone()),
            ],
        ),
        Err(OverlapError::Symlink(_))
    ));

    // Nonexistent target whose nearest existing ancestor is a symlink into sibling rejected
    let nested_via_link = link_to_sib.join("not-yet-created");
    assert!(matches!(
        validate_pre_create_local_store_dirfd_overlaps(
            &target_name,
            &nested_via_link,
            &[
                (sib_name.clone(), sib_root.clone()),
                (target_name.clone(), nested_via_link.clone()),
            ],
        ),
        Err(OverlapError::AncestorInside { .. })
    ));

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
