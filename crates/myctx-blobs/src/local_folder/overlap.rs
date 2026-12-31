//! No store may lie in the folder of another one.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use myctx_pinned_dir::{DirError, DirIdentity, PinnedDir};
use myctx_types::StoreName;

/// The name of a local store and its folder.
#[derive(Debug)]
pub struct StoreFolder {
    pub name: StoreName,
    pub path: PathBuf,
}

impl fmt::Display for StoreFolder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} ({})", self.name, self.path.display())
    }
}

impl StoreFolder {
    fn new(name: &StoreName, path: &Path) -> Self {
        Self {
            name: name.clone(),
            path: path.to_path_buf(),
        }
    }
}

/// Why the folders of the local stores cannot be used together. One store could delete the files of another one.
#[derive(Debug, thiserror::Error)]
pub enum OverlapError {
    #[error("local stores {0} and {1} resolve to the same physical directory")]
    Same(StoreFolder, StoreFolder),
    #[error("local store {inner} is nested inside local store {outer}")]
    Nested {
        inner: StoreFolder,
        outer: StoreFolder,
    },
    /// The folder does not exist yet.
    #[error(
        "local store {inner} would be nested: its existing ancestor {} resolves inside configured local store {outer}",
        ancestor.display()
    )]
    AncestorInside {
        inner: StoreFolder,
        ancestor: Box<Path>,
        outer: StoreFolder,
    },
    #[error("local store {0} must not be a symlink")]
    Symlink(StoreFolder),
    #[error("failed checking whether local store {store} overlaps with another one")]
    Check {
        store: StoreFolder,
        #[source]
        source: DirError,
    },
}

/// Return the nearest existing ancestor of `path` (starting from `path.parent()`), using
/// `symlink_metadata` so dangling symlinks are detected rather than skipped.
fn nearest_existing_ancestor(path: &Path) -> Result<Option<&Path>, DirError> {
    path.ancestors()
        .skip(1)
        .find_map(|anc| match fs::symlink_metadata(anc) {
            Ok(_) => Some(Ok(anc)),
            Err(err) if err.kind() == ErrorKind::NotFound => None,
            Err(err) => Some(Err(DirError::io("inspecting ancestor", anc, err))),
        })
        .transpose()
}

fn check_failed(name: &StoreName, path: &Path) -> impl FnOnce(DirError) -> OverlapError {
    move |source| OverlapError::Check {
        store: StoreFolder::new(name, path),
        source,
    }
}

/// Open an existing local store root to look for overlaps (`Ok(None)` strictly on
/// `lstat ENOENT`; fails closed on symlinks, dangling symlinks, non-directories, or I/O errors).
fn open_dir_for_overlap(name: &StoreName, path: &Path) -> Result<Option<PinnedDir>, OverlapError> {
    let source = match PinnedDir::open_root(path, false) {
        Ok(dir) => return Ok(Some(dir)),
        Err(err) => err,
    };
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Ok(found) if found.is_symlink() => Err(OverlapError::Symlink(StoreFolder::new(name, path))),
        _ => Err(check_failed(name, path)(source)),
    }
}

/// The folders above the opened folder `dir`, up to the root of the disk.
fn identities_above(dir: &PinnedDir) -> Result<HashSet<DirIdentity>, DirError> {
    let above = canonical_ancestor_identities(&dir.path().join(".."))?;
    // Otherwise these are the folders above another one, which somebody put at the same path.
    dir.verify_mount_identity()?;
    Ok(above)
}

/// The existing folder `path` and all folders above it, up to the root of the disk.
fn canonical_ancestor_identities(path: &Path) -> Result<HashSet<DirIdentity>, DirError> {
    fs::canonicalize(path)
        .map_err(|err| DirError::io("resolving ancestor", path, err))?
        .ancestors()
        .map(|anc| {
            fs::metadata(anc)
                .map(|meta| DirIdentity::from_metadata(&meta))
                .map_err(|err| DirError::io("inspecting ancestor", anc, err))
        })
        .collect()
}

fn refuse_overlap_of_pair(
    a_name: &StoreName,
    a_dir: &PinnedDir,
    a_ancestors: &HashSet<DirIdentity>,
    b_name: &StoreName,
    b_dir: &PinnedDir,
    b_ancestors: &HashSet<DirIdentity>,
) -> Result<(), OverlapError> {
    let a = || StoreFolder::new(a_name, a_dir.path());
    let b = || StoreFolder::new(b_name, b_dir.path());
    let a_id = a_dir.identity();
    let b_id = b_dir.identity();
    if b_id == a_id {
        return Err(OverlapError::Same(b(), a()));
    }
    if a_ancestors.contains(&b_id) {
        return Err(OverlapError::Nested {
            inner: a(),
            outer: b(),
        });
    }
    if b_ancestors.contains(&a_id) {
        return Err(OverlapError::Nested {
            inner: b(),
            outer: a(),
        });
    }
    Ok(())
}

/// Namespace overlap check: inspect `(st_dev, st_ino)` on each
/// opened local store root directory descriptor AND every ancestor up to filesystem root across
/// all configured local stores, rejecting identical or nested real directories even across
/// symlinks or bind mounts where observable.
pub fn refuse_overlapping_stores(stores: &[(StoreName, PathBuf)]) -> Result<(), OverlapError> {
    if stores.len() < 2 {
        return Ok(());
    }

    let mut opened: Vec<(&StoreName, PinnedDir, HashSet<DirIdentity>)> =
        Vec::with_capacity(stores.len());
    stores.iter().try_for_each(|(name, path)| {
        let Some(dir) = open_dir_for_overlap(name, path)? else {
            return Ok(());
        };
        let ancestors = identities_above(&dir).map_err(check_failed(name, path))?;
        opened.push((name, dir, ancestors));
        Ok(())
    })?;

    let mut root_ids: HashMap<DirIdentity, (&StoreName, &Path)> = HashMap::new();
    opened.iter().try_for_each(|(name, dir, _)| {
        if let Some((other_name, other_path)) = root_ids.insert(dir.identity(), (*name, dir.path()))
        {
            return Err(OverlapError::Same(
                StoreFolder::new(other_name, other_path),
                StoreFolder::new(name, dir.path()),
            ));
        }
        Ok(())
    })?;

    opened.iter().try_for_each(|(name, dir, ancestors)| {
        ancestors.iter().try_for_each(|anc| {
            if let Some((parent_name, parent_path)) = root_ids.get(anc) {
                return Err(OverlapError::Nested {
                    inner: StoreFolder::new(name, dir.path()),
                    outer: StoreFolder::new(parent_name, parent_path),
                });
            }
            Ok(())
        })
    })?;

    Ok(())
}

/// Pre-create namespace overlap check before `keys init` creates
/// `target_root`: rejects symlinked `target_root`, runs [`refuse_overlapping_stores`]
/// across all configured local stores, and when `target_root` does not yet exist verifies its
/// nearest existing ancestor does not resolve (even via intermediate symlinks) to or inside any
/// existing sibling local store.
pub fn refuse_overlap_before_create(
    target_store: &StoreName,
    target_root: &Path,
    all_local_roots: &[(StoreName, PathBuf)],
) -> Result<(), OverlapError> {
    if let Ok(lmeta) = fs::symlink_metadata(target_root)
        && lmeta.file_type().is_symlink()
    {
        return Err(OverlapError::Symlink(StoreFolder::new(
            target_store,
            target_root,
        )));
    }

    refuse_overlapping_stores(all_local_roots)?;

    if fs::symlink_metadata(target_root).is_err_and(|e| e.kind() == ErrorKind::NotFound)
        && let Some(nearest) = nearest_existing_ancestor(target_root)
            .map_err(check_failed(target_store, target_root))?
    {
        let nearest_ids = canonical_ancestor_identities(nearest)
            .map_err(check_failed(target_store, target_root))?;
        all_local_roots
            .iter()
            .try_for_each(|(other_name, other_path)| {
                if other_name == target_store {
                    return Ok(());
                }
                let Some(other_dir) = open_dir_for_overlap(other_name, other_path)? else {
                    return Ok(());
                };
                if nearest_ids.contains(&other_dir.identity()) {
                    return Err(OverlapError::AncestorInside {
                        inner: StoreFolder::new(target_store, target_root),
                        ancestor: nearest.into(),
                        outer: StoreFolder::new(other_name, other_path),
                    });
                }
                Ok(())
            })?;
    }

    Ok(())
}

/// Post-open namespace overlap check against a pinned target
/// [`PinnedDir`] descriptor before writing store artifacts during `keys init` or `--recover-existing`.
///
/// Inspects the target's pinned `(st_dev, st_ino)` identity and all of its `..` ancestor
/// identities against every configured sibling local store root:
/// - Rejects identical physical directories (`target.identity() == sibling.identity()`).
/// - Rejects target nested inside an existing sibling store.
/// - Rejects an existing sibling store nested inside target.
/// - Rejects a not-yet-created sibling store whose nearest existing ancestor resolves to or inside
///   target.
/// - Fails closed if a sibling store path is a symlink (including dangling symlinks) or cannot be
///   opened.
pub fn refuse_overlap_of_opened(
    target_store: &StoreName,
    target_dir: &PinnedDir,
    sibling_roots: &[(StoreName, PathBuf)],
) -> Result<(), OverlapError> {
    let target_id = target_dir.identity();
    let target_ancestors =
        identities_above(target_dir).map_err(check_failed(target_store, target_dir.path()))?;

    sibling_roots
        .iter()
        .try_for_each(|(other_name, other_path)| {
            if other_name == target_store {
                return Ok(());
            }
            match open_dir_for_overlap(other_name, other_path)? {
                Some(other_dir) => {
                    let other_ancestors = identities_above(&other_dir)
                        .map_err(check_failed(other_name, other_path))?;
                    refuse_overlap_of_pair(
                        target_store,
                        target_dir,
                        &target_ancestors,
                        other_name,
                        &other_dir,
                        &other_ancestors,
                    )?;
                }
                None => {
                    if let Some(nearest) = nearest_existing_ancestor(other_path)
                        .map_err(check_failed(other_name, other_path))?
                    {
                        let anc_ids = canonical_ancestor_identities(nearest)
                            .map_err(check_failed(other_name, other_path))?;
                        if anc_ids.contains(&target_id) {
                            return Err(OverlapError::AncestorInside {
                                inner: StoreFolder::new(other_name, other_path),
                                ancestor: nearest.into(),
                                outer: StoreFolder::new(target_store, target_dir.path()),
                            });
                        }
                    }
                }
            }
            Ok(())
        })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use anyhow::Result;
    use myctx_test_basics::TestTempDir;

    use super::*;

    #[test]
    fn stage2_overlap_detects_identical_nested_and_symlink_aliases() -> Result<()> {
        let base = TestTempDir::uncreated("overlap");
        let dir_a = base.join("a");
        let dir_nested = dir_a.join("sub");
        let dir_b = base.join("b");
        let _ = PinnedDir::open_or_create_root(&dir_a)?;
        let _ = PinnedDir::open_or_create_root(&dir_nested)?;
        let _ = PinnedDir::open_or_create_root(&dir_b)?;

        let name_a = StoreName::try_new("store_a")?;
        let name_b = StoreName::try_new("store_b")?;

        // Disjoint directories pass
        refuse_overlapping_stores(&[(name_a.clone(), dir_a.clone()), (name_b.clone(), dir_b)])?;

        // Identical directories fail
        assert!(matches!(
            refuse_overlapping_stores(&[
                (name_a.clone(), dir_a.clone()),
                (name_b.clone(), dir_a.clone()),
            ]),
            Err(OverlapError::Same(..))
        ));

        // Nested directory fails
        assert!(matches!(
            refuse_overlapping_stores(&[
                (name_a.clone(), dir_a.clone()),
                (name_b.clone(), dir_nested),
            ]),
            Err(OverlapError::Nested { inner, .. }) if inner.name == name_b
        ));

        // Symlink pointing to store_a fails (open_root rejects root symlink)
        let alias = base.join("alias");
        symlink(&dir_a, &alias)?;
        assert!(matches!(
            refuse_overlapping_stores(&[(name_a.clone(), dir_a.clone()), (name_b.clone(), alias),]),
            Err(OverlapError::Symlink(_))
        ));

        // A file instead of a folder fails, and the error says why
        let file = base.join("file");
        fs::write(&file, "")?;
        assert!(matches!(
            refuse_overlapping_stores(&[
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
            refuse_overlapping_stores(&[(name_a, dir_a), (name_b, parent_alias.join("sub")),]),
            Err(OverlapError::Nested { .. })
        ));

        Ok(())
    }

    /// The server may pass through a folder of the system, but not list it.
    #[test]
    fn stores_can_lie_in_a_folder_that_the_server_cannot_read() -> Result<()> {
        let base = TestTempDir::new("overlap-unreadable")?;
        let parent = base.join("parent");
        let stores = ["a", "b"]
            .into_iter()
            .map(|name| Ok((StoreName::try_new(name)?, parent.join(name))))
            .collect::<Result<Vec<_>>>()?;
        stores
            .iter()
            .try_for_each(|(_, path)| PinnedDir::open_or_create_root(path).map(drop))?;
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o300))?;
        let checked = refuse_overlapping_stores(&stores);
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700))?;
        checked?;
        Ok(())
    }

    #[test]
    fn a_folder_that_was_moved_into_another_store_is_refused() -> Result<()> {
        let base = TestTempDir::new("overlap-moved")?;
        let (path, other) = (base.join("new"), base.join("other"));
        let opened = PinnedDir::open_or_create_root(&path)?;
        PinnedDir::open_or_create_root(&other)?;
        let others = [(StoreName::try_new("other")?, other.clone())];
        let check = || {
            refuse_overlap_of_opened(&StoreName::try_new("new")?, &opened, &others)
                .map_err(anyhow::Error::from)
        };
        check()?;

        fs::rename(&path, other.join("moved"))?;
        assert!(check().is_err());
        fs::create_dir(&path)?;
        assert!(check().is_err());
        Ok(())
    }

    #[test]
    fn stage2_post_open_overlap_validates_target_and_siblings() -> Result<()> {
        let base = TestTempDir::uncreated("overlap-post-open-overlap");
        let dir_target = base.join("target");
        let dir_sibling = base.join("sibling");
        let dir_inside_target = dir_target.join("child");
        let dir_inside_sibling = dir_sibling.join("nested");
        let target_safe = PinnedDir::open_or_create_root(&dir_target)?;
        let _ = PinnedDir::open_or_create_root(&dir_sibling)?;
        let _ = PinnedDir::open_or_create_root(&dir_inside_target)?;
        let nested_safe = PinnedDir::open_or_create_root(&dir_inside_sibling)?;

        let target_name = StoreName::try_new("local_enc")?;
        let sib_name = StoreName::try_new("local")?;

        // Disjoint existing + non-existent siblings pass, and self-entry is ignored.
        refuse_overlap_of_opened(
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
            refuse_overlap_of_opened(
                &target_name,
                &target_safe,
                &[(sib_name.clone(), dir_target.clone())],
            ),
            Err(OverlapError::Same(..))
        ));

        // Target nested inside sibling fails.
        assert!(matches!(
            refuse_overlap_of_opened(
                &target_name,
                &nested_safe,
                &[(sib_name.clone(), dir_sibling.clone())],
            ),
            Err(OverlapError::Nested { inner, .. }) if inner.name == target_name
        ));

        // Existing sibling nested inside target fails.
        assert!(matches!(
            refuse_overlap_of_opened(
                &target_name,
                &target_safe,
                &[(sib_name.clone(), dir_inside_target)],
            ),
            Err(OverlapError::Nested { inner, .. }) if inner.name == sib_name
        ));

        // Not-yet-created sibling whose nearest existing ancestor is inside target fails.
        assert!(matches!(
            refuse_overlap_of_opened(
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
            refuse_overlap_of_opened(&target_name, &target_safe, &[(sib_name.clone(), dangling)],),
            Err(OverlapError::Symlink(_))
        ));

        // Target opened via symlinked ancestor aliasing sibling fails.
        let alias_to_sib = base.join("alias_to_sib");
        symlink(&dir_sibling, &alias_to_sib)?;
        let aliased_nested = PinnedDir::open_root(&alias_to_sib.join("nested"), true)?;
        assert!(matches!(
            refuse_overlap_of_opened(&target_name, &aliased_nested, &[(sib_name, dir_sibling)],),
            Err(OverlapError::Nested { .. })
        ));

        Ok(())
    }

    #[test]
    fn pre_create_overlap_rejects_symlink_target_and_symlinked_ancestor_inside_sibling()
    -> Result<()> {
        let base = TestTempDir::new("overlap-precreate")?;
        let sib_root = base.join("sibling");
        let _ = PinnedDir::open_or_create_root(&sib_root)?;
        let link_to_sib = base.join("link_to_sib");
        symlink(&sib_root, &link_to_sib)?;

        let target_name = StoreName::try_new("local_enc")?;
        let sib_name = StoreName::try_new("local")?;

        // Direct symlink target rejected
        assert!(matches!(
            refuse_overlap_before_create(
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
            refuse_overlap_before_create(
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
        refuse_overlap_before_create(
            &target_name,
            &disjoint,
            &[
                (sib_name, sib_root),
                (target_name.clone(), disjoint.clone()),
            ],
        )?;
        Ok(())
    }
}
