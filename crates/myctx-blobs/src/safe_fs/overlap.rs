#[cfg(unix)]
use std::collections::{HashMap, HashSet};
#[cfg(unix)]
use std::fmt;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io::ErrorKind;
#[cfg(unix)]
use std::path::{Path, PathBuf};

#[cfg(unix)]
use myctx_types::StoreName;

#[cfg(unix)]
use super::dir::{DirError, DirIdentity, SafeDir, safe_dir_ancestor_identities};

/// The name of a local store and its folder.
#[cfg(unix)]
#[derive(Debug)]
pub struct StoreFolder {
    pub name: StoreName,
    pub path: PathBuf,
}

#[cfg(unix)]
impl fmt::Display for StoreFolder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} ({})", self.name, self.path.display())
    }
}

#[cfg(unix)]
impl StoreFolder {
    fn new(name: &StoreName, path: &Path) -> Self {
        Self {
            name: name.clone(),
            path: path.to_path_buf(),
        }
    }
}

/// Why the folders of the local stores cannot be used together. One store could delete the files of another one.
#[cfg(unix)]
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
#[cfg(unix)]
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

#[cfg(unix)]
fn check_failed(name: &StoreName, path: &Path) -> impl FnOnce(DirError) -> OverlapError {
    move |source| OverlapError::Check {
        store: StoreFolder::new(name, path),
        source,
    }
}

/// Open an existing local store root for Stage 2 overlap inspection (`Ok(None)` strictly on
/// `lstat ENOENT`; fails closed on symlinks, dangling symlinks, non-directories, or I/O errors).
#[cfg(unix)]
fn open_dir_for_overlap(name: &StoreName, path: &Path) -> Result<Option<SafeDir>, OverlapError> {
    let source = match SafeDir::open_root(path, false) {
        Ok(dir) => return Ok(Some(dir)),
        Err(err) => err,
    };
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Ok(found) if found.is_symlink() => Err(OverlapError::Symlink(StoreFolder::new(name, path))),
        _ => Err(check_failed(name, path)(source)),
    }
}

/// Canonicalize `nearest` (an existing ancestor of a not-yet-created store root) and collect
/// `(st_dev, st_ino)` for it and every ancestor up to the filesystem root.
#[cfg(unix)]
fn canonical_ancestor_identities(nearest: &Path) -> Result<HashSet<DirIdentity>, DirError> {
    fs::canonicalize(nearest)
        .map_err(|err| DirError::io("resolving ancestor", nearest, err))?
        .ancestors()
        .map(|anc| {
            fs::metadata(anc)
                .map(|meta| DirIdentity::from_metadata(&meta))
                .map_err(|err| DirError::io("inspecting ancestor", anc, err))
        })
        .collect()
}

#[cfg(unix)]
fn check_dir_pair_no_overlap(
    a_name: &StoreName,
    a_dir: &SafeDir,
    a_ancestors: &HashSet<DirIdentity>,
    b_name: &StoreName,
    b_dir: &SafeDir,
    b_ancestors: &[DirIdentity],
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

/// Stage 2 namespace overlap check (RFC 0008 Section 3.4): inspect `(st_dev, st_ino)` on each
/// opened local store root directory descriptor AND every ancestor up to filesystem root across
/// all configured local stores, rejecting identical or nested real directories even across
/// symlinks or bind mounts where observable.
#[cfg(unix)]
pub fn validate_local_store_dirfd_overlaps(
    stores: &[(StoreName, PathBuf)],
) -> Result<(), OverlapError> {
    if stores.len() < 2 {
        return Ok(());
    }

    let mut opened: Vec<(&StoreName, SafeDir, Vec<DirIdentity>)> = Vec::with_capacity(stores.len());
    stores.iter().try_for_each(|(name, path)| {
        let Some(dir) = open_dir_for_overlap(name, path)? else {
            return Ok(());
        };
        let ancestors = safe_dir_ancestor_identities(&dir).map_err(check_failed(name, path))?;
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

/// Pre-create Stage 2 namespace overlap check (RFC 0008 Section 3.4) before `keys init` creates
/// `target_root`: rejects symlinked `target_root`, runs [`validate_local_store_dirfd_overlaps`]
/// across all configured local stores, and when `target_root` does not yet exist verifies its
/// nearest existing ancestor does not resolve (even via intermediate symlinks) to or inside any
/// existing sibling local store.
#[cfg(unix)]
pub fn validate_pre_create_local_store_dirfd_overlaps(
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

    validate_local_store_dirfd_overlaps(all_local_roots)?;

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

/// Post-open Stage 2 namespace overlap check (RFC 0008 Section 3.4) against a pinned target
/// [`SafeDir`] descriptor before writing store artifacts during `keys init` or `--recover-existing`.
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
#[cfg(unix)]
pub fn validate_opened_local_store_dirfd_overlaps(
    target_store: &StoreName,
    target_dir: &SafeDir,
    sibling_roots: &[(StoreName, PathBuf)],
) -> Result<(), OverlapError> {
    let target_id = target_dir.identity();
    let target_ancestors = safe_dir_ancestor_identities(target_dir)
        .map_err(check_failed(target_store, target_dir.path()))?
        .into_iter()
        .collect();

    sibling_roots
        .iter()
        .try_for_each(|(other_name, other_path)| {
            if other_name == target_store {
                return Ok(());
            }
            match open_dir_for_overlap(other_name, other_path)? {
                Some(other_dir) => {
                    let other_ancestors = safe_dir_ancestor_identities(&other_dir)
                        .map_err(check_failed(other_name, other_path))?;
                    check_dir_pair_no_overlap(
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
