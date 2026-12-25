#[cfg(unix)]
use std::collections::{HashMap, HashSet};
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io::ErrorKind;
#[cfg(unix)]
use std::path::{Path, PathBuf};

#[cfg(unix)]
use anyhow::{Context as _, Result};
#[cfg(unix)]
use myctx_types::validated::StoreName;

#[cfg(unix)]
use super::dir::{DirIdentity, SafeDir, safe_dir_ancestor_identities};

/// Return the nearest existing ancestor of `path` (starting from `path.parent()`), using
/// `symlink_metadata` so dangling symlinks are detected rather than skipped.
#[cfg(unix)]
fn nearest_existing_ancestor(path: &Path) -> Result<Option<&Path>> {
    path.ancestors()
        .skip(1)
        .find_map(|anc| match fs::symlink_metadata(anc) {
            Ok(_) => Some(Ok(anc)),
            Err(err) if err.kind() == ErrorKind::NotFound => None,
            Err(err) => Some(Err(err).with_context(|| {
                format!(
                    "failed inspecting ancestor {} of {}",
                    anc.display(),
                    path.display()
                )
            })),
        })
        .transpose()
}

/// Open an existing local store root for Stage 2 overlap inspection (`Ok(None)` strictly on
/// `lstat ENOENT`; fails closed on symlinks, dangling symlinks, non-directories, or I/O errors).
#[cfg(unix)]
fn open_dir_for_overlap(name: &StoreName, path: &Path, stage: &str) -> Result<Option<SafeDir>> {
    match SafeDir::open_root(path, false) {
        Ok(dir) => Ok(Some(dir)),
        Err(_) if fs::symlink_metadata(path).is_err_and(|e| e.kind() == ErrorKind::NotFound) => {
            Ok(None)
        }
        Err(err) => Err(err).with_context(|| {
            format!(
                "{stage} failed opening local store {name:?} at {}",
                path.display()
            )
        }),
    }
}

/// Canonicalize `nearest` (an existing ancestor of a not-yet-created store root) and collect
/// `(st_dev, st_ino)` for it and every ancestor up to the filesystem root.
#[cfg(unix)]
fn canonical_ancestor_identities(
    nearest: &Path,
    store_name: &StoreName,
    store_path: &Path,
    stage: &str,
) -> Result<HashSet<DirIdentity>> {
    let canon = fs::canonicalize(nearest).with_context(|| {
        format!(
            "{stage} failed canonicalizing ancestor {} of local store {store_name:?} at {}",
            nearest.display(),
            store_path.display()
        )
    })?;
    let mut ids = HashSet::new();
    canon.ancestors().into_iter().try_for_each(|anc| {
        let meta = fs::metadata(anc).with_context(|| {
            format!(
                "{stage} failed statting ancestor {} of local store {store_name:?} at {}",
                anc.display(),
                store_path.display()
            )
        })?;
        ids.insert(DirIdentity::from_metadata(&meta));
        anyhow::Ok(())
    })?;
    Ok(ids)
}

#[cfg(unix)]
fn check_dir_pair_no_overlap(
    a_name: &StoreName,
    a_dir: &SafeDir,
    a_ancestors: &HashSet<DirIdentity>,
    b_name: &StoreName,
    b_dir: &SafeDir,
    b_ancestors: &[DirIdentity],
) -> Result<()> {
    let a_id = a_dir.identity();
    let b_id = b_dir.identity();
    if b_id == a_id {
        anyhow::bail!(
            "local stores {:?} ({}) and {:?} ({}) resolve to the same physical directory {:?}",
            b_name,
            b_dir.path().display(),
            a_name,
            a_dir.path().display(),
            a_id
        );
    }
    if a_ancestors.contains(&b_id) {
        anyhow::bail!(
            "local store {:?} ({}) is nested inside local store {:?} ({})",
            a_name,
            a_dir.path().display(),
            b_name,
            b_dir.path().display()
        );
    }
    if b_ancestors.contains(&a_id) {
        anyhow::bail!(
            "local store {:?} ({}) is nested inside local store {:?} ({})",
            b_name,
            b_dir.path().display(),
            a_name,
            a_dir.path().display()
        );
    }
    Ok(())
}

/// Stage 2 namespace overlap check (RFC 0008 Section 3.4): inspect `(st_dev, st_ino)` on each
/// opened local store root directory descriptor AND every ancestor up to filesystem root across
/// all configured local stores, rejecting identical or nested real directories even across
/// symlinks or bind mounts where observable.
#[cfg(unix)]
pub fn validate_local_store_dirfd_overlaps(stores: &[(StoreName, PathBuf)]) -> Result<()> {
    if stores.len() < 2 {
        return Ok(());
    }

    let mut opened: Vec<(&StoreName, SafeDir, Vec<DirIdentity>)> = Vec::with_capacity(stores.len());
    stores.iter().try_for_each(|(name, path)| {
        let Some(dir) = open_dir_for_overlap(name, path, "Stage 2 overlap check")? else {
            return anyhow::Ok(());
        };
        let ancestors = safe_dir_ancestor_identities(&dir).with_context(|| {
            format!(
                "Stage 2 overlap check failed walking ancestors for local store {:?} at {}",
                name,
                path.display()
            )
        })?;
        opened.push((name, dir, ancestors));
        anyhow::Ok(())
    })?;

    let mut root_ids: HashMap<DirIdentity, (&StoreName, &Path)> = HashMap::new();
    opened.iter().try_for_each(|(name, dir, _)| {
        if let Some((other_name, other_path)) = root_ids.insert(dir.identity(), (*name, dir.path()))
        {
            anyhow::bail!(
                "local stores {:?} ({}) and {:?} ({}) resolve to the same physical directory {:?}",
                other_name,
                other_path.display(),
                name,
                dir.path().display(),
                dir.identity()
            );
        }
        anyhow::Ok(())
    })?;

    opened.iter().try_for_each(|(name, dir, ancestors)| {
        ancestors.iter().try_for_each(|anc| {
            if let Some((parent_name, parent_path)) = root_ids.get(anc) {
                anyhow::bail!(
                    "local store {:?} ({}) is nested inside local store {:?} ({})",
                    name,
                    dir.path().display(),
                    parent_name,
                    parent_path.display()
                );
            }
            anyhow::Ok(())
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
) -> Result<()> {
    if let Ok(lmeta) = fs::symlink_metadata(target_root)
        && lmeta.file_type().is_symlink()
    {
        anyhow::bail!(
            "local encrypted store {target_store:?} root {} must not be a symlink",
            target_root.display()
        );
    }

    validate_local_store_dirfd_overlaps(all_local_roots).with_context(|| {
        format!(
            "refusing to initialize local encrypted store {target_store:?}: overlapping local store roots detected"
        )
    })?;

    if fs::symlink_metadata(target_root).is_err_and(|e| e.kind() == ErrorKind::NotFound)
        && let Some(nearest) = nearest_existing_ancestor(target_root)?
    {
        let nearest_ids = canonical_ancestor_identities(
            nearest,
            target_store,
            target_root,
            "Stage 2 pre-create overlap check",
        )?;
        all_local_roots.iter().try_for_each(|(other_name, other_path)| {
            if other_name == target_store {
                return anyhow::Ok(());
            }
            let Some(other_dir) =
                open_dir_for_overlap(other_name, other_path, "Stage 2 pre-create overlap check")?
            else {
                return anyhow::Ok(());
            };
            if nearest_ids.contains(&other_dir.identity()) {
                anyhow::bail!(
                    "refusing to initialize local encrypted store {target_store:?} at {}: \
                     existing ancestor {} resolves inside configured local store {other_name:?} at {}",
                    target_root.display(),
                    nearest.display(),
                    other_path.display()
                );
            }
            anyhow::Ok(())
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
) -> Result<()> {
    let target_id = target_dir.identity();
    let target_ancestors = safe_dir_ancestor_identities(target_dir)
        .with_context(|| {
            format!(
                "Stage 2 post-open overlap check failed walking ancestors for local store {:?} at {}",
                target_store,
                target_dir.path().display()
            )
        })?
        .into_iter()
        .collect();

    sibling_roots.iter().try_for_each(|(other_name, other_path)| {
        if other_name == target_store {
            return anyhow::Ok(());
        }
        match open_dir_for_overlap(other_name, other_path, "Stage 2 post-open overlap check")? {
            Some(other_dir) => {
                let other_ancestors = safe_dir_ancestor_identities(&other_dir).with_context(|| {
                    format!(
                        "Stage 2 post-open overlap check failed walking ancestors for sibling local store {:?} at {}",
                        other_name,
                        other_path.display()
                    )
                })?;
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
                if let Some(nearest) = nearest_existing_ancestor(other_path)? {
                    let anc_ids = canonical_ancestor_identities(
                        nearest,
                        other_name,
                        other_path,
                        "Stage 2 post-open overlap check",
                    )?;
                    if anc_ids.contains(&target_id) {
                        anyhow::bail!(
                            "configured sibling local store {:?} ({}) has existing ancestor {} resolving to or inside local store {:?} ({})",
                            other_name,
                            other_path.display(),
                            nearest.display(),
                            target_store,
                            target_dir.path().display()
                        );
                    }
                }
            }
        }
        anyhow::Ok(())
    })?;

    Ok(())
}
