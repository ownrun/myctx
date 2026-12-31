use std::fs::File;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use anyhow::{Context as _, Result};
use myctx_pinned_dir::{
    DirError, PinnedDir, PublishMethod, RemoveOnDrop, create_root_dir_0700_and_sync_parent, sync_fd,
};
use rustix::io::Errno;
use serde::Serialize;
use uuid::Uuid;

use crate::local_folder::layout::{refuse_encrypted_store, refuse_plaintext_store};

/// Individual probe outcome returned by [`qualify_local_store`].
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

/// Aggregate report returned by [`qualify_local_store`] (`myctx local-qualify`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalQualifyReport {
    pub passed: bool,
    pub checks: Vec<LocalQualifyCheck>,
}

/// Some disks give a new file other rights than it asked for. A store does not open if others can read its keys.
fn check_only_owner_can_read(new_file: &File) -> Result<()> {
    let mode = new_file.metadata()?.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        anyhow::bail!(
            "a new file has mode {mode:04o} and not 0600, so others can read it. Mount the disk with other options, or use another one"
        );
    }
    Ok(())
}

fn probe_publish_between(
    src_dir: &PinnedDir,
    dst_dir: &PinnedDir,
    label: &str,
) -> LocalQualifyCheck {
    let probe_id = Uuid::now_v7();
    let res = (|| -> Result<String> {
        let s1 = format!(".qualify-src1-{probe_id}");
        let s2 = format!(".qualify-src2-{probe_id}");
        let dst = format!(".qualify-dst-{probe_id}");

        let (mut f1, mut g_s1) = src_dir.create_exclusive_temp_file_0600(s1.clone())?;
        check_only_owner_can_read(&f1)?;
        f1.write_all(b"immutable-1")?;
        sync_fd(&f1)?;
        drop(f1);

        // Arm destination cleanup guard BEFORE publish so any post-publish dir-sync or
        // source-unlink failure inside `publish_no_replace_and_sync` still removes `dst`.
        let mut g_dst = RemoveOnDrop::file(dst_dir.clone(), dst.clone());
        let method = match PinnedDir::publish_no_replace_and_sync(
            src_dir,
            &s1,
            dst_dir,
            &dst,
            Some(&mut g_s1),
        ) {
            Ok(m) => m,
            Err(DirError::Publish { source, .. })
                if source.raw_os_error() == Some(Errno::XDEV.raw_os_error()) =>
            {
                g_dst.disarm();
                anyhow::bail!(
                    "cross-device link (EXDEV) publishing from {} into {}: staging and \
                     destination directories must reside on the same filesystem mount",
                    src_dir.path().display(),
                    dst_dir.path().display()
                );
            }
            Err(err) => {
                if matches!(err, DirError::Exists(_)) {
                    g_dst.disarm();
                }
                return Err(err.into());
            }
        };

        let (mut f2, mut g_s2) = src_dir.create_exclusive_temp_file_0600(s2.clone())?;
        f2.write_all(b"immutable-2")?;
        sync_fd(&f2)?;
        drop(f2);

        let collision = PinnedDir::publish_no_replace(src_dir, &s2, dst_dir, &dst);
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
            Err(DirError::Exists(_)) => Ok(format!(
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
    src_dir: &PinnedDir,
    blobs_parent: &PinnedDir,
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
    let mut shard_guard = RemoveOnDrop::dir(blobs_parent.clone(), shard_name.clone());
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

/// Explicitly run POSIX filesystem qualification probes for `myctx local-qualify`.
///
/// Works pre-init and post-init without requiring PostgreSQL, OAuth, or `age` identities,
/// while honoring pre-mutation downgrade guards and cleaning up all probe artifacts.
pub fn qualify_local_store(root: &Path, is_encrypted: bool) -> Result<LocalQualifyReport> {
    if is_encrypted {
        refuse_plaintext_store(root)?;
    } else {
        refuse_encrypted_store(root)?;
    }

    let mut checks = Vec::new();
    let root_existed = std::fs::symlink_metadata(root).is_ok();
    let probe_id = Uuid::now_v7();

    // 1. Root 0700 dir creation/permissions
    let pinned_root = match if root_existed {
        PinnedDir::open_root(root, true)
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
            checks.push(LocalQualifyCheck::from_result(
                "root_dir_0700",
                Err(err.into()),
            ));
            return Ok(LocalQualifyReport {
                passed: false,
                checks,
            });
        }
    };

    let probe_dir_name = format!(".qualify-probe-{probe_id}");
    let probe_dir = pinned_root.ensure_child_dir_0700(&probe_dir_name)?;
    let mut probe_dir_guard = RemoveOnDrop::dir(pinned_root.clone(), probe_dir_name.clone());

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
        let mut g_link = RemoveOnDrop::file(probe_dir.clone(), link_name.to_string());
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

    // 3. Atomic no-replace publish (`linkat` + `EEXIST` rejection) + `sync_fd`
    if is_encrypted {
        // For initialized encrypted stores, probe staging-to-blobs publication from actual `.tmp/`
        // into a temporary probe shard beneath actual `blobs/` so cross-mount `EXDEV` is caught!
        let blobs_target = pinned_root.open_child_dir_optional("blobs", false)?;
        let tmp_target = pinned_root.open_child_dir_optional(".tmp", false)?;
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
        if let Some(keys_target) = pinned_root.open_child_dir_optional("keys", false)? {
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
    let cleanup_res = pinned_root
        .rmdir_child(&probe_dir_name)
        .with_context(|| {
            format!(
                "failed removing qualification probe directory {}",
                pinned_root.path().join(&probe_dir_name).display()
            )
        })
        .and_then(|_| {
            probe_dir_guard.disarm();
            pinned_root.sync().with_context(|| {
                format!(
                    "failed syncing root {} after removing qualification probe directory",
                    pinned_root.path().display()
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
        tracing::warn!(path = %root.display(), error = %err, "failed to clean up temporary path");
    }

    let passed = checks.iter().all(|c| c.passed);
    Ok(LocalQualifyReport { passed, checks })
}

#[cfg(test)]
mod tests {
    use std::fs::Permissions;

    use myctx_test_basics::TestTempDir;
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case(0o600, true)]
    #[case(0o400, true)]
    #[case(0o640, false)]
    #[case(0o604, false)]
    #[case(0o755, false)]
    fn a_new_file_that_others_can_read_is_refused(
        #[case] mode: u32,
        #[case] private: bool,
    ) -> Result<()> {
        let dir = TestTempDir::new("qualify-mode")?;
        let file = File::create(dir.join("probe"))?;
        file.set_permissions(Permissions::from_mode(mode))?;
        let checked = check_only_owner_can_read(&file);
        assert_eq!(checked.is_ok(), private, "{checked:?}");
        Ok(())
    }
}
