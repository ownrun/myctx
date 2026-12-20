#[cfg(unix)]
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read as _, Write as _};
#[cfg(unix)]
use std::os::fd::{AsFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};
#[cfg(unix)]
use std::sync::Arc;
use std::time::{Duration, SystemTime};

#[cfg(unix)]
use anyhow::{Context as _, Result, bail};
#[cfg(unix)]
use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, Stat, fchmod, fstat, linkat, mkdirat, openat,
    renameat, statat, unlinkat,
};
#[cfg(target_os = "linux")]
use rustix::fs::{RenameFlags, renameat_with};
#[cfg(unix)]
use rustix::io::Errno;

/// Year 9999-12-31T23:59:59Z expressed as seconds since `UNIX_EPOCH`.
///
/// Used as a fail-safe far-future sentinel when `BlobListEntry.modified_at` must carry a
/// `SystemTime` for a file whose kernel timestamp was invalid or overflowed, guaranteeing GC
/// skips deletion even when `grace_period == Duration::ZERO`.
const FAR_FUTURE_SENTINEL_SECS: u64 = 253_402_300_799;

/// Device + inode pair uniquely identifying an opened directory on POSIX filesystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DirIdentity {
    pub dev: u64,
    pub ino: u64,
}

#[cfg(unix)]
impl DirIdentity {
    #[allow(clippy::useless_conversion)]
    pub fn from_stat(st: &Stat) -> Self {
        Self {
            dev: u64::try_from(st.st_dev).unwrap_or(0),
            ino: u64::try_from(st.st_ino).unwrap_or(0),
        }
    }

    #[allow(clippy::useless_conversion)]
    pub fn from_metadata(meta: &fs::Metadata) -> Self {
        Self {
            dev: u64::try_from(meta.dev()).unwrap_or(0),
            ino: u64::try_from(meta.ino()).unwrap_or(0),
        }
    }
}

/// Method used by [`SafeDir::publish_no_replace`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishMethod {
    /// Published via `linkat`; caller must sync destination dir, unlink staging name, and sync staging dir.
    HardLink,
    /// Published via Linux `renameat_with(RenameFlags::NOREPLACE)`; staging name is already moved.
    RenameNoReplace,
}

/// Validate that `name` is strictly a single relative filename component (not empty, `.`, `..`,
/// and containing no `/` or `\0`).
pub fn validate_single_component(name: &str) -> io::Result<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("invalid single-component path name: {name:?}"),
        ));
    }
    Ok(())
}

/// Fail-safe far-future timestamp sentinel guaranteeing GC skips deletion even at zero grace.
pub fn invalid_timestamp_sentinel() -> SystemTime {
    SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_secs(FAR_FUTURE_SENTINEL_SECS))
        .unwrap_or_else(|| SystemTime::now() + Duration::from_secs(365 * 86_400))
}

pub fn checked_unix_timestamp(secs: i128, nanos: i128) -> Option<SystemTime> {
    if secs < 0 || !(0..1_000_000_000).contains(&nanos) {
        return None;
    }
    let secs_u64 = u64::try_from(secs).ok()?;
    let nanos_u32 = u32::try_from(nanos).ok()?;
    SystemTime::UNIX_EPOCH.checked_add(Duration::new(secs_u64, nanos_u32))
}

/// Convert `fstat` signed `st_mtime`/`st_ctime` seconds + nanoseconds with checked arithmetic,
/// returning `Some(max(mtime, ctime))` only when BOTH are valid (NEVER `UNIX_EPOCH` fallback).
#[cfg(unix)]
#[allow(clippy::useless_conversion)]
pub fn checked_stat_effective_timestamp(st: &Stat) -> Option<SystemTime> {
    let mtime = checked_unix_timestamp(i128::from(st.st_mtime), i128::from(st.st_mtime_nsec))?;
    let ctime = checked_unix_timestamp(i128::from(st.st_ctime), i128::from(st.st_ctime_nsec))?;
    Some(mtime.max(ctime))
}

/// Convert `std::fs::Metadata` timestamps with checked arithmetic (`max(mtime, ctime)` on Unix),
/// returning `None` if either timestamp is negative or overflows (NEVER `UNIX_EPOCH` fallback).
pub fn checked_metadata_effective_timestamp(meta: &fs::Metadata) -> Option<SystemTime> {
    #[cfg(unix)]
    {
        let mtime =
            checked_unix_timestamp(i128::from(meta.mtime()), i128::from(meta.mtime_nsec()))?;
        let ctime =
            checked_unix_timestamp(i128::from(meta.ctime()), i128::from(meta.ctime_nsec()))?;
        Some(mtime.max(ctime))
    }
    #[cfg(not(unix))]
    {
        meta.modified().ok()
    }
}

/// Return `true` when a macOS `fcntl_fullfsync` error indicates unsupported filesystem barrier
/// semantics and should fall back to `fsync` (`ENOTSUP` / `EOPNOTSUPP`; Darwin distinguishes
/// `ENOTSUP = 45` from `EOPNOTSUPP = 102`).
#[cfg(unix)]
#[allow(dead_code)]
pub fn should_fallback_fullfsync_to_fsync(err: Errno) -> bool {
    err == Errno::NOTSUP || err == Errno::OPNOTSUPP
}

/// Synchronize a file or directory descriptor durably to disk.
///
/// On macOS (`target_os = "macos"`), calls `fcntl_fullfsync` and falls back to `fsync` ONLY on
/// `ENOTSUP` or `EOPNOTSUPP`. On other Unix platforms, calls `fsync`.
#[cfg(unix)]
pub fn sync_fd<Fd: AsFd>(fd: Fd) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        match rustix::fs::fcntl_fullfsync(fd.as_fd()) {
            Ok(()) => Ok(()),
            Err(err) if should_fallback_fullfsync_to_fsync(err) => {
                rustix::fs::fsync(fd.as_fd()).map_err(io::Error::from)
            }
            Err(err) => Err(io::Error::from(err)),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        rustix::fs::fsync(fd.as_fd()).map_err(io::Error::from)
    }
}

/// Pinned POSIX directory descriptor enforcing single-component no-symlink operations.
#[cfg(unix)]
#[derive(Clone)]
pub struct SafeDir {
    fd: Arc<OwnedFd>,
    path: PathBuf,
    identity: DirIdentity,
}

#[cfg(unix)]
impl std::fmt::Debug for SafeDir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SafeDir")
            .field("path", &self.path)
            .field("identity", &self.identity)
            .finish()
    }
}

#[cfg(unix)]
impl SafeDir {
    /// Open an existing root directory with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`,
    /// verify via `fstat` that it is a directory (and mode `0700` when `require_mode_0700`),
    /// and pin its `(st_dev, st_ino)` identity.
    pub fn open_root(path: &Path, require_mode_0700: bool) -> Result<Self> {
        let fd = openat(
            CWD,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)
        .with_context(|| {
            format!(
                "failed opening directory {} with O_DIRECTORY|O_NOFOLLOW",
                path.display()
            )
        })?;
        Self::from_opened_dir_fd(fd, path.to_path_buf(), require_mode_0700)
    }

    fn from_opened_dir_fd(fd: OwnedFd, path: PathBuf, require_mode_0700: bool) -> Result<Self> {
        let st = fstat(&fd)
            .map_err(io::Error::from)
            .with_context(|| format!("failed fstat on directory {}", path.display()))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            bail!("path {} is not a directory", path.display());
        }
        let mode = st.st_mode & 0o777;
        if require_mode_0700 && mode != 0o700 {
            bail!(
                "directory {} has mode {:04o} (expected 0700)",
                path.display(),
                mode
            );
        }
        let identity = DirIdentity::from_stat(&st);
        Ok(Self {
            fd: Arc::new(fd),
            path,
            identity,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn identity(&self) -> DirIdentity {
        self.identity
    }

    /// Enforce mode `0700` on this pinned directory descriptor using `fstat` + `fchmod`.
    pub fn ensure_mode_0700(&self) -> Result<()> {
        let st = fstat(&*self.fd)
            .map_err(io::Error::from)
            .with_context(|| format!("failed fstat on directory {}", self.path.display()))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            bail!("path {} is not a directory", self.path.display());
        }
        if (st.st_mode & 0o777) != 0o700 {
            fchmod(&*self.fd, Mode::from_raw_mode(0o700))
                .map_err(io::Error::from)
                .with_context(|| {
                    format!(
                        "failed setting mode 0700 on directory {}",
                        self.path.display()
                    )
                })?;
        }
        Ok(())
    }

    /// Re-stat `self.path` without following symlinks and assert `(st_dev, st_ino)` still matches
    /// the pinned directory descriptor opened at startup (detects unmounted/replaced mounts).
    pub fn verify_mount_identity(&self) -> Result<()> {
        let st = statat(CWD, &self.path, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(io::Error::from)
            .with_context(|| {
                format!(
                    "local store root {} is no longer accessible",
                    self.path.display()
                )
            })?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            bail!(
                "local store root {} is no longer a regular directory",
                self.path.display()
            );
        }
        let current = DirIdentity::from_stat(&st);
        if current != self.identity {
            bail!(
                "local store root {} mount/inode changed (expected {:?}, observed {:?})",
                self.path.display(),
                self.identity,
                current
            );
        }
        Ok(())
    }

    /// Open a direct child directory using `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
    pub fn open_child_dir(&self, name: &str, require_mode_0700: bool) -> Result<Self> {
        self.open_child_dir_optional(name, require_mode_0700)?
            .ok_or_else(|| {
                io::Error::new(
                    ErrorKind::NotFound,
                    format!(
                        "child directory {} not found",
                        self.path.join(name).display()
                    ),
                )
            })
            .with_context(|| {
                format!(
                    "failed opening child directory {}",
                    self.path.join(name).display()
                )
            })
    }

    /// Open a direct child directory if it exists (`Ok(None)` on `ENOENT`).
    pub fn open_child_dir_optional(
        &self,
        name: &str,
        require_mode_0700: bool,
    ) -> Result<Option<Self>> {
        validate_single_component(name)?;
        let child_path = self.path.join(name);
        match openat(
            &*self.fd,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => Ok(Some(Self::from_opened_dir_fd(
                fd,
                child_path,
                require_mode_0700,
            )?)),
            Err(Errno::NOENT) => Ok(None),
            Err(err) => Err(io::Error::from(err)).with_context(|| {
                format!("failed opening child directory {}", child_path.display())
            }),
        }
    }

    /// Ensure direct child directory `name` exists with mode `0700` relative to `self.fd`.
    ///
    /// Executes the concurrent shard durability barrier by syncing `self.fd` EVEN when `mkdirat`
    /// returned `EEXIST` (another concurrent writer may have created the shard dir and not yet
    /// synced its parent).
    pub fn ensure_child_dir_0700(&self, name: &str) -> Result<Self> {
        validate_single_component(name)?;
        let child_path = self.path.join(name);
        match mkdirat(&*self.fd, name, Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(err) => {
                return Err(io::Error::from(err))
                    .with_context(|| format!("failed mkdirat {}", child_path.display()));
            }
        }
        // Concurrent shard durability barrier: always sync parent dir even on EEXIST.
        self.sync()
            .with_context(|| format!("failed syncing parent directory {}", self.path.display()))?;

        let dir = self.open_child_dir(name, false)?;
        dir.ensure_mode_0700()?;
        Ok(dir)
    }

    /// `statat(..., SYMLINK_NOFOLLOW)` for a direct child entry (`Ok(None)` on `ENOENT`).
    pub fn lstat_child(&self, name: &str) -> io::Result<Option<Stat>> {
        validate_single_component(name)?;
        match statat(&*self.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => Ok(Some(st)),
            Err(Errno::NOENT) => Ok(None),
            Err(err) => Err(io::Error::from(err)),
        }
    }

    /// Return `true` if a direct child entry (including a dangling symlink) exists.
    pub fn child_exists_lstat(&self, name: &str) -> io::Result<bool> {
        Ok(self.lstat_child(name)?.is_some())
    }

    /// Open a direct child regular file read-only with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`,
    /// rejecting symlinks (`ELOOP`) and non-regular files (FIFO/socket/device/dir) via `fstat`.
    ///
    /// Returns `Ok(None)` when the file does not exist (`ENOENT`).
    pub fn open_regular_file_readonly(&self, name: &str) -> io::Result<Option<(File, Stat)>> {
        validate_single_component(name)?;
        let fd = match openat(
            &*self.fd,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(err) => return Err(io::Error::from(err)),
        };
        let st = fstat(&fd).map_err(io::Error::from)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!("entry {:?} is not a regular file", self.path.join(name)),
            ));
        }
        Ok(Some((File::from(fd), st)))
    }

    /// Open a direct child regular file read-only (`O_NOFOLLOW | O_NONBLOCK`), enforce owner-only
    /// permissions (`mode & 0o077 == 0`) via `fstat`, and read at most `max_bytes` (`Ok(None)` on
    /// `ENOENT`).
    pub fn read_owner_only_regular_file_bounded(
        &self,
        name: &str,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>> {
        let Some((mut file, st)) = self
            .open_regular_file_readonly(name)
            .with_context(|| format!("failed opening {} in {}", name, self.path.display()))?
        else {
            return Ok(None);
        };
        if (st.st_mode & 0o077) != 0 {
            bail!(
                "file {} has overly permissive mode {:04o} (expected 0600 or 0400)",
                self.path.join(name).display(),
                st.st_mode & 0o777
            );
        }
        let mut bytes = Vec::new();
        (&mut file)
            .take((max_bytes as u64) + 1)
            .read_to_end(&mut bytes)
            .with_context(|| format!("failed reading {}", self.path.join(name).display()))?;
        if bytes.len() > max_bytes {
            bail!(
                "file {} exceeds maximum allowed size of {max_bytes} bytes",
                self.path.join(name).display()
            );
        }
        Ok(Some(bytes))
    }

    /// Atomically create a new exclusive regular file (`0600`) relative to `self.fd`.
    ///
    /// If post-creation `fchmod` fails, unlinks the newly created entry before returning the error
    /// so no partial file is leaked.
    pub fn create_exclusive_file_0600(&self, name: &str) -> io::Result<File> {
        self.create_exclusive_file_0600_with(name, |fd| {
            fchmod(fd, Mode::from_raw_mode(0o600)).map_err(io::Error::from)
        })
    }

    /// Atomically create a new exclusive regular file (`0600`) paired with a [`SafeEntryGuard`]
    /// constructed immediately after creation so dropping the returned tuple (including when a
    /// `spawn_blocking` `JoinHandle` is cancelled before being polled) cannot leak the file.
    pub fn create_exclusive_temp_file_0600(
        &self,
        name: impl Into<String>,
    ) -> io::Result<(File, SafeEntryGuard)> {
        let name = name.into();
        let file = self.create_exclusive_file_0600(&name)?;
        let guard = SafeEntryGuard::file(self.clone(), name);
        Ok((file, guard))
    }

    fn create_exclusive_file_0600_with<F>(&self, name: &str, post_create: F) -> io::Result<File>
    where
        F: FnOnce(&OwnedFd) -> io::Result<()>,
    {
        validate_single_component(name)?;
        let fd = openat(
            &*self.fd,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(io::Error::from)?;
        if let Err(err) = post_create(&fd) {
            drop(fd);
            let _ = unlinkat(&*self.fd, name, AtFlags::empty());
            return Err(err);
        }
        Ok(File::from(fd))
    }

    /// Open or create the permanent `.maintenance.lock` file (`0600`, no symlinks, regular file).
    pub fn open_or_create_lock_file_0600(&self, name: &str) -> io::Result<File> {
        validate_single_component(name)?;
        let fd = openat(
            &*self.fd,
            name,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(io::Error::from)?;
        let st = fstat(&fd).map_err(io::Error::from)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!("lock file {:?} is not a regular file", self.path.join(name)),
            ));
        }
        if (st.st_mode & 0o777) != 0o600 {
            fchmod(&fd, Mode::from_raw_mode(0o600)).map_err(io::Error::from)?;
        }
        Ok(File::from(fd))
    }

    /// Open an existing `.maintenance.lock` file without creating or mutating it.
    pub fn open_existing_lock_file(&self, name: &str, writable: bool) -> io::Result<File> {
        validate_single_component(name)?;
        let access = if writable {
            OFlags::RDWR
        } else {
            OFlags::RDONLY
        };
        let fd = openat(
            &*self.fd,
            name,
            access | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)?;
        let st = fstat(&fd).map_err(io::Error::from)?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!("lock file {:?} is not a regular file", self.path.join(name)),
            ));
        }
        if (st.st_mode & 0o077) != 0 {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "lock file {:?} has overly permissive mode {:04o}",
                    self.path.join(name),
                    st.st_mode & 0o777
                ),
            ));
        }
        Ok(File::from(fd))
    }

    /// Atomically publish `src_dir/src_name` to `dst_dir/dst_name` without replacing an existing
    /// file (RFC 0008 Section 5.3).
    ///
    /// Primary: `linkat`. On `EEXIST`, fails closed immediately (NEVER deduplicates or overwrites).
    /// On Linux ONLY, if `linkat` returns `EOPNOTSUPP` or `EPERM`, falls back to
    /// `renameat_with(..., RenameFlags::NOREPLACE)` -- NEVER plain `renameat`.
    pub fn publish_no_replace(
        src_dir: &Self,
        src_name: &str,
        dst_dir: &Self,
        dst_name: &str,
    ) -> io::Result<PublishMethod> {
        validate_single_component(src_name)?;
        validate_single_component(dst_name)?;
        match linkat(
            &*src_dir.fd,
            src_name,
            &*dst_dir.fd,
            dst_name,
            AtFlags::empty(),
        ) {
            Ok(()) => Ok(PublishMethod::HardLink),
            Err(Errno::EXIST) => Err(io::Error::new(
                ErrorKind::AlreadyExists,
                format!(
                    "refusing to overwrite existing immutable object {:?}",
                    dst_dir.path.join(dst_name)
                ),
            )),
            #[cfg(target_os = "linux")]
            Err(Errno::OPNOTSUPP | Errno::PERM) => {
                renameat_with(
                    &*src_dir.fd,
                    src_name,
                    &*dst_dir.fd,
                    dst_name,
                    RenameFlags::NOREPLACE,
                )
                .map_err(io::Error::from)?;
                Ok(PublishMethod::RenameNoReplace)
            }
            Err(err) => Err(io::Error::from(err)),
        }
    }

    /// Atomically replace `dst_dir/dst_name` with `src_dir/src_name` via `renameat`.
    ///
    /// Strictly intended for `keys rewrap` CAS envelope replacement under exclusive
    /// `.maintenance.lock` after verifying expected SHA-256. NEVER use for immutable blobs.
    pub fn replace_atomic(
        src_dir: &Self,
        src_name: &str,
        dst_dir: &Self,
        dst_name: &str,
    ) -> io::Result<()> {
        validate_single_component(src_name)?;
        validate_single_component(dst_name)?;
        renameat(&*src_dir.fd, src_name, &*dst_dir.fd, dst_name).map_err(io::Error::from)
    }

    /// Publish an already-synced staging file `src_dir/src_name` to `dst_dir/dst_name` without
    /// replacing an existing destination, sync `dst_dir`, unlink the staging name on `HardLink`
    /// (syncing `src_dir`), and disarm `guard` when provided.
    pub fn publish_no_replace_and_sync(
        src_dir: &Self,
        src_name: &str,
        dst_dir: &Self,
        dst_name: &str,
        guard: Option<&mut SafeEntryGuard>,
    ) -> Result<PublishMethod> {
        let method =
            Self::publish_no_replace(src_dir, src_name, dst_dir, dst_name).with_context(|| {
                format!(
                    "failed publishing {} -> {}",
                    src_dir.path.join(src_name).display(),
                    dst_dir.path.join(dst_name).display()
                )
            })?;
        dst_dir.sync().with_context(|| {
            format!("failed syncing destination dir {}", dst_dir.path.display())
        })?;
        match method {
            PublishMethod::HardLink => {
                src_dir.unlink_child(src_name).with_context(|| {
                    format!(
                        "published {} but failed unlinking staging file {}",
                        dst_dir.path.join(dst_name).display(),
                        src_dir.path.join(src_name).display()
                    )
                })?;
                if let Some(guard) = guard {
                    guard.disarm();
                }
                src_dir.sync().with_context(|| {
                    format!(
                        "failed syncing staging dir {} after unlinking temp",
                        src_dir.path.display()
                    )
                })?;
            }
            PublishMethod::RenameNoReplace => {
                if let Some(guard) = guard {
                    guard.disarm();
                }
            }
        }
        Ok(method)
    }

    /// Stage `payload` into an exclusive `0600` temp file `tmp_name`, flush + `sync_fd`, and
    /// durably publish to `final_name` in the same directory without overwriting an existing entry.
    pub fn write_and_publish_no_replace_0600(
        &self,
        tmp_name: &str,
        final_name: &str,
        payload: &[u8],
    ) -> Result<PublishMethod> {
        let (mut tmp_file, mut guard) = self
            .create_exclusive_temp_file_0600(tmp_name.to_string())
            .with_context(|| {
                format!(
                    "failed creating staging file {}",
                    self.path.join(tmp_name).display()
                )
            })?;
        tmp_file
            .write_all(payload)
            .with_context(|| format!("failed writing staging file {tmp_name}"))?;
        tmp_file
            .flush()
            .with_context(|| format!("failed flushing staging file {tmp_name}"))?;
        sync_fd(&tmp_file).with_context(|| format!("failed syncing staging file {tmp_name}"))?;
        drop(tmp_file);
        Self::publish_no_replace_and_sync(self, tmp_name, self, final_name, Some(&mut guard))
    }

    /// Stage `payload` into an exclusive `0600` temp file `tmp_name`, flush + `sync_fd`, and
    /// atomically replace `final_name` in the same directory via `renameat` + dir sync.
    ///
    /// Strictly for CAS envelope rewrapping under an exclusive lock; NEVER for immutable blobs.
    pub fn write_and_replace_atomic_0600(
        &self,
        tmp_name: &str,
        final_name: &str,
        payload: &[u8],
    ) -> Result<()> {
        let (mut tmp_file, mut guard) = self
            .create_exclusive_temp_file_0600(tmp_name.to_string())
            .with_context(|| {
                format!(
                    "failed creating staging file {}",
                    self.path.join(tmp_name).display()
                )
            })?;
        tmp_file
            .write_all(payload)
            .with_context(|| format!("failed writing staging file {tmp_name}"))?;
        tmp_file
            .flush()
            .with_context(|| format!("failed flushing staging file {tmp_name}"))?;
        sync_fd(&tmp_file).with_context(|| format!("failed syncing staging file {tmp_name}"))?;
        drop(tmp_file);
        Self::replace_atomic(self, tmp_name, self, final_name).with_context(|| {
            format!(
                "failed atomically replacing {}",
                self.path.join(final_name).display()
            )
        })?;
        guard.disarm();
        self.sync()
            .with_context(|| format!("failed syncing dir {}", self.path.display()))?;
        Ok(())
    }

    /// Unlink a direct child file (`Ok(false)` on `ENOENT`).
    pub fn unlink_child(&self, name: &str) -> io::Result<bool> {
        validate_single_component(name)?;
        match unlinkat(&*self.fd, name, AtFlags::empty()) {
            Ok(()) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(err) => Err(io::Error::from(err)),
        }
    }

    /// Remove an empty direct child directory (`Ok(false)` on `ENOENT`).
    pub fn rmdir_child(&self, name: &str) -> io::Result<bool> {
        validate_single_component(name)?;
        match unlinkat(&*self.fd, name, AtFlags::REMOVEDIR) {
            Ok(()) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(err) => Err(io::Error::from(err)),
        }
    }

    /// Enumerate direct child names using an independent descriptor opened via `openat(self.fd, ".")`
    /// and `rustix::fs::Dir::new`, skipping `.` and `..`.
    pub fn read_dir_names(&self) -> io::Result<Vec<String>> {
        let iter_fd = openat(
            &*self.fd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)?;
        let mut dir = Dir::new(iter_fd).map_err(io::Error::from)?;
        let mut names = Vec::new();
        while let Some(entry_res) = dir.read() {
            let entry = entry_res.map_err(io::Error::from)?;
            let Ok(name) = entry.file_name().to_str() else {
                continue;
            };
            if name == "." || name == ".." {
                continue;
            }
            names.push(name.to_string());
        }
        Ok(names)
    }

    /// Durably synchronize this directory descriptor.
    pub fn sync(&self) -> io::Result<()> {
        sync_fd(&*self.fd)
    }

    /// Walk `..` descriptors from `self` up to the filesystem root, returning every ancestor
    /// [`DirIdentity`] (excluding `self.identity` itself).
    fn ancestor_identities(&self) -> Result<Vec<DirIdentity>> {
        let mut ancestors = Vec::new();
        let mut seen = HashSet::new();
        seen.insert(self.identity);

        let mut cur_fd = openat(
            &*self.fd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)?;

        loop {
            let parent_fd = openat(
                &cur_fd,
                "..",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(io::Error::from)?;
            let st = fstat(&parent_fd).map_err(io::Error::from)?;
            let parent_id = DirIdentity::from_stat(&st);
            if !seen.insert(parent_id) {
                break;
            }
            ancestors.push(parent_id);
            cur_fd = parent_fd;
        }

        Ok(ancestors)
    }
}

/// RAII drop guard that removes a staged temporary file (`unlink_child`) or empty directory
/// (`rmdir_child`) via its pinned [`SafeDir`] on error, cancellation, or panic.
#[cfg(unix)]
pub struct SafeEntryGuard {
    dir: SafeDir,
    name: Option<String>,
    is_dir: bool,
}

#[cfg(unix)]
impl SafeEntryGuard {
    pub fn file(dir: SafeDir, name: String) -> Self {
        Self {
            dir,
            name: Some(name),
            is_dir: false,
        }
    }

    pub fn dir(dir: SafeDir, name: String) -> Self {
        Self {
            dir,
            name: Some(name),
            is_dir: true,
        }
    }

    pub fn disarm(&mut self) {
        self.name = None;
    }
}

#[cfg(unix)]
impl Drop for SafeEntryGuard {
    fn drop(&mut self) {
        if let Some(name) = self.name.take() {
            if self.is_dir {
                let _ = self.dir.rmdir_child(&name);
            } else {
                let _ = self.dir.unlink_child(&name);
            }
        }
    }
}

/// Outcome of [`open_or_create_root_dir_and_sync_parent`] prior to post-open validation and
/// `0700` permission enforcement.
#[cfg(unix)]
#[derive(Debug)]
pub struct OpenedOrCreatedRootDir {
    /// Pinned non-symlink directory descriptor for `<root>`.
    pub dir: SafeDir,
    /// `true` ONLY when this invocation's own leaf `mkdirat` call returned `Ok(())`
    /// (never `true` if the leaf already existed or raced with `EEXIST`).
    pub leaf_created: bool,
    created_leaf_parent: Option<(OwnedFd, OsString)>,
}

#[cfg(unix)]
impl OpenedOrCreatedRootDir {
    /// Remove the empty leaf directory ONLY if this invocation's own leaf `mkdirat` created it,
    /// using the pinned parent directory descriptor. Returns `Ok(false)` when `leaf_created` is
    /// `false` or the entry is already absent.
    pub fn remove_created_leaf(&mut self) -> io::Result<bool> {
        if !self.leaf_created {
            return Ok(false);
        }
        let Some((parent_fd, leaf_name)) = self.created_leaf_parent.take() else {
            return Ok(false);
        };
        match unlinkat(&parent_fd, leaf_name.as_os_str(), AtFlags::REMOVEDIR) {
            Ok(()) => {
                let _ = sync_fd(&parent_fd);
                Ok(true)
            }
            Err(Errno::NOENT) => Ok(false),
            Err(err) => Err(io::Error::from(err)),
        }
    }

    /// Enforce mode `0700` on `<root>` and durably sync `<root>` when this invocation created it.
    pub fn finalize_0700(self) -> Result<SafeDir> {
        self.dir.ensure_mode_0700()?;
        if self.leaf_created {
            self.dir.sync().with_context(|| {
                format!(
                    "failed syncing newly created local store root {}",
                    self.dir.path().display()
                )
            })?;
        }
        Ok(self.dir)
    }
}

/// Open an existing `<root>` directory or create `<root>` (with mode `0700`, creating missing
/// parent directories component-by-component if needed and durably syncing every affected parent
/// directory up to the first pre-existing ancestor), WITHOUT calling `fchmod` on `<root>`.
///
/// Callers that must validate the opened [`SafeDir`] against sibling stores before mutating
/// permissions should call this helper, run [`validate_opened_local_store_dirfd_overlaps`] (calling
/// [`OpenedOrCreatedRootDir::remove_created_leaf`] on failure), and only then enforce `0700` via
/// [`SafeDir::ensure_mode_0700`].
#[cfg(unix)]
pub fn open_or_create_root_dir_and_sync_parent(root: &Path) -> Result<OpenedOrCreatedRootDir> {
    open_or_create_root_dir_and_sync_parent_with(root, || Ok(()))
}

#[cfg(unix)]
pub fn open_or_create_root_dir_and_sync_parent_with<F>(
    root: &Path,
    before_leaf_mkdir: F,
) -> Result<OpenedOrCreatedRootDir>
where
    F: FnOnce() -> io::Result<()>,
{
    if !root.is_absolute() {
        bail!(
            "encrypted local store root must be an absolute path: {}",
            root.display()
        );
    }
    for comp in root.components() {
        if matches!(comp, Component::ParentDir | Component::CurDir) {
            bail!(
                "encrypted local store root must not contain '.' or '..' components: {}",
                root.display()
            );
        }
    }

    match openat(
        CWD,
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            let dir = SafeDir::from_opened_dir_fd(fd, root.to_path_buf(), false)?;
            return Ok(OpenedOrCreatedRootDir {
                dir,
                leaf_created: false,
                created_leaf_parent: None,
            });
        }
        Err(Errno::NOENT) => {}
        Err(Errno::LOOP | Errno::NOTDIR) => {
            bail!(
                "local store root {} exists but is not a regular directory",
                root.display()
            );
        }
        Err(err) => {
            return Err(io::Error::from(err))
                .with_context(|| format!("failed opening local store root {}", root.display()));
        }
    }

    // Walk upward to the first pre-existing ancestor and collect each missing component.
    let mut missing_components: Vec<OsString> = Vec::new();
    let mut ancestor: &Path = root;
    loop {
        match fs::symlink_metadata(ancestor) {
            Ok(_) => break,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let name = ancestor.file_name().ok_or_else(|| {
                    anyhow::anyhow!(
                        "failed determining directory component for {}",
                        ancestor.display()
                    )
                })?;
                missing_components.push(name.to_os_string());
                ancestor = ancestor.parent().ok_or_else(|| {
                    anyhow::anyhow!(
                        "failed determining parent directory for {}",
                        ancestor.display()
                    )
                })?;
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("failed lstat on ancestor {}", ancestor.display()));
            }
        }
    }
    missing_components.reverse();

    if missing_components.is_empty() {
        // Root appeared concurrently between the initial `openat` and `symlink_metadata`.
        let fd = openat(
            CWD,
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)
        .with_context(|| format!("failed opening local store root {}", root.display()))?;
        let dir = SafeDir::from_opened_dir_fd(fd, root.to_path_buf(), false)?;
        return Ok(OpenedOrCreatedRootDir {
            dir,
            leaf_created: false,
            created_leaf_parent: None,
        });
    }

    // Open the first pre-existing ancestor (propagating any error rather than skipping sync).
    let mut parent_fd = openat(
        CWD,
        ancestor,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)
    .with_context(|| {
        format!(
            "failed opening existing ancestor directory {} while creating {}",
            ancestor.display(),
            root.display()
        )
    })?;
    let mut cur_path = ancestor.to_path_buf();
    let mut before_leaf = Some(before_leaf_mkdir);
    let mut leaf_fd: Option<OwnedFd> = None;
    let mut leaf_created = false;
    let mut created_leaf_parent: Option<(OwnedFd, OsString)> = None;

    for (idx, comp) in missing_components.iter().enumerate() {
        let is_leaf = idx + 1 == missing_components.len();
        let next_path = cur_path.join(comp);
        if is_leaf && let Some(hook) = before_leaf.take() {
            hook().with_context(|| {
                format!("pre-leaf mkdir hook failed for {}", next_path.display())
            })?;
        }
        let mode = Mode::from_raw_mode(if is_leaf { 0o700 } else { 0o777 });
        let created_this = match mkdirat(&parent_fd, comp.as_os_str(), mode) {
            Ok(()) => true,
            Err(Errno::EXIST) => false,
            Err(err) => {
                return Err(io::Error::from(err)).with_context(|| {
                    format!(
                        "failed creating directory {} while initializing {}",
                        next_path.display(),
                        root.display()
                    )
                });
            }
        };
        // Durability barrier: sync the parent holding the component before descending.
        sync_fd(&parent_fd).with_context(|| {
            format!(
                "failed syncing parent directory {} after creating {}",
                cur_path.display(),
                next_path.display()
            )
        })?;
        let child_fd = openat(
            &parent_fd,
            comp.as_os_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)
        .with_context(|| {
            format!(
                "failed opening directory {} with O_DIRECTORY|O_NOFOLLOW",
                next_path.display()
            )
        })?;
        if is_leaf {
            leaf_fd = Some(child_fd);
            leaf_created = created_this;
            if created_this {
                created_leaf_parent = Some((parent_fd, comp.clone()));
            }
            break;
        }
        parent_fd = child_fd;
        cur_path = next_path;
    }

    let fd = leaf_fd.ok_or_else(|| {
        anyhow::anyhow!(
            "internal error: failed opening leaf directory for {}",
            root.display()
        )
    })?;
    let dir = SafeDir::from_opened_dir_fd(fd, root.to_path_buf(), false)?;
    Ok(OpenedOrCreatedRootDir {
        dir,
        leaf_created,
        created_leaf_parent,
    })
}

/// Create `<root>` with mode `0700` (creating missing parent directories component-by-component
/// if needed), durably sync every affected parent directory up to the first pre-existing ancestor
/// (propagating all `openat`/`sync_fd` errors), and open `<root>` as a pinned [`SafeDir`].
#[cfg(unix)]
pub fn create_root_dir_0700_and_sync_parent(root: &Path) -> Result<SafeDir> {
    open_or_create_root_dir_and_sync_parent(root)?.finalize_0700()
}

#[cfg(unix)]
pub fn safe_dir_ancestor_identities(dir: &SafeDir) -> Result<Vec<DirIdentity>> {
    dir.ancestor_identities()
}

#[cfg(all(test, unix))]
pub fn create_exclusive_file_0600_with_for_test<F>(
    dir: &SafeDir,
    name: &str,
    post_create: F,
) -> io::Result<File>
where
    F: FnOnce(&OwnedFd) -> io::Result<()>,
{
    dir.create_exclusive_file_0600_with(name, post_create)
}
