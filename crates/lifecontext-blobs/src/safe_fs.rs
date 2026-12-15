use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, File, TryLockError};
use std::io::{self, ErrorKind, Read as _, Write as _};
#[cfg(unix)]
use std::os::fd::{AsFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context as _, Result, bail};
pub use lifecontext_config::{
    check_local_cas_no_encrypted_artifacts, check_local_encrypted_no_cas_artifacts,
};
use lifecontext_types::blob::BlobError;
use lifecontext_types::validated::StoreName;
#[cfg(unix)]
use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, Stat, fchmod, fstat, linkat, mkdirat, openat,
    renameat, statat, unlinkat,
};
#[cfg(target_os = "linux")]
use rustix::fs::{RenameFlags, renameat_with};
#[cfg(unix)]
use rustix::io::Errno;

/// Permanent advisory lock file inside every `LocalEncrypted` root (NEVER unlinked or replaced).
pub const MAINTENANCE_LOCK_FILE: &str = ".maintenance.lock";

/// Default timeout when acquiring a shared or exclusive `.maintenance.lock`.
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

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

/// Lock acquisition mode for `.maintenance.lock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreLockMode {
    Shared,
    Exclusive,
}

/// Owns an independent file descriptor holding a shared or exclusive flock on `.maintenance.lock`.
///
/// Dropping this guard releases its reference to the descriptor; once all outstanding
/// [`StoreLockHandle`] clones (e.g., those held by in-flight `spawn_blocking` mutations) are also
/// dropped, the descriptor closes and the flock is released immediately.
#[derive(Debug)]
pub struct StoreLockGuard {
    file: Arc<File>,
    store_name: StoreName,
    mode: StoreLockMode,
}

/// Strong shared ownership handle keeping an active `.maintenance.lock` file descriptor open
/// (and therefore its advisory flock held) across detached `spawn_blocking` closures even if
/// the outer async future and [`StoreLockGuard`] are cancelled/dropped.
#[derive(Debug, Clone)]
pub struct StoreLockHandle {
    _file: Arc<File>,
    store_name: StoreName,
    mode: StoreLockMode,
}

impl StoreLockHandle {
    pub fn store_name(&self) -> &StoreName {
        &self.store_name
    }

    pub fn mode(&self) -> StoreLockMode {
        self.mode
    }
}

/// Weak reference to an active [`StoreLockGuard`] that does NOT extend lock lifetime while idle,
/// and can be upgraded into a strong [`StoreLockHandle`] right before entering a blocking
/// filesystem mutation (failing closed if the guard was already dropped).
#[derive(Debug, Clone)]
pub struct WeakStoreLock {
    file: Weak<File>,
    store_name: StoreName,
    mode: StoreLockMode,
}

impl WeakStoreLock {
    pub fn store_name(&self) -> &StoreName {
        &self.store_name
    }

    pub fn mode(&self) -> StoreLockMode {
        self.mode
    }

    pub fn upgrade(&self) -> Option<StoreLockHandle> {
        self.file.upgrade().map(|file| StoreLockHandle {
            _file: file,
            store_name: self.store_name.clone(),
            mode: self.mode,
        })
    }
}

impl StoreLockGuard {
    pub fn store_name(&self) -> &StoreName {
        &self.store_name
    }

    pub fn mode(&self) -> StoreLockMode {
        self.mode
    }

    /// Clone a strong [`StoreLockHandle`] to move into a `spawn_blocking` mutation closure.
    pub fn clone_handle(&self) -> StoreLockHandle {
        StoreLockHandle {
            _file: Arc::clone(&self.file),
            store_name: self.store_name.clone(),
            mode: self.mode,
        }
    }

    /// Downgrade to a [`WeakStoreLock`] that does not keep the lock alive when idle.
    pub fn downgrade(&self) -> WeakStoreLock {
        WeakStoreLock {
            file: Arc::downgrade(&self.file),
            store_name: self.store_name.clone(),
            mode: self.mode,
        }
    }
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

fn checked_unix_timestamp(secs: i128, nanos: i128) -> Option<SystemTime> {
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
fn should_fallback_fullfsync_to_fsync(err: Errno) -> bool {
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

/// Backwards-compatible alias for [`SafeEntryGuard`].
#[cfg(unix)]
pub type SafeTempFileGuard = SafeEntryGuard;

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
fn open_or_create_root_dir_and_sync_parent_with<F>(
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

/// Acquire a shared or exclusive flock on `<root>/.maintenance.lock` via bounded async retry
/// over `std::fs::File::try_lock_shared()` / `try_lock()`, opening a fresh independent file
/// descriptor per acquisition. Never calls blocking `File::lock()` inside `spawn_blocking`.
#[cfg(unix)]
pub async fn acquire_store_lock(
    root: &SafeDir,
    store_name: &StoreName,
    mode: StoreLockMode,
    timeout: Duration,
    create_if_missing: bool,
) -> Result<StoreLockGuard, BlobError> {
    let file = if create_if_missing {
        root.open_or_create_lock_file_0600(MAINTENANCE_LOCK_FILE)
    } else {
        root.open_existing_lock_file(MAINTENANCE_LOCK_FILE, mode == StoreLockMode::Exclusive)
    }
    .map_err(|e| {
        BlobError::Internal(anyhow::anyhow!(
            "failed opening {MAINTENANCE_LOCK_FILE} for store {store_name:?}: {e}"
        ))
    })?;

    let started = Instant::now();
    let mut backoff = Duration::from_millis(5);
    let max_backoff = Duration::from_millis(50);

    loop {
        let attempt = match mode {
            StoreLockMode::Shared => file.try_lock_shared(),
            StoreLockMode::Exclusive => file.try_lock(),
        };
        match attempt {
            Ok(()) => {
                return Ok(StoreLockGuard {
                    file: Arc::new(file),
                    store_name: store_name.clone(),
                    mode,
                });
            }
            Err(TryLockError::WouldBlock) => {
                if started.elapsed() >= timeout {
                    let kind = match mode {
                        StoreLockMode::Shared => "shared write",
                        StoreLockMode::Exclusive => "exclusive maintenance",
                    };
                    return Err(BlobError::Internal(anyhow::anyhow!(
                        "timed out after {}ms acquiring {kind} lock on {} for store {:?}",
                        timeout.as_millis(),
                        MAINTENANCE_LOCK_FILE,
                        store_name
                    )));
                }
                let remaining = timeout.saturating_sub(started.elapsed());
                tokio::time::sleep(backoff.min(remaining)).await;
                backoff = (backoff * 2).min(max_backoff);
            }
            Err(TryLockError::Error(err)) => {
                return Err(BlobError::Internal(anyhow::anyhow!(
                    "flock failed on {MAINTENANCE_LOCK_FILE} for store {store_name:?}: {err}"
                )));
            }
        }
    }
}

/// Synchronously acquire a non-blocking shared flock on `<root>/.maintenance.lock`, failing
/// closed immediately if an exclusive maintenance lock is held.
///
/// Intended for blocking publication closures so that even if an outer async future (and its
/// caller-held [`StoreLockGuard`]) is cancelled mid-publish, this independent shared-lock fd
/// remains held until the blocking filesystem mutation completes.
#[cfg(unix)]
pub fn try_acquire_shared_store_lock_sync(
    root: &SafeDir,
    store_name: &StoreName,
) -> Result<StoreLockGuard, BlobError> {
    let file = root
        .open_existing_lock_file(MAINTENANCE_LOCK_FILE, false)
        .map_err(|e| {
            BlobError::Internal(anyhow::anyhow!(
                "failed opening {MAINTENANCE_LOCK_FILE} for store {store_name:?}: {e}"
            ))
        })?;
    match file.try_lock_shared() {
        Ok(()) => Ok(StoreLockGuard {
            file: Arc::new(file),
            store_name: store_name.clone(),
            mode: StoreLockMode::Shared,
        }),
        Err(TryLockError::WouldBlock) => Err(BlobError::Internal(anyhow::anyhow!(
            "refusing to publish to store {store_name:?} while exclusive maintenance lock on {MAINTENANCE_LOCK_FILE} is held"
        ))),
        Err(TryLockError::Error(err)) => Err(BlobError::Internal(anyhow::anyhow!(
            "flock failed on {MAINTENANCE_LOCK_FILE} for store {store_name:?}: {err}"
        ))),
    }
}

/// Return the nearest existing ancestor of `path` (starting from `path.parent()`), using
/// `symlink_metadata` so dangling symlinks are detected rather than skipped.
#[cfg(unix)]
fn nearest_existing_ancestor(path: &Path) -> Result<Option<&Path>> {
    for anc in path.ancestors().skip(1) {
        match fs::symlink_metadata(anc) {
            Ok(_) => return Ok(Some(anc)),
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "failed inspecting ancestor {} of {}",
                        anc.display(),
                        path.display()
                    )
                });
            }
        }
    }
    Ok(None)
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
    for anc in canon.ancestors() {
        let meta = fs::metadata(anc).with_context(|| {
            format!(
                "{stage} failed statting ancestor {} of local store {store_name:?} at {}",
                anc.display(),
                store_path.display()
            )
        })?;
        ids.insert(DirIdentity::from_metadata(&meta));
    }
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
        bail!(
            "local stores {:?} ({}) and {:?} ({}) resolve to the same physical directory {:?}",
            b_name,
            b_dir.path().display(),
            a_name,
            a_dir.path().display(),
            a_id
        );
    }
    if a_ancestors.contains(&b_id) {
        bail!(
            "local store {:?} ({}) is nested inside local store {:?} ({})",
            a_name,
            a_dir.path().display(),
            b_name,
            b_dir.path().display()
        );
    }
    if b_ancestors.contains(&a_id) {
        bail!(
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
    for (name, path) in stores {
        let Some(dir) = open_dir_for_overlap(name, path, "Stage 2 overlap check")? else {
            continue;
        };
        let ancestors = dir.ancestor_identities().with_context(|| {
            format!(
                "Stage 2 overlap check failed walking ancestors for local store {:?} at {}",
                name,
                path.display()
            )
        })?;
        opened.push((name, dir, ancestors));
    }

    let mut root_ids: HashMap<DirIdentity, (&StoreName, &Path)> = HashMap::new();
    for (name, dir, _) in &opened {
        if let Some((other_name, other_path)) = root_ids.insert(dir.identity(), (*name, dir.path()))
        {
            bail!(
                "local stores {:?} ({}) and {:?} ({}) resolve to the same physical directory {:?}",
                other_name,
                other_path.display(),
                name,
                dir.path().display(),
                dir.identity()
            );
        }
    }

    for (name, dir, ancestors) in &opened {
        for anc in ancestors {
            if let Some((parent_name, parent_path)) = root_ids.get(anc) {
                bail!(
                    "local store {:?} ({}) is nested inside local store {:?} ({})",
                    name,
                    dir.path().display(),
                    parent_name,
                    parent_path.display()
                );
            }
        }
    }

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
        bail!(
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
        for (other_name, other_path) in all_local_roots {
            if other_name == target_store {
                continue;
            }
            let Some(other_dir) =
                open_dir_for_overlap(other_name, other_path, "Stage 2 pre-create overlap check")?
            else {
                continue;
            };
            if nearest_ids.contains(&other_dir.identity()) {
                bail!(
                    "refusing to initialize local encrypted store {target_store:?} at {}: \
                     existing ancestor {} resolves inside configured local store {other_name:?} at {}",
                    target_root.display(),
                    nearest.display(),
                    other_path.display()
                );
            }
        }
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
    let target_ancestors: HashSet<DirIdentity> = target_dir
        .ancestor_identities()
        .with_context(|| {
            format!(
                "Stage 2 post-open overlap check failed walking ancestors for local store {:?} at {}",
                target_store,
                target_dir.path().display()
            )
        })?
        .into_iter()
        .collect();

    for (other_name, other_path) in sibling_roots {
        if other_name == target_store {
            continue;
        }
        match open_dir_for_overlap(other_name, other_path, "Stage 2 post-open overlap check")? {
            Some(other_dir) => {
                let other_ancestors = other_dir.ancestor_identities().with_context(|| {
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
                        bail!(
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
    }

    Ok(())
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use std::os::unix::fs::symlink;

    use uuid::Uuid;

    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("lifecontext-safefs-{label}-{}", Uuid::now_v7()))
    }

    #[test]
    fn single_component_validation_rejects_traversal_and_separators() {
        assert!(validate_single_component("gen-1.age").is_ok());
        assert!(validate_single_component(".lifecontext-store").is_ok());
        assert!(validate_single_component("").is_err());
        assert!(validate_single_component(".").is_err());
        assert!(validate_single_component("..").is_err());
        assert!(validate_single_component("a/b").is_err());
        assert!(validate_single_component("../x").is_err());
        assert!(validate_single_component("a\0b").is_err());
    }

    #[test]
    fn safe_dir_rejects_symlinks_and_enforces_no_replace() -> Result<()> {
        let root = temp_dir("symlinks");
        let safe = create_root_dir_0700_and_sync_parent(&root)?;

        // Symlink as child file rejected on read
        let outside = temp_dir("outside-target");
        fs::write(&outside, b"secret")?;
        symlink(&outside, root.join("link.bin"))?;
        assert!(safe.open_regular_file_readonly("link.bin").is_err());

        // Symlink as root rejected
        let root_link = temp_dir("root-link");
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

        let _ = fs::remove_file(&root_link);
        let _ = fs::remove_file(&outside);
        let _ = fs::remove_dir_all(&root);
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
            (name_b.clone(), dir_b.clone()),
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
                (name_b.clone(), dir_nested.clone()),
            ])
            .is_err()
        );

        // Symlink pointing to store_a fails (open_root rejects root symlink)
        let alias = base.join("alias");
        symlink(&dir_a, &alias)?;
        assert!(
            validate_local_store_dirfd_overlaps(&[
                (name_a.clone(), dir_a.clone()),
                (name_b.clone(), alias.clone()),
            ])
            .is_err()
        );

        // Symlink ancestor aliasing nested path fails
        let parent_alias = base.join("parent_alias");
        symlink(&dir_a, &parent_alias)?;
        assert!(
            validate_local_store_dirfd_overlaps(&[
                (name_a, dir_a),
                (name_b, parent_alias.join("sub")),
            ])
            .is_err()
        );

        let _ = fs::remove_dir_all(&base);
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
                &[(sib_name.clone(), dir_inside_target.clone())],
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
                &[(sib_name.clone(), dangling.clone())],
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

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[tokio::test]
    async fn maintenance_lock_shared_allows_concurrency_and_blocks_exclusive() -> Result<()> {
        let root = temp_dir("locks");
        let safe = create_root_dir_0700_and_sync_parent(&root)?;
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

        let _ = fs::remove_dir_all(&root);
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
        let safe = create_root_dir_0700_and_sync_parent(&root)?;

        let err = safe
            .create_exclusive_file_0600_with("aborted.part", |_| {
                Err(io::Error::other("injected post-create fchmod failure"))
            })
            .err()
            .context("injected failure must propagate")?;
        assert_eq!(err.kind(), ErrorKind::Other);
        assert!(
            !root.join("aborted.part").exists(),
            "aborted exclusive create must unlink newly created file"
        );

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[tokio::test]
    async fn create_exclusive_temp_file_0600_cleans_up_when_spawn_blocking_cancelled() -> Result<()>
    {
        let root = temp_dir("create-cancel");
        let safe = create_root_dir_0700_and_sync_parent(&root)?;
        let tmp = safe.ensure_child_dir_0700(".tmp")?;

        let (created_tx, created_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        let tmp_clone = tmp.clone();
        let handle = tokio::task::spawn_blocking(move || {
            let pair = tmp_clone.create_exclusive_temp_file_0600("cancelled.part");
            let _ = created_tx.send(());
            let _ = release_rx.recv();
            // Dropping `JoinHandle` drops `pair` inside the runtime once this closure returns.
            struct NotifyDone(Option<tokio::sync::oneshot::Sender<()>>);
            impl Drop for NotifyDone {
                fn drop(&mut self) {
                    if let Some(tx) = self.0.take() {
                        let _ = tx.send(());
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
        let _ = release_tx.send(());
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

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn create_root_dir_creates_multi_level_ancestors_and_propagates_parent_open_error() -> Result<()>
    {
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
        if fs::metadata(&base)?.uid() != 0 {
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

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn open_or_create_root_dir_tracks_eexist_without_chmod_or_removal() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let base = temp_dir("eexist-race");
        fs::create_dir_all(&base)?;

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

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[tokio::test]
    async fn lock_handle_retains_exclusive_flock_across_outer_guard_drop() -> Result<()> {
        let root = temp_dir("lock-handle");
        let safe = create_root_dir_0700_and_sync_parent(&root)?;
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
            let _ = entered_tx.send(());
            let _ = release_rx.recv();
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

        let _ = release_tx.send(());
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

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn pre_create_overlap_rejects_symlink_target_and_symlinked_ancestor_inside_sibling()
    -> Result<()> {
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
}
