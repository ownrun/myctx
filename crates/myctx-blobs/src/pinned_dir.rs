use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read as _, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, Stat, fchmod, fstat, linkat, mkdirat, openat,
    renameat, statat, unlinkat,
};
#[cfg(target_os = "linux")]
use rustix::fs::{RenameFlags, renameat_with};
use rustix::io::Errno;

/// Year 9999-12-31T23:59:59Z expressed as seconds since `UNIX_EPOCH`.
///
/// Used as a fail-safe far-future sentinel when `BlobListEntry.modified_at` must carry a
/// `SystemTime` for a file whose kernel timestamp was invalid or overflowed, guaranteeing GC
/// skips deletion even when `grace_period == Duration::ZERO`.
const FAR_FUTURE_SENTINEL_SECS: u64 = 253_402_300_799;

// What failed, for `DirError::Io`.
const OPENING: &str = "opening (O_DIRECTORY|O_NOFOLLOW) directory";
const CREATING: &str = "creating directory";
const FINDING: &str = "finding ancestor directory";

/// Device + inode pair uniquely identifying an opened directory on POSIX filesystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DirIdentity {
    pub dev: u64,
    pub ino: u64,
}

impl DirIdentity {
    pub fn from_metadata(meta: &fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }
}

/// Why a folder of a local store, or a file in it, cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum DirError {
    #[error("failed {action} {}", path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed publishing {} -> {}", from.display(), to.display())]
    Publish {
        from: PathBuf,
        to: PathBuf,
        #[source]
        source: io::Error,
    },
    /// The new file is in its place, but its temporary file is there too.
    #[error("published {} but failed removing staging file {}", published.display(), staging.display())]
    StagingLeft {
        published: PathBuf,
        staging: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("refusing to overwrite existing {}", .0.display())]
    Exists(PathBuf),
    #[error("path {} is not a directory", .0.display())]
    NotDirectory(PathBuf),
    #[error("directory {} has mode {mode:04o} (expected 0700)", path.display())]
    Mode { path: PathBuf, mode: u32 },
    #[error("file {} has overly permissive mode {mode:04o} (expected 0600 or 0400)", path.display())]
    FileMode { path: PathBuf, mode: u32 },
    #[error("file {} exceeds maximum allowed size of {max} bytes", path.display())]
    FileTooLong { path: PathBuf, max: usize },
    #[error(
        "local store root {} mount/inode changed (expected {expected:?}, observed {found:?})",
        path.display()
    )]
    Replaced {
        path: PathBuf,
        expected: DirIdentity,
        found: DirIdentity,
    },
    #[error("encrypted local store root must be an absolute path: {}", .0.display())]
    Relative(PathBuf),
    #[error("encrypted local store root must not contain '.' or '..' components: {}", .0.display())]
    DotComponents(PathBuf),
}

impl DirError {
    pub(crate) fn io(
        action: &'static str,
        path: impl Into<PathBuf>,
        source: impl Into<io::Error>,
    ) -> Self {
        Self::Io {
            action,
            path: path.into(),
            source: source.into(),
        }
    }

    pub(crate) fn is_missing(&self) -> bool {
        matches!(self, Self::Io { source, .. } if source.kind() == ErrorKind::NotFound)
    }

    /// `mode` as `fstat` gives it. It has 16 bits on macOS and 32 on Linux.
    fn file_mode(path: PathBuf, mode: impl Into<u32>) -> Self {
        Self::FileMode {
            path,
            mode: mode.into() & 0o777,
        }
    }
}

/// Method used by [`PinnedDir::publish_no_replace`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishMethod {
    /// Published via `linkat`; caller must sync destination dir, unlink staging name, and sync staging dir.
    HardLink,
    /// Published via Linux `renameat_with(RenameFlags::NOREPLACE)`; staging name is already moved.
    RenameNoReplace,
}

/// Validate that `name` is strictly a single relative filename component (not empty, `.`, `..`,
/// and containing no `/` or `\0`).
fn validate_single_component(name: &str) -> io::Result<()> {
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
pub fn checked_stat_effective_timestamp(st: &Stat) -> Option<SystemTime> {
    let mtime = checked_unix_timestamp(i128::from(st.st_mtime), i128::from(st.st_mtime_nsec))?;
    let ctime = checked_unix_timestamp(i128::from(st.st_ctime), i128::from(st.st_ctime_nsec))?;
    Some(mtime.max(ctime))
}

/// Convert `std::fs::Metadata` timestamps with checked arithmetic (`max(mtime, ctime)`),
/// returning `None` if either timestamp is negative or overflows (NEVER `UNIX_EPOCH` fallback).
pub fn checked_metadata_effective_timestamp(meta: &fs::Metadata) -> Option<SystemTime> {
    let mtime = checked_unix_timestamp(i128::from(meta.mtime()), i128::from(meta.mtime_nsec()))?;
    let ctime = checked_unix_timestamp(i128::from(meta.ctime()), i128::from(meta.ctime_nsec()))?;
    Some(mtime.max(ctime))
}

/// Return `true` when a macOS `fcntl_fullfsync` error indicates unsupported filesystem barrier
/// semantics and should fall back to `fsync` (`ENOTSUP` / `EOPNOTSUPP`; Darwin distinguishes
/// `ENOTSUP = 45` from `EOPNOTSUPP = 102`).
#[cfg(any(test, target_os = "macos"))]
fn should_fallback_fullfsync_to_fsync(err: Errno) -> bool {
    err == Errno::NOTSUP || err == Errno::OPNOTSUPP
}

/// Synchronize a file or directory descriptor durably to disk.
///
/// On macOS (`target_os = "macos"`), calls `fcntl_fullfsync` and falls back to `fsync` ONLY on
/// `ENOTSUP` or `EOPNOTSUPP`. On other Unix platforms, calls `fsync`.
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
#[derive(Clone)]
pub struct PinnedDir {
    fd: Arc<File>,
    path: PathBuf,
    identity: DirIdentity,
}

impl std::fmt::Debug for PinnedDir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinnedDir")
            .field("path", &self.path)
            .field("identity", &self.identity)
            .finish()
    }
}

impl PinnedDir {
    /// Open an existing root directory with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`,
    /// verify via `fstat` that it is a directory (and mode `0700` when `require_mode_0700`),
    /// and pin its `(st_dev, st_ino)` identity.
    pub fn open_root(path: &Path, require_mode_0700: bool) -> Result<Self, DirError> {
        let fd = openat(
            CWD,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| DirError::io(OPENING, path, err))?;
        Self::from_opened_dir_fd(fd, path.to_path_buf(), require_mode_0700)
    }

    fn from_opened_dir_fd(
        fd: OwnedFd,
        path: PathBuf,
        require_mode_0700: bool,
    ) -> Result<Self, DirError> {
        let fd = File::from(fd);
        let metadata = fd
            .metadata()
            .map_err(|err| DirError::io("reading the mode of directory", &path, err))?;
        if !metadata.is_dir() {
            return Err(DirError::NotDirectory(path));
        }
        let mode = metadata.mode() & 0o777;
        if require_mode_0700 && mode != 0o700 {
            return Err(DirError::Mode { path, mode });
        }
        let identity = DirIdentity::from_metadata(&metadata);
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
    fn ensure_mode_0700(&self) -> Result<(), DirError> {
        let metadata = self
            .fd
            .metadata()
            .map_err(|err| DirError::io("reading the mode of directory", &self.path, err))?;
        if !metadata.is_dir() {
            return Err(DirError::NotDirectory(self.path.clone()));
        }
        if (metadata.mode() & 0o777) != 0o700 {
            fchmod(&*self.fd, Mode::from_raw_mode(0o700))
                .map_err(|err| DirError::io("setting mode 0700 on directory", &self.path, err))?;
        }
        Ok(())
    }

    /// Re-stat `self.path` without following symlinks and assert `(st_dev, st_ino)` still matches
    /// the pinned directory descriptor opened at startup (detects unmounted/replaced mounts).
    pub fn verify_mount_identity(&self) -> Result<(), DirError> {
        let metadata = fs::symlink_metadata(&self.path)
            .map_err(|err| DirError::io("finding local store root", &self.path, err))?;
        if !metadata.is_dir() {
            return Err(DirError::NotDirectory(self.path.clone()));
        }
        let current = DirIdentity::from_metadata(&metadata);
        if current != self.identity {
            return Err(DirError::Replaced {
                path: self.path.clone(),
                expected: self.identity,
                found: current,
            });
        }
        Ok(())
    }

    /// Open a direct child directory using `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
    pub fn open_child_dir(&self, name: &str, require_mode_0700: bool) -> Result<Self, DirError> {
        self.open_child_dir_optional(name, require_mode_0700)?
            .ok_or_else(|| DirError::io(OPENING, self.path.join(name), ErrorKind::NotFound))
    }

    /// Open a direct child directory if it exists (`Ok(None)` on `ENOENT`).
    pub fn open_child_dir_optional(
        &self,
        name: &str,
        require_mode_0700: bool,
    ) -> Result<Option<Self>, DirError> {
        let child_path = self.path.join(name);
        validate_single_component(name).map_err(|err| DirError::io(OPENING, &child_path, err))?;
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
            Err(err) => Err(DirError::io(OPENING, child_path, err)),
        }
    }

    /// Ensure direct child directory `name` exists with mode `0700` relative to `self.fd`.
    ///
    /// Executes the concurrent shard durability barrier by syncing `self.fd` EVEN when `mkdirat`
    /// returned `EEXIST` (another concurrent writer may have created the shard dir and not yet
    /// synced its parent).
    pub fn ensure_child_dir_0700(&self, name: &str) -> Result<Self, DirError> {
        let creating = |err| DirError::io(CREATING, self.path.join(name), err);
        validate_single_component(name).map_err(creating)?;
        match mkdirat(&*self.fd, name, Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(err) => return Err(creating(err.into())),
        }
        // Concurrent shard durability barrier: always sync parent dir even on EEXIST.
        self.synced()?;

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
    ) -> Result<Option<Vec<u8>>, DirError> {
        let Some((mut file, st)) = self
            .open_regular_file_readonly(name)
            .map_err(|err| DirError::io("opening", self.path.join(name), err))?
        else {
            return Ok(None);
        };
        if (st.st_mode & 0o077) != 0 {
            return Err(DirError::file_mode(self.path.join(name), st.st_mode));
        }
        let mut bytes = Vec::new();
        (&mut file)
            .take((max_bytes as u64) + 1)
            .read_to_end(&mut bytes)
            .map_err(|err| DirError::io("reading", self.path.join(name), err))?;
        if bytes.len() > max_bytes {
            return Err(DirError::FileTooLong {
                path: self.path.join(name),
                max: max_bytes,
            });
        }
        Ok(Some(bytes))
    }

    /// Atomically create a new exclusive regular file (`0600`) relative to `self.fd`.
    ///
    /// If post-creation `fchmod` fails, unlinks the newly created entry before returning the error
    /// so no partial file is leaked.
    fn create_exclusive_file_0600(&self, name: &str) -> io::Result<File> {
        self.create_exclusive_file_0600_with(name, |fd| {
            fchmod(fd, Mode::from_raw_mode(0o600)).map_err(io::Error::from)
        })
    }

    /// Atomically create a new exclusive regular file (`0600`) paired with a [`RemoveOnDrop`]
    /// constructed immediately after creation so dropping the returned tuple (including when a
    /// `spawn_blocking` `JoinHandle` is cancelled before being polled) cannot leak the file.
    pub fn create_exclusive_temp_file_0600(
        &self,
        name: impl Into<String>,
    ) -> io::Result<(File, RemoveOnDrop)> {
        let name = name.into();
        let file = self.create_exclusive_file_0600(&name)?;
        let guard = RemoveOnDrop::file(self.clone(), name);
        Ok((file, guard))
    }

    /// [`Self::create_exclusive_file_0600`] with another step than its `fchmod` after creating.
    pub fn create_exclusive_file_0600_with<F>(&self, name: &str, post_create: F) -> io::Result<File>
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
            if let Err(err) =
                unlinkat(&*self.fd, name, AtFlags::empty()).map_err(std::io::Error::from)
                && err.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(path = %self.path.join(name).display(), error = %err, "failed to clean up temporary path");
            }
            return Err(err);
        }
        Ok(File::from(fd))
    }

    /// Atomically publish `src_dir/src_name` to `dst_dir/dst_name` without replacing an existing
    /// file.
    ///
    /// Primary: `linkat`. On `EEXIST`, fails closed immediately (NEVER deduplicates or overwrites).
    /// On Linux ONLY, if `linkat` returns `EOPNOTSUPP` or `EPERM`, falls back to
    /// `renameat_with(..., RenameFlags::NOREPLACE)` -- NEVER plain `renameat`.
    pub fn publish_no_replace(
        src_dir: &Self,
        src_name: &str,
        dst_dir: &Self,
        dst_name: &str,
    ) -> Result<PublishMethod, DirError> {
        let publishing = |source: io::Error| {
            let to = dst_dir.path.join(dst_name);
            if source.kind() == ErrorKind::AlreadyExists {
                return DirError::Exists(to);
            }
            DirError::Publish {
                from: src_dir.path.join(src_name),
                to,
                source,
            }
        };
        validate_single_component(src_name).map_err(publishing)?;
        validate_single_component(dst_name).map_err(publishing)?;
        match linkat(
            &*src_dir.fd,
            src_name,
            &*dst_dir.fd,
            dst_name,
            AtFlags::empty(),
        ) {
            Ok(()) => Ok(PublishMethod::HardLink),
            #[cfg(target_os = "linux")]
            Err(Errno::OPNOTSUPP | Errno::PERM) => {
                renameat_with(
                    &*src_dir.fd,
                    src_name,
                    &*dst_dir.fd,
                    dst_name,
                    RenameFlags::NOREPLACE,
                )
                .map_err(|err| publishing(err.into()))?;
                Ok(PublishMethod::RenameNoReplace)
            }
            Err(err) => Err(publishing(err.into())),
        }
    }

    /// Atomically replace `dst_dir/dst_name` with `src_dir/src_name` via `renameat`.
    ///
    /// Only for [`Self::write_and_replace_atomic_0600`]. NEVER use for immutable blobs.
    fn replace_atomic(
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
        guard: Option<&mut RemoveOnDrop>,
    ) -> Result<PublishMethod, DirError> {
        let method = Self::publish_no_replace(src_dir, src_name, dst_dir, dst_name)?;
        dst_dir.synced()?;
        match method {
            PublishMethod::HardLink => {
                src_dir
                    .unlink_child(src_name)
                    .map_err(|source| DirError::StagingLeft {
                        published: dst_dir.path.join(dst_name),
                        staging: src_dir.path.join(src_name),
                        source,
                    })?;
                if let Some(guard) = guard {
                    guard.disarm();
                }
                src_dir.synced()?;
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
    ) -> Result<PublishMethod, DirError> {
        let (tmp_file, mut guard) = self.create_staging_file(tmp_name)?;
        self.fill_staging_file(tmp_file, tmp_name, payload)?;
        Self::publish_no_replace_and_sync(self, tmp_name, self, final_name, Some(&mut guard))
    }

    /// Stage `payload` into an exclusive `0600` temp file `tmp_name`, flush + `sync_fd`, and
    /// atomically replace `final_name` in the same directory via `renameat` + dir sync.
    ///
    /// The temp file is also the lock: while it exists, nobody else can replace `final_name` with
    /// the same `tmp_name`. `check` runs in between, and `E` is its error. NEVER use this for
    /// immutable blobs.
    pub fn write_and_replace_atomic_0600<E: From<DirError>>(
        &self,
        tmp_name: &str,
        final_name: &str,
        payload: &[u8],
        check: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), E> {
        let (tmp_file, mut guard) = self.create_staging_file(tmp_name)?;
        check()?;
        self.fill_staging_file(tmp_file, tmp_name, payload)?;
        Self::replace_atomic(self, tmp_name, self, final_name)
            .map_err(|err| DirError::io("replacing", self.path.join(final_name), err))?;
        guard.disarm();
        self.synced()?;
        Ok(())
    }

    fn create_staging_file(&self, name: &str) -> Result<(File, RemoveOnDrop), DirError> {
        self.create_exclusive_temp_file_0600(name).map_err(|err| {
            let path = self.path.join(name);
            if err.kind() == ErrorKind::AlreadyExists {
                return DirError::Exists(path);
            }
            DirError::io("creating staging file", path, err)
        })
    }

    /// Write and sync a file of [`Self::create_staging_file`], and close it.
    fn fill_staging_file(
        &self,
        mut file: File,
        name: &str,
        payload: &[u8],
    ) -> Result<(), DirError> {
        file.write_all(payload)
            .and_then(|()| file.flush())
            .map_err(|err| DirError::io("writing staging file", self.path.join(name), err))?;
        sync_fd(&file)
            .map_err(|err| DirError::io("syncing staging file", self.path.join(name), err))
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
        Dir::new(iter_fd)
            .map_err(io::Error::from)?
            .filter_map(|entry| match entry {
                Ok(entry) => {
                    let name = entry.file_name().to_str().ok()?;
                    (name != "." && name != "..").then(|| Ok(name.to_string()))
                }
                Err(err) => Some(Err(io::Error::from(err))),
            })
            .collect()
    }

    /// Durably synchronize this directory descriptor.
    pub fn sync(&self) -> io::Result<()> {
        sync_fd(&*self.fd)
    }

    /// [`Self::sync`] with an error that names the directory.
    fn synced(&self) -> Result<(), DirError> {
        self.sync()
            .map_err(|err| DirError::io("syncing directory", &self.path, err))
    }

    /// The folders above this one, up to the root of the disk.
    pub fn ancestor_identities(&self) -> Result<Vec<DirIdentity>, DirError> {
        self.walk_up()
            .map_err(|err| DirError::io("walking the ancestors of", self.path(), err))
    }

    fn walk_up(&self) -> io::Result<Vec<DirIdentity>> {
        let mut ancestors = Vec::new();
        let mut seen = HashSet::new();
        seen.insert(self.identity);

        let mut current = self.fd.as_ref();
        let mut parent;
        loop {
            parent = File::from(
                openat(
                    current,
                    "..",
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(io::Error::from)?,
            );
            let parent_id = DirIdentity::from_metadata(&parent.metadata()?);
            if !seen.insert(parent_id) {
                break;
            }
            ancestors.push(parent_id);
            current = &parent;
        }

        Ok(ancestors)
    }
}

/// RAII drop guard that removes a staged temporary file (`unlink_child`) or empty directory
/// (`rmdir_child`) via its pinned [`PinnedDir`] on error, cancellation, or panic.
pub struct RemoveOnDrop {
    dir: PinnedDir,
    name: Option<String>,
    is_dir: bool,
}

impl RemoveOnDrop {
    pub fn file(dir: PinnedDir, name: String) -> Self {
        Self {
            dir,
            name: Some(name),
            is_dir: false,
        }
    }

    pub fn dir(dir: PinnedDir, name: String) -> Self {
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

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if let Some(name) = self.name.take() {
            let result = if self.is_dir {
                self.dir.rmdir_child(&name)
            } else {
                self.dir.unlink_child(&name)
            };
            if let Err(err) = result {
                tracing::warn!(path = %self.dir.path().join(&name).display(), error = %err, "failed to clean up temporary entry");
            }
        }
    }
}

/// Outcome of [`open_or_create_root_dir_and_sync_parent`] prior to post-open validation and
/// `0700` permission enforcement.
#[derive(Debug)]
pub struct OpenedOrCreatedRootDir {
    /// Pinned non-symlink directory descriptor for `<root>`.
    pub dir: PinnedDir,
    /// Only if this call made the folder itself, not if it was there already or somebody else was faster.
    created_leaf_parent: Option<(OwnedFd, OsString)>,
}

impl OpenedOrCreatedRootDir {
    /// Remove the empty leaf directory ONLY if this invocation's own leaf `mkdirat` created it,
    /// using the pinned parent directory descriptor. Returns `Ok(false)` if it did not, or the
    /// entry is already absent.
    pub fn remove_created_leaf(&mut self) -> io::Result<bool> {
        let Some((parent_fd, leaf_name)) = self.created_leaf_parent.take() else {
            return Ok(false);
        };
        match unlinkat(&parent_fd, leaf_name.as_os_str(), AtFlags::REMOVEDIR) {
            Ok(()) => {
                if let Err(err) = sync_fd(&parent_fd) {
                    tracing::warn!(path = %self.dir.path().display(), error = %err, "failed to sync parent after removing directory");
                }
                Ok(true)
            }
            Err(Errno::NOENT) => Ok(false),
            Err(err) => Err(io::Error::from(err)),
        }
    }

    /// Enforce mode `0700` on `<root>` and durably sync `<root>` when this invocation created it.
    pub fn finalize_0700(self) -> Result<PinnedDir, DirError> {
        self.dir.ensure_mode_0700()?;
        if self.created_leaf_parent.is_some() {
            self.dir.synced()?;
        }
        Ok(self.dir)
    }
}

/// Open an existing `<root>` directory or create `<root>` (with mode `0700`, creating missing
/// parent directories component-by-component if needed and durably syncing every affected parent
/// directory up to the first pre-existing ancestor), WITHOUT calling `fchmod` on `<root>`.
///
/// Callers that must validate the opened [`PinnedDir`] against sibling stores before mutating
/// permissions should call this helper, run [`refuse_overlap_of_opened`] (calling
/// [`OpenedOrCreatedRootDir::remove_created_leaf`] on failure), and only then enforce `0700` via
/// [`PinnedDir::ensure_mode_0700`].
pub fn open_or_create_root_dir_and_sync_parent(
    root: &Path,
) -> Result<OpenedOrCreatedRootDir, DirError> {
    open_or_create_root_dir_and_sync_parent_with(root, || Ok(()))
}

fn open_or_create_root_dir_and_sync_parent_with<F>(
    root: &Path,
    before_leaf_mkdir: F,
) -> Result<OpenedOrCreatedRootDir, DirError>
where
    F: FnOnce() -> io::Result<()>,
{
    if !root.is_absolute() {
        return Err(DirError::Relative(root.to_path_buf()));
    }
    if root
        .components()
        .any(|comp| matches!(comp, Component::ParentDir | Component::CurDir))
    {
        return Err(DirError::DotComponents(root.to_path_buf()));
    }

    match openat(
        CWD,
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            let dir = PinnedDir::from_opened_dir_fd(fd, root.to_path_buf(), false)?;
            return Ok(OpenedOrCreatedRootDir {
                dir,
                created_leaf_parent: None,
            });
        }
        Err(Errno::NOENT) => {}
        Err(Errno::LOOP | Errno::NOTDIR) => {
            return Err(DirError::NotDirectory(root.to_path_buf()));
        }
        Err(err) => {
            return Err(DirError::io(OPENING, root, err));
        }
    }

    // Walk upward to the first pre-existing ancestor and collect each missing component.
    let mut missing_components: Vec<OsString> = Vec::new();
    let ancestor = root
        .ancestors()
        .find_map(|ancestor| match fs::symlink_metadata(ancestor) {
            Ok(_) => Some(Ok(ancestor)),
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let Some(name) = ancestor.file_name() else {
                    return Some(Err(DirError::io(FINDING, ancestor, err)));
                };
                missing_components.push(name.to_os_string());
                None
            }
            Err(err) => Some(Err(DirError::io(FINDING, ancestor, err))),
        })
        .unwrap_or_else(|| Err(DirError::io(FINDING, root, ErrorKind::NotFound)))?;
    missing_components.reverse();

    if missing_components.is_empty() {
        // Root appeared concurrently between the initial `openat` and `symlink_metadata`.
        let fd = openat(
            CWD,
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| DirError::io(OPENING, root, err))?;
        let dir = PinnedDir::from_opened_dir_fd(fd, root.to_path_buf(), false)?;
        return Ok(OpenedOrCreatedRootDir {
            dir,
            created_leaf_parent: None,
        });
    }

    // Open the first pre-existing ancestor (propagating any error rather than skipping sync).
    let parent_fd = openat(
        CWD,
        ancestor,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| DirError::io("opening existing ancestor directory", ancestor, err))?;
    let cur_path = ancestor.to_path_buf();
    let mut before_leaf = Some(before_leaf_mkdir);
    let mut created_leaf_parent: Option<(OwnedFd, OsString)> = None;

    let (leaf_fd, _) = missing_components.iter().enumerate().try_fold(
        (parent_fd, cur_path),
        |(parent_fd, cur_path), (idx, comp)| {
            let is_leaf = idx + 1 == missing_components.len();
            let next_path = cur_path.join(comp);
            if is_leaf && let Some(hook) = before_leaf.take() {
                hook().map_err(|err| DirError::io(CREATING, &next_path, err))?;
            }
            let mode = Mode::from_raw_mode(if is_leaf { 0o700 } else { 0o777 });
            let created_this = match mkdirat(&parent_fd, comp.as_os_str(), mode) {
                Ok(()) => true,
                Err(Errno::EXIST) => false,
                Err(err) => {
                    return Err(DirError::io(CREATING, next_path, err));
                }
            };
            // Durability barrier: sync the parent holding the component before descending.
            sync_fd(&parent_fd).map_err(|err| DirError::io("syncing directory", &cur_path, err))?;
            let child_fd = openat(
                &parent_fd,
                comp.as_os_str(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|err| DirError::io(OPENING, &next_path, err))?;
            if is_leaf && created_this {
                created_leaf_parent = Some((parent_fd, comp.clone()));
            }
            Ok((child_fd, next_path))
        },
    )?;
    let dir = PinnedDir::from_opened_dir_fd(leaf_fd, root.to_path_buf(), false)?;
    Ok(OpenedOrCreatedRootDir {
        dir,
        created_leaf_parent,
    })
}

/// Create `<root>` with mode `0700` (creating missing parent directories component-by-component
/// if needed), durably sync every affected parent directory up to the first pre-existing ancestor
/// (propagating all `openat`/`sync_fd` errors), and open `<root>` as a pinned [`PinnedDir`].
pub fn create_root_dir_0700_and_sync_parent(root: &Path) -> Result<PinnedDir, DirError> {
    open_or_create_root_dir_and_sync_parent(root)?.finalize_0700()
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use anyhow::{Context as _, Result};
    use myctx_test_basics::TestTempDir;
    use myctx_types::StoreName;

    use super::*;
    use crate::overlap::refuse_overlap_of_opened;

    fn temp_dir(label: &str) -> TestTempDir {
        TestTempDir::uncreated(&format!("pinned-dir-{label}"))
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
        let base = TestTempDir::new("pinned-dir-identity")?;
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
        let base = TestTempDir::new("pinned-dir-publish")?;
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
            PinnedDir::publish_no_replace(&dir, ".new", &dir, "other"),
            Err(DirError::Publish { from, to, source })
                if from.ends_with(".new") && to.ends_with("other") && source.kind() == ErrorKind::NotFound
        ));
        Ok(())
    }

    #[test]
    fn what_others_can_read_and_what_is_too_long_is_refused() -> Result<()> {
        let base = TestTempDir::new("pinned-dir-owner-only")?;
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
            PinnedDir::open_root(safe.path(), true),
            Err(DirError::Mode { mode: 0o750, .. })
        ));
        Ok(())
    }

    #[test]
    fn a_symlink_is_refused_and_a_file_is_not_replaced() -> Result<()> {
        let base = TestTempDir::new("pinned-dir-symlinks")?;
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
            PinnedDir::open_root(&root_link, false),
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
        let m = PinnedDir::publish_no_replace(&tmp, "a.part", &blobs, "obj1")?;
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
            PinnedDir::publish_no_replace(&tmp, "b.part", &blobs, "obj1"),
            Err(DirError::Exists(path)) if path.ends_with("blobs/obj1")
        ));
        assert_eq!(fs::read(root.join("blobs/obj1"))?, b"first");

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
    }

    #[test]
    fn create_exclusive_file_0600_unlinks_entry_if_post_create_fails() -> Result<()> {
        let root = temp_dir("create-cleanup");
        let safe = create_root_dir_0700_and_sync_parent(root.path())?;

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

        Ok(())
    }

    #[tokio::test]
    async fn create_exclusive_temp_file_0600_cleans_up_when_spawn_blocking_cancelled() -> Result<()>
    {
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

        // The signal can come a moment before the file is removed, because the returned pair is dropped last.
        tokio::time::timeout(Duration::from_secs(10), async {
            while root.join(".tmp/cancelled.part").exists() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .context("the file of a cancelled task must be removed")?;

        Ok(())
    }

    #[test]
    fn create_root_dir_creates_multi_level_ancestors_and_propagates_parent_open_error() -> Result<()>
    {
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
        let base = TestTempDir::new("pinned-dir-eexist-race")?;

        // 1. Pre-existing 0755 directory: mode preserved, no removal.
        let existing = base.join("existing");
        fs::create_dir(&existing)?;
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o755))?;
        let mut opened_existing = open_or_create_root_dir_and_sync_parent(&existing)?;
        assert_eq!(fs::metadata(&existing)?.permissions().mode() & 0o777, 0o755);
        assert!(!opened_existing.remove_created_leaf()?);
        assert!(existing.exists());

        // 2. Concurrent creation race: initial openat gets ENOENT, then another actor creates
        //    the leaf with mode 0755 right before our leaf mkdirat (which observes EEXIST).
        //    MUST NOT chmod before validation, and MUST NOT
        //    remove the directory on cleanup.
        let raced = base.join("raced_leaf");
        let raced_clone = raced.clone();
        let mut opened_raced = open_or_create_root_dir_and_sync_parent_with(&raced, move || {
            fs::create_dir(&raced_clone)?;
            fs::set_permissions(&raced_clone, fs::Permissions::from_mode(0o755))
        })?;
        assert_eq!(
            fs::metadata(&raced)?.permissions().mode() & 0o777,
            0o755,
            "EEXIST raced directory must not be chmodded before overlap validation"
        );
        // Simulate overlap validation failure against a sibling aliasing `raced`.
        let target_name = StoreName::try_new("local_enc")?;
        let sib_name = StoreName::try_new("local")?;
        assert!(
            refuse_overlap_of_opened(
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

        // 3. Genuine leaf creation: remove_created_leaf removes it.
        let fresh = base.join("fresh_leaf");
        let mut opened_fresh = open_or_create_root_dir_and_sync_parent(&fresh)?;
        assert!(fresh.exists());
        assert!(opened_fresh.remove_created_leaf()?);
        assert!(!fresh.exists());

        Ok(())
    }
}
