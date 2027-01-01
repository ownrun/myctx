//! How do we save a file in a folder, so that it is complete or not there, and never somewhere else?
//!
//! Never knows: What the folder and its files are for.
//!
//! The standard library writes files, but it leaves two things to its caller, and an encrypted store must not get them
//! wrong: a key file that is cut in half opens nothing.
//!
//! - **Complete or not there:** a [`NewFile`] has only a temporary name until it is published. Then it is safe from a
//!   power cut and never replaces another file. If anything fails before, it is removed. Only after a kill or a power
//!   cut, a temporary file can stay.
//! - **Never somewhere else:** a [`PinnedDir`] is an open folder. Each file in it is opened by a single name, starting
//!   from the open folder and not from its path, and never through a symbolic link.
//!
//! The second is only true inside the folder. The path to it may contain links, except for its last part, so the caller
//! has to trust the path. If the folder itself is replaced, for example because its disk is gone, the work goes on in the
//! old one. Only [`PinnedDir::refuse_replaced`] notices that, and the caller has to call it.
//!
//! It uses files, but no network. It logs only what it cannot return, such as a temporary file that it could not delete.

use std::fs::{self, DirBuilder, File};
use std::io::{self, ErrorKind, Read as _, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, Stat, fchmod, linkat, mkdirat, openat, renameat,
    statat, unlinkat,
};
#[cfg(target_os = "linux")]
use rustix::fs::{RenameFlags, renameat_with};
use rustix::io::Errno;

// What failed, for `DirError::Io`.
const OPENING: &str = "opening (O_DIRECTORY|O_NOFOLLOW) directory";
const CREATING: &str = "creating directory";

/// Device + inode pair uniquely identifying an opened directory on POSIX filesystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DirIdentity {
    dev: u64,
    ino: u64,
}

impl DirIdentity {
    pub fn from_metadata(meta: &fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }
}

/// Why a folder, or a file in it, cannot be used.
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
    #[error("the file {} is complete, but a power cut may lose it, because its folder cannot be synced", published.display())]
    Unsynced {
        published: PathBuf,
        #[source]
        source: io::Error,
    },
    /// The new file is in its place, but its temporary file is there too.
    #[error("published {} but failed removing its temporary file {}", published.display(), temporary.display())]
    TemporaryLeft {
        published: PathBuf,
        temporary: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("refusing to overwrite existing {}", .0.display())]
    Exists(PathBuf),
    #[error("path {} is not a directory", .0.display())]
    NotDirectory(PathBuf),
    /// For example a folder or a pipe.
    #[error("{} is not a regular file", .0.display())]
    NotRegularFile(PathBuf),
    #[error("directory {} has mode {mode:04o} (expected 0700)", path.display())]
    Mode { path: PathBuf, mode: u32 },
    #[error("file {} has overly permissive mode {mode:04o} (expected 0600 or 0400)", path.display())]
    FileMode { path: PathBuf, mode: u32 },
    #[error("file {} exceeds maximum allowed size of {max} bytes", path.display())]
    FileTooLong { path: PathBuf, max: usize },
    #[error(
        "the folder {} was replaced, or its disk is gone (expected {expected:?}, observed {found:?})",
        path.display()
    )]
    Replaced {
        path: PathBuf,
        expected: DirIdentity,
        found: DirIdentity,
    },
    #[error("the path of a folder must be absolute: {}", .0.display())]
    Relative(PathBuf),
    #[error("the path of a folder must not contain '.' or '..': {}", .0.display())]
    DotComponents(PathBuf),
}

impl DirError {
    pub fn io(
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

    pub fn is_missing(&self) -> bool {
        matches!(self, Self::Io { source, .. } if source.kind() == ErrorKind::NotFound)
    }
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
fn sync_fd<Fd: AsFd>(fd: Fd) -> io::Result<()> {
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

/// What happens to a folder that has another mode than `0700`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtherModes {
    Refused,
    Allowed,
}

/// What is at a name in a folder. If it is a link, this is the link itself.
pub struct Entry(Stat);

impl Entry {
    pub fn is_file(&self) -> bool {
        FileType::from_raw_mode(self.0.st_mode) == FileType::RegularFile
    }

    pub fn is_dir(&self) -> bool {
        FileType::from_raw_mode(self.0.st_mode) == FileType::Directory
    }

    pub fn bytes(&self) -> u64 {
        u64::try_from(self.0.st_size).unwrap_or(0)
    }

    /// `mtime` in seconds and nanoseconds, as the disk has it. It can be negative or not valid.
    pub fn modified(&self) -> (i128, i128) {
        (self.0.st_mtime.into(), self.0.st_mtime_nsec.into())
    }

    /// `ctime`, like [`Self::modified`].
    pub fn changed(&self) -> (i128, i128) {
        (self.0.st_ctime.into(), self.0.st_ctime_nsec.into())
    }
}

/// An open folder. A copy is the same open folder.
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
    /// Open a folder that exists. The last part of `path` must not be a link.
    pub fn open(path: &Path, other_modes: OtherModes) -> Result<Self, DirError> {
        let fd = openat(
            CWD,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| DirError::io(OPENING, path, err))?;
        Self::from_opened_dir_fd(fd, path.to_path_buf(), other_modes)
    }

    /// Open the folder, or create it with mode `0700`. Missing folders above it are created too, with the usual mode.
    ///
    /// What this call creates is safe from a power cut when it returns. It does not sync folders that were there: if an
    /// earlier call was killed before its sync, nobody makes up for it.
    ///
    /// A folder that was there keeps its mode, so that the caller can check it first. Then call
    /// [`Self::ensure_mode_0700`].
    pub fn open_or_create(path: &Path) -> Result<Self, DirError> {
        if !path.is_absolute() {
            return Err(DirError::Relative(path.to_path_buf()));
        }
        if path
            .components()
            .any(|comp| matches!(comp, Component::ParentDir | Component::CurDir))
        {
            return Err(DirError::DotComponents(path.to_path_buf()));
        }
        // Without a slash at the end. With it, macOS follows a link and creates the folder where it leads.
        let path: PathBuf = path.components().collect();
        let mut missing: Vec<&Path> = path
            .ancestors()
            .take_while(|dir| {
                fs::symlink_metadata(dir).is_err_and(|err| err.kind() == ErrorKind::NotFound)
            })
            .collect();
        missing.reverse();
        missing.iter().try_for_each(|dir| {
            let mode = if *dir == path { 0o700 } else { 0o777 };
            let above = dir.parent().unwrap_or(dir);
            let syncing = |err| DirError::io("syncing directory", above, err);
            // Before the folder exists. If this fails, the next call would find the folder and not sync it.
            let opened = File::open(above).map_err(syncing)?;
            match DirBuilder::new().mode(mode).create(dir) {
                Err(err) if err.kind() != ErrorKind::AlreadyExists => {
                    return Err(DirError::io(CREATING, dir, err));
                }
                _ => {}
            }
            // Also if somebody else was faster, who may not have synced it yet.
            sync_fd(&opened).map_err(syncing)
        })?;
        Self::open(&path, OtherModes::Allowed)
    }

    fn from_opened_dir_fd(
        fd: OwnedFd,
        path: PathBuf,
        other_modes: OtherModes,
    ) -> Result<Self, DirError> {
        let fd = File::from(fd);
        let metadata = fd
            .metadata()
            .map_err(|err| DirError::io("reading the mode of directory", &path, err))?;
        let mode = metadata.mode() & 0o777;
        if other_modes == OtherModes::Refused && mode != 0o700 {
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
    pub fn ensure_mode_0700(&self) -> Result<(), DirError> {
        let metadata = self
            .fd
            .metadata()
            .map_err(|err| DirError::io("reading the mode of directory", &self.path, err))?;
        if (metadata.mode() & 0o777) != 0o700 {
            fchmod(&*self.fd, Mode::from_raw_mode(0o700))
                .map_err(|err| DirError::io("setting mode 0700 on directory", &self.path, err))?;
        }
        Ok(())
    }

    /// An error if its path now leads to another folder, for example because the disk was unmounted.
    pub fn refuse_replaced(&self) -> Result<(), DirError> {
        let metadata = fs::symlink_metadata(&self.path)
            .map_err(|err| DirError::io("finding directory", &self.path, err))?;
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
    pub fn open_child_dir(&self, name: &str, other_modes: OtherModes) -> Result<Self, DirError> {
        self.open_child_dir_optional(name, other_modes)?
            .ok_or_else(|| DirError::io(OPENING, self.path.join(name), ErrorKind::NotFound))
    }

    /// Open a direct child directory if it exists (`Ok(None)` on `ENOENT`).
    pub fn open_child_dir_optional(
        &self,
        name: &str,
        other_modes: OtherModes,
    ) -> Result<Option<Self>, DirError> {
        let child_path = self.path.join(name);
        validate_single_component(name).map_err(|err| DirError::io(OPENING, &child_path, err))?;
        match openat(
            &*self.fd,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => Ok(Some(Self::from_opened_dir_fd(fd, child_path, other_modes)?)),
            Err(Errno::NOENT) => Ok(None),
            Err(err) => Err(DirError::io(OPENING, child_path, err)),
        }
    }

    /// Ensure direct child directory `name` exists with mode `0700` relative to `self.fd`.
    ///
    /// Syncs `self.fd` EVEN when `mkdirat` returned `EEXIST`: another writer may have created the
    /// folder and not yet synced its parent.
    pub fn ensure_child_dir_0700(&self, name: &str) -> Result<Self, DirError> {
        let creating = |err| DirError::io(CREATING, self.path.join(name), err);
        validate_single_component(name).map_err(creating)?;
        match mkdirat(&*self.fd, name, Mode::from_raw_mode(0o700)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(err) => return Err(creating(err.into())),
        }
        // Always sync the parent, even on EEXIST.
        self.sync()?;

        let dir = self.open_child_dir(name, OtherModes::Allowed)?;
        dir.ensure_mode_0700()?;
        Ok(dir)
    }

    /// `statat(..., SYMLINK_NOFOLLOW)` for a direct child entry (`Ok(None)` on `ENOENT`).
    pub fn lstat_child(&self, name: &str) -> Result<Option<Entry>, DirError> {
        let finding = |err| DirError::io("finding", self.path.join(name), err);
        validate_single_component(name).map_err(finding)?;
        match statat(&*self.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => Ok(Some(Entry(st))),
            Err(Errno::NOENT) => Ok(None),
            Err(err) => Err(finding(err.into())),
        }
    }

    /// Return `true` if a direct child entry (including a dangling symlink) exists.
    pub fn child_exists_lstat(&self, name: &str) -> Result<bool, DirError> {
        Ok(self.lstat_child(name)?.is_some())
    }

    /// Open a direct child regular file read-only with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`,
    /// rejecting symlinks (`ELOOP`) and non-regular files ([`DirError::NotRegularFile`]) via `fstat`.
    ///
    /// Returns `Ok(None)` when the file does not exist (`ENOENT`).
    pub fn open_regular_file_readonly(
        &self,
        name: &str,
    ) -> Result<Option<(File, fs::Metadata)>, DirError> {
        let opening = |err| DirError::io("opening", self.path.join(name), err);
        validate_single_component(name).map_err(opening)?;
        let file = match openat(
            &*self.fd,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(Errno::NOENT) => return Ok(None),
            Err(err) => return Err(opening(err.into())),
        };
        let metadata = file.metadata().map_err(opening)?;
        if !metadata.is_file() {
            return Err(DirError::NotRegularFile(self.path.join(name)));
        }
        Ok(Some((file, metadata)))
    }

    /// Open a direct child regular file read-only (`O_NOFOLLOW | O_NONBLOCK`), enforce owner-only
    /// permissions (`mode & 0o077 == 0`) via `fstat`, and read at most `max_bytes` (`Ok(None)` on
    /// `ENOENT`).
    pub fn read_owner_only_regular_file_bounded(
        &self,
        name: &str,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, DirError> {
        let Some((mut file, metadata)) = self.open_regular_file_readonly(name)? else {
            return Ok(None);
        };
        let mode = metadata.mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(DirError::FileMode {
                path: self.path.join(name),
                mode,
            });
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

    /// Create a file that only its owner can read, with a temporary name.
    ///
    /// The name is also a lock: while the file exists, nobody else can create one with it.
    pub fn create_new_file(&self, temporary_name: impl Into<String>) -> Result<NewFile, DirError> {
        let name = temporary_name.into();
        let creating = |err: io::Error| {
            let path = self.path.join(&name);
            if err.kind() == ErrorKind::AlreadyExists {
                return DirError::Exists(path);
            }
            DirError::io("creating temporary file", path, err)
        };
        validate_single_component(&name).map_err(creating)?;
        let fd = openat(
            &*self.fd,
            &name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|err| creating(err.into()))?;
        Ok(NewFile {
            file: File::from(fd),
            temporary: TemporaryName {
                dir: self.clone(),
                name: Some(name),
            },
        })
    }

    /// Save `payload` as a new file `name`, which must not exist.
    pub fn write_and_publish_no_replace_0600(
        &self,
        temporary_name: &str,
        name: &str,
        payload: &[u8],
    ) -> Result<(), DirError> {
        let file = self.create_new_file(temporary_name)?;
        file.write_all(payload)?;
        file.publish(self, name)
    }

    /// Replace the file `name` in one step. NEVER use this for a file that must not be replaced.
    ///
    /// `check` runs while nobody else can replace the file with the same `temporary_name`, and `E` is its error.
    pub fn write_and_replace_atomic_0600<E: From<DirError>>(
        &self,
        temporary_name: &str,
        name: &str,
        payload: &[u8],
        check: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), E> {
        let file = self.create_new_file(temporary_name)?;
        check()?;
        file.write_all(payload)?;
        Ok(file.replace(name)?)
    }

    /// Unlink a direct child file (`Ok(false)` on `ENOENT`).
    pub fn unlink_child(&self, name: &str) -> Result<bool, DirError> {
        self.remove(name, AtFlags::empty())
            .map_err(|err| DirError::io("removing", self.path.join(name), err))
    }

    /// Remove an empty direct child directory (`Ok(false)` on `ENOENT`).
    pub fn rmdir_child(&self, name: &str) -> Result<bool, DirError> {
        self.remove(name, AtFlags::REMOVEDIR)
            .map_err(|err| DirError::io("removing directory", self.path.join(name), err))
    }

    fn remove(&self, name: &str, flags: AtFlags) -> io::Result<bool> {
        validate_single_component(name)?;
        match unlinkat(&*self.fd, name, flags) {
            Ok(()) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    /// Enumerate direct child names using an independent descriptor opened via `openat(self.fd, ".")`
    /// and `rustix::fs::Dir::new`, skipping `.` and `..`.
    pub fn read_dir_names(&self) -> Result<Vec<String>, DirError> {
        let listing = |err: Errno| DirError::io("listing", &self.path, err);
        let iter_fd = openat(
            &*self.fd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(listing)?;
        Dir::new(iter_fd)
            .map_err(listing)?
            .filter_map(|entry| match entry {
                Ok(entry) => {
                    let name = entry.file_name().to_str().ok()?;
                    (name != "." && name != "..").then(|| Ok(name.to_string()))
                }
                Err(err) => Some(Err(listing(err))),
            })
            .collect()
    }

    /// Durably synchronize this directory descriptor.
    pub fn sync(&self) -> Result<(), DirError> {
        sync_fd(&*self.fd).map_err(|err| DirError::io("syncing directory", &self.path, err))
    }
}

/// A new file that has only a temporary name so far. Dropping it removes it.
#[derive(Debug)]
pub struct NewFile {
    // Closed before the name is removed.
    file: File,
    temporary: TemporaryName,
}

impl NewFile {
    /// To write the contents.
    pub fn file(&self) -> &File {
        &self.file
    }

    fn write_all(&self, payload: &[u8]) -> Result<(), DirError> {
        (&self.file)
            .write_all(payload)
            .map_err(|err| DirError::io("writing temporary file", self.temporary.path(), err))
    }

    /// Give the complete file its name in `dir`. It is safe from a power cut when this returns `Ok`. An existing file is
    /// never replaced.
    ///
    /// After an error, the file can have its name already: always with [`DirError::Unsynced`] and
    /// [`DirError::TemporaryLeft`], and if the folder of the temporary name cannot be synced at the end.
    pub fn publish(self, dir: &PinnedDir, name: &str) -> Result<(), DirError> {
        let mut temporary = self.synced()?;
        if temporary.link_or_move(dir, name)? {
            temporary.name = None;
        }
        sync_fd(&*dir.fd).map_err(|source| DirError::Unsynced {
            published: dir.path.join(name),
            source,
        })?;
        temporary
            .remove()
            .map_err(|source| DirError::TemporaryLeft {
                published: dir.path.join(name),
                temporary: temporary.path(),
                source,
            })?;
        temporary.dir.sync()
    }

    /// Like [`Self::publish`] in the same folder, but replaces what is there.
    fn replace(self, name: &str) -> Result<(), DirError> {
        let mut temporary = self.synced()?;
        let replacing = |err| DirError::io("replacing", temporary.dir.path.join(name), err);
        validate_single_component(name).map_err(replacing)?;
        if let Some(from) = &temporary.name {
            renameat(&*temporary.dir.fd, from, &*temporary.dir.fd, name)
                .map_err(|err| replacing(err.into()))?;
        }
        temporary.name = None;
        temporary.dir.sync()
    }

    /// The contents are on the disk, and the file is closed.
    fn synced(self) -> Result<TemporaryName, DirError> {
        sync_fd(&self.file)
            .map_err(|err| DirError::io("syncing temporary file", self.temporary.path(), err))?;
        Ok(self.temporary)
    }
}

/// A temporary name, which is removed on drop.
#[derive(Debug)]
struct TemporaryName {
    dir: PinnedDir,
    /// `None` when it is gone.
    name: Option<String>,
}

impl TemporaryName {
    fn path(&self) -> PathBuf {
        self.dir.path.join(self.name.as_deref().unwrap_or_default())
    }

    /// Without replacing a file. Some disks do not know hard links. There, Linux can move the file with the same promise.
    /// Returns whether the temporary name is gone.
    fn link_or_move(&self, dir: &PinnedDir, name: &str) -> Result<bool, DirError> {
        let from = self.name.as_deref().unwrap_or_default();
        let publishing = |source: io::Error| {
            let to = dir.path.join(name);
            if source.kind() == ErrorKind::AlreadyExists {
                return DirError::Exists(to);
            }
            DirError::Publish {
                from: self.path(),
                to,
                source,
            }
        };
        validate_single_component(name).map_err(publishing)?;
        match linkat(&*self.dir.fd, from, &*dir.fd, name, AtFlags::empty()) {
            Ok(()) => Ok(false),
            #[cfg(target_os = "linux")]
            Err(Errno::OPNOTSUPP | Errno::PERM) => {
                renameat_with(&*self.dir.fd, from, &*dir.fd, name, RenameFlags::NOREPLACE)
                    .map_err(|err| publishing(err.into()))?;
                Ok(true)
            }
            Err(err) => Err(publishing(err.into())),
        }
    }

    fn remove(&mut self) -> io::Result<()> {
        if let Some(name) = &self.name {
            self.dir.remove(name, AtFlags::empty())?;
        }
        self.name = None;
        Ok(())
    }
}

impl Drop for TemporaryName {
    fn drop(&mut self) {
        if let Err(err) = self.remove() {
            tracing::warn!(path = %self.path().display(), error = %err, "failed to clean up temporary entry");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::time::Duration;

    use anyhow::{Context as _, Result};
    use myctx_test_basics::TestTempDir;

    use super::*;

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
        let safe = PinnedDir::open_or_create(&root)?;
        safe.refuse_replaced()?;
        assert_eq!(
            safe.identity(),
            DirIdentity::from_metadata(&fs::metadata(&root)?)
        );

        let moved = base.join("moved");
        fs::rename(&root, &moved)?;
        symlink(&moved, &root)?;
        assert!(matches!(
            safe.refuse_replaced(),
            Err(DirError::NotDirectory(_))
        ));

        // Another folder at the same path, as after a mount is gone
        fs::remove_file(&root)?;
        fs::create_dir(&root)?;
        assert!(matches!(
            safe.refuse_replaced(),
            Err(DirError::Replaced { .. })
        ));
        Ok(())
    }

    #[test]
    fn a_taken_name_keeps_its_file_and_leaves_no_temporary_file() -> Result<()> {
        let base = TestTempDir::new("pinned-dir-publish")?;
        let dir = PinnedDir::open_or_create(&base.join("root"))?;
        dir.write_and_publish_no_replace_0600(".new", "key", b"first")?;
        assert!(matches!(
            dir.write_and_publish_no_replace_0600(".new", "key", b"second"),
            Err(DirError::Exists(path)) if path == dir.path().join("key")
        ));
        assert_eq!(fs::read(dir.path().join("key"))?, b"first");
        assert_eq!(dir.read_dir_names()?, ["key"]);

        // Without its temporary file, the error names both files.
        let gone = dir.create_new_file(".new")?;
        assert!(dir.unlink_child(".new")?);
        assert!(matches!(
            gone.publish(&dir, "other"),
            Err(DirError::Publish { from, to, source })
                if from.ends_with(".new") && to.ends_with("other") && source.kind() == ErrorKind::NotFound
        ));
        Ok(())
    }

    #[test]
    fn what_others_can_read_and_what_is_too_long_is_refused() -> Result<()> {
        let base = TestTempDir::new("pinned-dir-owner-only")?;
        let safe = PinnedDir::open_or_create(&base.join("root"))?;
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
            PinnedDir::open(safe.path(), OtherModes::Refused),
            Err(DirError::Mode { mode: 0o750, .. })
        ));
        Ok(())
    }

    #[test]
    fn a_symlink_is_never_followed() -> Result<()> {
        let base = TestTempDir::new("pinned-dir-symlinks")?;
        let root = base.join("root");
        let safe = PinnedDir::open_or_create(&root)?;

        // Symlink as child file rejected on read
        let outside = base.join("outside-target");
        fs::write(&outside, b"secret")?;
        symlink(&outside, root.join("link.bin"))?;
        assert!(safe.open_regular_file_readonly("link.bin").is_err());

        // Symlink as root rejected
        let root_link = base.join("root-link");
        symlink(&root, &root_link)?;
        assert!(matches!(
            PinnedDir::open(&root_link, OtherModes::Allowed),
            Err(DirError::Io { .. })
        ));

        // Also with a slash at the end, and if it leads nowhere yet
        let leads_to = base.join("not-there");
        let dangling = base.join("dangling");
        symlink(&leads_to, &dangling)?;
        assert!(PinnedDir::open_or_create(&dangling.join("")).is_err());
        assert!(PinnedDir::open_or_create(&root_link.join("")).is_err());
        assert!(!leads_to.exists());

        // Neither as a folder, nor as the name of a new file
        symlink(&outside, root.join("taken"))?;
        symlink(base.path(), root.join("folder"))?;
        assert!(safe.open_child_dir("folder", OtherModes::Allowed).is_err());
        assert!(matches!(
            safe.create_new_file("taken"),
            Err(DirError::Exists(_))
        ));
        assert!(matches!(
            safe.write_and_publish_no_replace_0600(".new", "taken", b"new"),
            Err(DirError::Exists(path)) if path.ends_with("taken")
        ));
        assert_eq!(fs::read(&outside)?, b"secret");
        Ok(())
    }

    #[test]
    fn fullfsync_fallback_matches_notsup_and_opnotsupp_only() {
        assert!(should_fallback_fullfsync_to_fsync(Errno::NOTSUP));
        assert!(should_fallback_fullfsync_to_fsync(Errno::OPNOTSUPP));
        assert!(!should_fallback_fullfsync_to_fsync(Errno::IO));
        assert!(!should_fallback_fullfsync_to_fsync(Errno::INVAL));
        assert!(!should_fallback_fullfsync_to_fsync(Errno::BADF));
    }

    #[tokio::test]
    async fn the_new_file_of_a_cancelled_task_is_removed() -> Result<()> {
        let root = temp_dir("create-cancel");
        let safe = PinnedDir::open_or_create(root.path())?;
        let tmp = safe.ensure_child_dir_0700(".tmp")?;

        let (created_tx, created_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        let tmp_clone = tmp.clone();
        let handle = tokio::task::spawn_blocking(move || {
            let new_file = tmp_clone.create_new_file("cancelled.part");
            assert!(created_tx.send(()).is_ok());
            assert!(release_rx.recv().is_ok());
            // Dropping `JoinHandle` drops `new_file` inside the runtime once this closure returns.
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
            new_file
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

        // The signal can come a moment before the file is removed, because the returned file is dropped last.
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
    fn missing_folders_are_created_and_synced() -> Result<()> {
        let base = temp_dir("multi-level-root");
        let deep = base.join("lvl1").join("lvl2").join("store_root");
        let safe = PinnedDir::open_or_create(&deep)?;
        let meta = fs::symlink_metadata(&deep)?;
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
        assert_eq!(safe.path(), deep.as_path());

        // Reject relative / parent components.
        assert!(matches!(
            PinnedDir::open_or_create(&base.join("a/../b")),
            Err(DirError::DotComponents(_))
        ));
        assert!(matches!(
            PinnedDir::open_or_create(Path::new("a/b")),
            Err(DirError::Relative(_))
        ));

        // Non-root: unreadable parent directory (0300 allows mkdir, blocks openat(O_RDONLY))
        // and an unsynced folder can be lost in a power cut.
        if fs::metadata(base.path())?.uid() != 0 {
            let unreadable_parent = base.join("unreadable-parent");
            fs::create_dir_all(&unreadable_parent)?;
            fs::set_permissions(&unreadable_parent, fs::Permissions::from_mode(0o300))?;
            let child = unreadable_parent.join("child_root");
            let first = PinnedDir::open_or_create(&child);
            let second = PinnedDir::open_or_create(&child);
            fs::set_permissions(&unreadable_parent, fs::Permissions::from_mode(0o700))?;
            assert!(
                first.is_err() && second.is_err(),
                "a folder that cannot be synced must be an error, also at the next try"
            );
            assert!(!child.exists());
        }

        Ok(())
    }

    #[test]
    fn several_can_create_the_same_folder_at_once() -> Result<()> {
        let base = TestTempDir::new("pinned-dir-at-once")?;
        (0..20).for_each(|round| {
            let path = base.join(format!("{round}/above/root"));
            let start = std::sync::Barrier::new(4);
            std::thread::scope(|scope| {
                (0..4).for_each(|_| {
                    scope.spawn(|| {
                        start.wait();
                        let opened = PinnedDir::open_or_create(&path);
                        assert!(opened.is_ok(), "{opened:?}");
                    });
                });
            });
        });
        Ok(())
    }

    #[test]
    fn a_folder_that_was_there_keeps_its_mode_until_the_caller_has_checked_it() -> Result<()> {
        let base = TestTempDir::new("pinned-dir-mode")?;
        let existing = base.join("existing");
        fs::create_dir(&existing)?;
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o755))?;
        let mode = || anyhow::Ok(fs::metadata(&existing)?.permissions().mode() & 0o777);
        let dir = PinnedDir::open_or_create(&existing)?;
        assert_eq!(mode()?, 0o755);
        dir.ensure_mode_0700()?;
        assert_eq!(mode()?, 0o700);
        Ok(())
    }

    #[test]
    fn what_is_missing_is_told_from_other_errors() -> Result<()> {
        let base = TestTempDir::new("pinned-dir-missing")?;
        let dir = PinnedDir::open_or_create(&base.join("root"))?;
        let missing = PinnedDir::open(&base.join("other"), OtherModes::Allowed);
        assert!(missing.is_err_and(|err| err.is_missing()));
        assert!(
            dir.open_child_dir_optional("folder", OtherModes::Refused)?
                .is_none()
        );
        assert!(!dir.child_exists_lstat("folder")?);
        assert!(!dir.rmdir_child("folder")?);

        dir.ensure_child_dir_0700("folder")?;
        assert!(dir.child_exists_lstat("folder")?);
        assert!(dir.rmdir_child("folder")?);
        assert!(!dir.path().join("folder").exists());

        // No folder can be made below a file.
        fs::write(dir.path().join("file"), b"")?;
        let below = PinnedDir::open_or_create(&dir.path().join("file/store"));
        assert!(below.is_err_and(|err| !err.is_missing()));
        Ok(())
    }

    #[test]
    fn an_error_names_the_entry_and_not_only_its_folder() -> Result<()> {
        let base = TestTempDir::new("pinned-dir-errors")?;
        let dir = PinnedDir::open_or_create(&base.join("root"))?;
        dir.ensure_child_dir_0700("full")?
            .write_and_publish_no_replace_0600(".new", "file", b"")?;
        let full = dir.path().join("full");
        assert!(matches!(dir.rmdir_child("full"), Err(DirError::Io { path, .. }) if path == full));
        assert!(matches!(
            dir.open_regular_file_readonly("full"),
            Err(DirError::NotRegularFile(path)) if path == full
        ));
        Ok(())
    }

    #[test]
    fn a_file_is_replaced_completely_or_not_at_all() -> Result<()> {
        let base = TestTempDir::new("pinned-dir-replace")?;
        let dir = PinnedDir::open_or_create(&base.join("root"))?;
        dir.write_and_publish_no_replace_0600(".new", "key", b"old")?;
        let replace = |checked: Result<(), DirError>| {
            dir.write_and_replace_atomic_0600(".lock", "key", b"new", || checked)
        };
        let saved = || anyhow::Ok((fs::read(dir.path().join("key"))?, dir.read_dir_names()?));

        assert!(replace(Err(DirError::Exists("check".into()))).is_err());
        assert_eq!(saved()?, (b"old".to_vec(), vec!["key".to_owned()]));
        let lock = dir.create_new_file(".lock")?;
        assert!(matches!(replace(Ok(())), Err(DirError::Exists(path)) if path.ends_with(".lock")));
        drop(lock);
        replace(Ok(()))?;
        assert_eq!(saved()?, (b"new".to_vec(), vec!["key".to_owned()]));
        Ok(())
    }
}
