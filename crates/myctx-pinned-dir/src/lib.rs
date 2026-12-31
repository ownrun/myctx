//! How do we change files in a folder, so that nothing leads us out of it?
//!
//! Never knows: What the folder and its files are for.
//!
//! [`PinnedDir`] is an open folder. Everything in it is opened by a single name, starting from the open folder and not
//! from its path, and never through a symbolic link. So no file elsewhere is read or changed if somebody replaces the
//! folder or a file by a link. To read such a file is an error.
//!
//! This is only true inside the folder. The path to it may contain links, except for its last part, so the caller has to
//! trust the path.
//!
//! If the folder itself is replaced, the work goes on in the old one. Only [`PinnedDir::verify_mount_identity`] notices
//! that, and the caller has to call it.
//!
//! [`PinnedDir::write_and_publish_no_replace_0600`] and [`PinnedDir::write_and_replace_atomic_0600`] give a new file its
//! name only when it is complete and safe from a power cut. Whoever writes a temporary file and publishes it with another
//! function has to call [`sync_fd`] before.
//!
//! It uses files, but no network. It logs only what it cannot return, such as a temporary file that it could not delete.

mod pinned_dir;

pub use pinned_dir::{
    DirError, DirIdentity, OpenedOrCreatedRootDir, PinnedDir, PublishMethod, RemoveOnDrop,
    create_root_dir_0700_and_sync_parent, open_or_create_root_dir_and_sync_parent, sync_fd,
};
