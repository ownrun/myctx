mod dir;
mod overlap;

#[cfg(all(test, unix))]
mod tests;

#[cfg(unix)]
pub use dir::{
    DirError, SafeDir, SafeEntryGuard, checked_stat_effective_timestamp,
    create_root_dir_0700_and_sync_parent, open_or_create_root_dir_and_sync_parent, sync_fd,
};
pub use dir::{PublishMethod, checked_metadata_effective_timestamp, invalid_timestamp_sentinel};
#[cfg(unix)]
pub use overlap::{
    OverlapError, validate_local_store_dirfd_overlaps, validate_opened_local_store_dirfd_overlaps,
    validate_pre_create_local_store_dirfd_overlaps,
};
