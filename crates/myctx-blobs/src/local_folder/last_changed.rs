//! When was a file of a local store last changed? The clean-up keeps a file if it cannot tell.

use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::time::{Duration, SystemTime};

use rustix::fs::Stat;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_timestamp_rejects_negative_and_overflow() {
        assert!(checked_unix_timestamp(-1, 0).is_none());
        assert!(checked_unix_timestamp(100, -1).is_none());
        assert!(checked_unix_timestamp(100, 1_000_000_000).is_none());
        assert!(checked_unix_timestamp(i128::from(u64::MAX), 0).is_none());
        let valid = checked_unix_timestamp(1_700_000_000, 500);
        assert!(valid.is_some());
    }
}
