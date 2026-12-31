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

/// The later one of the two, or `None` if one of them is not valid.
fn later_of(modified: (i128, i128), changed: (i128, i128)) -> Option<SystemTime> {
    let modified = checked_unix_timestamp(modified.0, modified.1)?;
    let changed = checked_unix_timestamp(changed.0, changed.1)?;
    Some(modified.max(changed))
}

/// The later one of `mtime` and `ctime`.
pub fn checked_stat_effective_timestamp(st: &Stat) -> Option<SystemTime> {
    later_of(
        (st.st_mtime.into(), st.st_mtime_nsec.into()),
        (st.st_ctime.into(), st.st_ctime_nsec.into()),
    )
}

/// The later one of `mtime` and `ctime`.
pub fn checked_metadata_effective_timestamp(meta: &fs::Metadata) -> Option<SystemTime> {
    later_of(
        (meta.mtime().into(), meta.mtime_nsec().into()),
        (meta.ctime().into(), meta.ctime_nsec().into()),
    )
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

    /// A file that was put into the folder with its old time is still new there.
    #[test]
    fn the_later_time_counts_and_both_must_be_valid() {
        let (old, new) = ((1_000, 0), (2_000, 7));
        let expected = checked_unix_timestamp(2_000, 7);
        assert_eq!(later_of(old, new), expected);
        assert_eq!(later_of(new, old), expected);
        assert_eq!(later_of(new, (-1, 0)), None);
        assert_eq!(later_of((-1, 0), new), None);
    }
}
