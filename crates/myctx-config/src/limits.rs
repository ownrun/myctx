//! The limits of single settings. A value outside its limit does not get past reading the file.

use std::time::Duration;

use jiff::fmt::friendly::SpanPrinter;
use myctx_blobs::options::{MIN_CHUNKS_PER_PART, MIN_PROVIDER_MAX_PART_BYTES};
use nutype::nutype;

use crate::duration::deserialize_duration;

/// The connections to the database that one pool may open.
#[nutype(
    const_fn,
    validate(with = u32_within::<1, NO_MAX>, error = NumberOutsideLimit),
    derive(Debug, Clone, Copy, Deserialize)
)]
pub struct PoolConnections(u32);

#[nutype(
    const_fn,
    validate(with = usize_within::<1, 100>, error = NumberOutsideLimit),
    derive(Debug, Clone, Copy, Deserialize)
)]
pub struct ConnectedAccountsPerUser(usize);

#[nutype(
    const_fn,
    validate(with = u32_within::<1, 500>, error = NumberOutsideLimit),
    derive(Debug, Clone, Copy, Deserialize)
)]
pub struct InitialMessages(u32);

#[nutype(
    const_fn,
    validate(with = usize_within::<65_536, NO_MAX>, error = NumberOutsideLimit),
    derive(Debug, Clone, Copy, Deserialize)
)]
pub struct MessageBytes(usize);

/// The MCP requests that run at once.
#[nutype(
    const_fn,
    validate(with = usize_within::<1, NO_MAX>, error = NumberOutsideLimit),
    derive(Debug, Clone, Copy, Deserialize)
)]
pub struct ConcurrentRequests(usize);

/// The links to files that are open at once.
#[nutype(
    const_fn,
    validate(with = usize_within::<1, NO_MAX>, error = NumberOutsideLimit),
    derive(Debug, Clone, Copy, Deserialize)
)]
pub struct OpenLinks(usize);

/// The largest file.
#[nutype(
    const_fn,
    validate(with = u64_within::<1, NO_MAX>, error = NumberOutsideLimit),
    derive(Debug, Clone, Copy, Deserialize)
)]
pub struct BlobBytes(u64);

/// The largest file that fits into one call of a tool.
#[nutype(
    const_fn,
    validate(with = usize_within::<1, NO_MAX>, error = NumberOutsideLimit),
    derive(Debug, Clone, Copy, Deserialize)
)]
pub struct DirectUploadBytes(usize);

#[nutype(
    const_fn,
    validate(with = usize_within::<1, NO_MAX>, error = NumberOutsideLimit),
    derive(Debug, Clone, Copy, Deserialize)
)]
pub struct ConcurrentTransfers(usize);

#[nutype(
    const_fn,
    validate(with = usize_within::<1, 100>, error = NumberOutsideLimit),
    derive(Debug, Clone, Copy, Deserialize)
)]
pub struct OpenUploads(usize);

/// A file up to this size goes to S3 in one request, from memory.
#[nutype(
    const_fn,
    validate(with = u64_within::<1, 16_777_216>, error = NumberOutsideLimit),
    derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)
)]
pub struct UploadCutoff(u64);

/// S3 wants parts of 5 MiB to 5 GiB. The column `chunks_per_part` has the same limit.
#[nutype(
    const_fn,
    validate(with = u32_within::<{ MIN_CHUNKS_PER_PART as u64 }, 5119>, error = NumberOutsideLimit),
    derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)
)]
pub struct ChunksPerPart(u32);

/// The largest part that a provider takes. The fewest chunks of a part must fit into it.
#[nutype(
    const_fn,
    validate(with = u64_within::<MIN_PROVIDER_MAX_PART_BYTES, NO_MAX>, error = NumberOutsideLimit),
    derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)
)]
pub struct ProviderPartBytes(u64);

#[nutype(
    const_fn,
    validate(with = seconds::<MINUTE, DAY>, error = TimeOutsideLimit),
    derive(Debug, Clone, Copy, Deserialize)
)]
pub struct PollInterval(#[serde(deserialize_with = "deserialize_duration")] Duration);

/// Well below a minute: after that time without a look, a worker with another model takes over the queue for vectors.
#[nutype(
    const_fn,
    validate(with = seconds::<1, 30>, error = TimeOutsideLimit),
    derive(Debug, Clone, Copy, Deserialize)
)]
pub struct WorkerPollInterval(#[serde(deserialize_with = "deserialize_duration")] Duration);

#[nutype(
    const_fn,
    validate(with = seconds::<1, NO_MAX>, error = TimeOutsideLimit),
    derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)
)]
pub struct SessionIdleTtl(#[serde(deserialize_with = "deserialize_duration")] Duration);

#[nutype(
    const_fn,
    validate(with = seconds::<1, NO_MAX>, error = TimeOutsideLimit),
    derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)
)]
pub struct SessionAbsoluteTtl(#[serde(deserialize_with = "deserialize_duration")] Duration);

#[nutype(
    const_fn,
    validate(with = seconds::<1, NO_MAX>, error = TimeOutsideLimit),
    derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)
)]
pub struct EligibilityRecheckTtl(#[serde(deserialize_with = "deserialize_duration")] Duration);

#[nutype(
    const_fn,
    validate(with = seconds::<1, NO_MAX>, error = TimeOutsideLimit),
    derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)
)]
pub struct FreshAuthTtl(#[serde(deserialize_with = "deserialize_duration")] Duration);

/// Anyone holding a download token can use it, so it must not live long.
#[nutype(
    const_fn,
    validate(with = seconds::<1, HOUR>, error = TimeOutsideLimit),
    derive(Debug, Clone, Copy, Deserialize)
)]
pub struct DownloadTtl(#[serde(deserialize_with = "deserialize_duration")] Duration);

/// The database counts it in whole seconds.
#[nutype(
    const_fn,
    validate(with = seconds::<1, NO_MAX>, error = TimeOutsideLimit),
    derive(Debug, Clone, Copy, Deserialize)
)]
pub struct UploadTtl(#[serde(deserialize_with = "deserialize_duration")] Duration);

/// Without any time, each request would end before its answer.
#[nutype(
    const_fn,
    validate(with = more_than_zero, error = TimeOutsideLimit),
    derive(Debug, Clone, Copy, Deserialize)
)]
pub struct RequestTimeout(#[serde(deserialize_with = "deserialize_duration")] Duration);

#[nutype(
    const_fn,
    validate(with = seconds::<MINUTE, { 7 * DAY }>, error = TimeOutsideLimit),
    derive(Debug, Clone, Copy, Deserialize)
)]
pub struct MultipartSessionTtl(#[serde(deserialize_with = "deserialize_duration")] Duration);

#[nutype(
    const_fn,
    validate(with = more_than_zero, error = TimeOutsideLimit),
    derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)
)]
pub struct S3RequestTimeout(#[serde(deserialize_with = "deserialize_duration")] Duration);

#[nutype(
    const_fn,
    validate(with = more_than_zero, error = TimeOutsideLimit),
    derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)
)]
pub struct S3ConnectTimeout(#[serde(deserialize_with = "deserialize_duration")] Duration);

/// PostgreSQL counts in milliseconds, and 0 lets a statement run without a limit. So a shorter
/// time must not become 0. PostgreSQL also refuses more than 24 days, but only when a request starts.
#[nutype(
    const_fn,
    validate(with = zero_or_up_to_a_day, error = TimeOutsideLimit),
    derive(Debug, Clone, Copy, Deserialize)
)]
pub struct StatementTimeout(#[serde(deserialize_with = "deserialize_duration")] Duration);

const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;
const NO_MAX: u64 = u64::MAX;

// The texts end with a full stop, because `nutype` puts another sentence after them.
#[derive(Debug, thiserror::Error)]
pub enum NumberOutsideLimit {
    #[error("must be at least {min}, not {entered}.")]
    TooSmall { min: u64, entered: u64 },
    #[error("must be between {min} and {max}, not {entered}.")]
    NotBetween { min: u64, max: u64, entered: u64 },
}

#[derive(Debug, thiserror::Error)]
pub enum TimeOutsideLimit {
    #[error("must be at least {}, not {}.", readable(.min), readable(.entered))]
    TooShort { min: Duration, entered: Duration },
    #[error("must be between {} and {}, not {}.", readable(.min), readable(.max), readable(.entered))]
    NotBetween {
        min: Duration,
        max: Duration,
        entered: Duration,
    },
    #[error("must be more than 0, not 0s.")]
    Zero,
    #[error("must be between {} and {}, or 0s for no limit, not {}.", readable(.min), readable(.max), readable(.entered))]
    NotBetweenOrZero {
        min: Duration,
        max: Duration,
        entered: Duration,
    },
}

const fn within(min: u64, max: u64, entered: u64) -> Result<(), NumberOutsideLimit> {
    if min <= entered && entered <= max {
        Ok(())
    } else if max == NO_MAX {
        Err(NumberOutsideLimit::TooSmall { min, entered })
    } else {
        Err(NumberOutsideLimit::NotBetween { min, max, entered })
    }
}

// One for each type of number, because a `const fn` cannot convert a generic one.
const fn u32_within<const MIN: u64, const MAX: u64>(n: &u32) -> Result<(), NumberOutsideLimit> {
    within(MIN, MAX, *n as u64)
}

const fn u64_within<const MIN: u64, const MAX: u64>(n: &u64) -> Result<(), NumberOutsideLimit> {
    within(MIN, MAX, *n)
}

const fn usize_within<const MIN: u64, const MAX: u64>(n: &usize) -> Result<(), NumberOutsideLimit> {
    within(MIN, MAX, *n as u64)
}

const fn seconds<const MIN: u64, const MAX: u64>(
    entered: &Duration,
) -> Result<(), TimeOutsideLimit> {
    let min = Duration::from_secs(MIN);
    let max = Duration::from_secs(MAX);
    let entered = *entered;
    let long_enough = entered.as_nanos() >= min.as_nanos();
    if MAX == NO_MAX {
        if long_enough {
            Ok(())
        } else {
            Err(TimeOutsideLimit::TooShort { min, entered })
        }
    } else if long_enough && entered.as_nanos() <= max.as_nanos() {
        Ok(())
    } else {
        Err(TimeOutsideLimit::NotBetween { min, max, entered })
    }
}

const fn more_than_zero(entered: &Duration) -> Result<(), TimeOutsideLimit> {
    if entered.is_zero() {
        Err(TimeOutsideLimit::Zero)
    } else {
        Ok(())
    }
}

const fn zero_or_up_to_a_day(entered: &Duration) -> Result<(), TimeOutsideLimit> {
    let min = Duration::from_millis(1);
    let max = Duration::from_secs(DAY);
    let entered = *entered;
    if entered.is_zero()
        || (min.as_nanos() <= entered.as_nanos() && entered.as_nanos() <= max.as_nanos())
    {
        Ok(())
    } else {
        Err(TimeOutsideLimit::NotBetweenOrZero { min, max, entered })
    }
}

/// `7d` instead of `168h`, but one day stays `24h`.
pub(crate) fn readable(time: &Duration) -> String {
    let days = time.as_secs() / DAY;
    if days > 1 && *time == Duration::from_secs(days * DAY) {
        format!("{days}d")
    } else {
        SpanPrinter::new().unsigned_duration_to_string(time)
    }
}

/// Only for a `const`, such as a default: there, a value outside its limit does not compile.
#[expect(
    clippy::panic,
    reason = "in a `const` it stops the compiler, not the server"
)]
pub(crate) const fn unwrap_in_const<T: Copy, E>(value: &Result<T, E>) -> T {
    match value {
        Ok(value) => *value,
        Err(_) => panic!("outside its limit"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_unit_smaller_than_the_limit_does_not_round() {
        assert!(StatementTimeout::try_new(Duration::from_micros(999)).is_err());
        assert!(S3RequestTimeout::try_new(Duration::from_nanos(1)).is_ok());
    }

    #[test]
    fn a_time_without_an_upper_limit_may_be_very_long() {
        assert!(SessionIdleTtl::try_new(Duration::MAX).is_ok());
        assert!(PollInterval::try_new(Duration::MAX).is_err());
    }
}
