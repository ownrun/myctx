//! Which bytes of an object to read, and which ones S3 says it sent.

use std::fmt;

use crate::error::S3Error;

/// Which bytes of an object to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteRange {
    /// From the first to the last, both included, of an object that has `total` bytes.
    Span { first: u64, last: u64, total: u64 },
    /// So many at the end of an object of any size.
    Last(u64),
}

impl ByteRange {
    /// So many at the end of an object that has `total` bytes.
    pub fn last_of(count: u64, total: u64) -> Self {
        Self::Span {
            first: total.saturating_sub(count),
            last: total.saturating_sub(1),
            total,
        }
    }

    /// Whether S3 sent exactly these bytes. Without a `length`, it did not say how many it sends.
    pub(crate) fn is(self, found: ContentRangeHeader, length: Option<u64>) -> bool {
        let sent = found.end_inclusive - found.start + 1;
        length.is_none_or(|length| length == sent)
            && match self {
                Self::Span { first, last, total } => {
                    (found.start, found.end_inclusive, found.total) == (first, last, total)
                }
                Self::Last(count) => sent == count && found.end_inclusive + 1 == found.total,
            }
    }
}

/// The value of the header `Range`.
impl fmt::Display for ByteRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Span { first, last, .. } => write!(f, "bytes={first}-{last}"),
            Self::Last(count) => write!(f, "bytes=-{count}"),
        }
    }
}

/// Parsed HTTP `Content-Range: bytes <start>-<end>/<total>` header from S3 `206` responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentRangeHeader {
    pub start: u64,
    pub end_inclusive: u64,
    pub total: u64,
}

impl ContentRangeHeader {
    pub fn parse(raw: &str) -> Result<Self, S3Error> {
        let rest = raw
            .trim()
            .strip_prefix("bytes ")
            .ok_or_else(|| S3Error::Protocol(format!("invalid Content-Range header: {raw:?}")))?;
        let (span, total_s) = rest
            .split_once('/')
            .ok_or_else(|| S3Error::Protocol(format!("invalid Content-Range header: {raw:?}")))?;
        let (start_s, end_s) = span
            .split_once('-')
            .ok_or_else(|| S3Error::Protocol(format!("invalid Content-Range header: {raw:?}")))?;
        let start = start_s.trim().parse::<u64>().map_err(|_not_a_number| {
            S3Error::Protocol(format!("invalid Content-Range start: {raw:?}"))
        })?;
        let end_inclusive = end_s.trim().parse::<u64>().map_err(|_not_a_number| {
            S3Error::Protocol(format!("invalid Content-Range end: {raw:?}"))
        })?;
        let total = total_s.trim().parse::<u64>().map_err(|_not_a_number| {
            S3Error::Protocol(format!("invalid Content-Range total: {raw:?}"))
        })?;
        if end_inclusive < start || end_inclusive >= total {
            return Err(S3Error::Protocol(format!(
                "inconsistent Content-Range bounds: {raw:?}"
            )));
        }
        Ok(Self {
            start,
            end_inclusive,
            total,
        })
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::whole_file("bytes 0-9/10", Some((0, 9, 10)))]
    #[case::last_byte("bytes 9-9/10", Some((9, 9, 10)))]
    #[case::end_after_the_file("bytes 0-10/10", None)]
    #[case::end_before_the_start("bytes 5-4/10", None)]
    #[case::no_range("bytes */10", None)]
    #[case::no_unit("0-9/10", None)]
    fn a_content_range_must_fit_together(
        #[case] raw: &str,
        #[case] expected: Option<(u64, u64, u64)>,
    ) {
        let read = ContentRangeHeader::parse(raw).ok();
        assert_eq!(read.map(|r| (r.start, r.end_inclusive, r.total)), expected);
    }

    #[rstest]
    #[case::these_bytes("bytes 2-5/16", Some(4), true)]
    #[case::no_length("bytes 2-5/16", None, true)]
    #[case::another_start("bytes 1-5/16", None, false)]
    #[case::another_end("bytes 2-6/16", None, false)]
    #[case::another_size_of_the_object("bytes 2-5/17", Some(4), false)]
    #[case::another_length("bytes 2-5/16", Some(5), false)]
    fn a_span_must_be_what_was_asked_for(
        #[case] sent: &str,
        #[case] length: Option<u64>,
        #[case] expected: bool,
    ) -> Result<(), S3Error> {
        let wanted = ByteRange::Span {
            first: 2,
            last: 5,
            total: 16,
        };
        assert_eq!(
            wanted.is(ContentRangeHeader::parse(sent)?, length),
            expected
        );
        Ok(())
    }

    #[rstest]
    #[case::the_end("bytes 12-15/16", Some(4), true)]
    #[case::the_whole_object("bytes 0-3/4", Some(4), true)]
    #[case::not_the_end("bytes 11-14/16", Some(4), false)]
    #[case::a_smaller_object("bytes 0-2/3", Some(3), false)]
    fn the_last_bytes_must_be_at_the_end(
        #[case] sent: &str,
        #[case] length: Option<u64>,
        #[case] expected: bool,
    ) -> Result<(), S3Error> {
        let found = ContentRangeHeader::parse(sent)?;
        assert_eq!(ByteRange::Last(4).is(found, length), expected);
        Ok(())
    }
}
