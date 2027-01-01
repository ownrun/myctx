//! Which records are needed to read a part of a file?

use crate::sizes::{
    LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES, LCB2_MAX_PLAINTEXT_BYTES,
    LCB2_RECORD_OVERHEAD_BYTES, lcb2_chunks, lcb2_ciphertext_len,
};

/// Why a part of a file cannot be read. It is about the question and not about the file.
#[derive(Debug, thiserror::Error)]
pub enum RangeError {
    #[error("plaintext_len {0} is more than {max}", max = LCB2_MAX_PLAINTEXT_BYTES)]
    TooLong(u64),
    #[error("invalid byte range for 0-byte LCB2 blob")]
    OfEmpty,
    #[error("range start {start} >= plaintext_len {plaintext_len}")]
    Start { start: u64, plaintext_len: u64 },
    #[error("range end {end} < start {start}")]
    End { start: u64, end: u64 },
}

/// Computed `LCB2` record-slice plan for an HTTP `Range` or full-object read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lcb2RangePlan {
    pub(crate) plaintext_len: u64,
    pub total_ct_len: u64,
    pub(crate) num_chunks: u64,
    pub(crate) last_rec_len: usize,
    pub(crate) content_length: u64,
    pub(crate) c_first: u64,
    pub(crate) c_last: u64,
    pub(crate) skip_first: usize,
    pub(crate) take_last: usize,
    pub ct_start: u64,
    pub ct_end: u64,
    pub(crate) reads_all_chunks: bool,
}

impl Lcb2RangePlan {
    /// Whether the range is the whole contents.
    pub fn is_whole_file(&self) -> bool {
        self.content_length == self.plaintext_len
    }

    /// Expected number of ciphertext payload bytes to fetch (`ct_end - ct_start + 1`).
    pub fn expected_payload_bytes(&self) -> u64 {
        self.ct_end - self.ct_start + 1
    }

    /// Expected length of encrypted record `idx` in bytes.
    pub(crate) fn record_len(&self, idx: u64) -> usize {
        if idx + 1 == self.num_chunks {
            self.last_rec_len
        } else {
            LCB2_FULL_RECORD_BYTES as usize
        }
    }
}

/// Compute the exact O(1) `LCB2` ciphertext fetch range and chunk bounds for `(start, end_inclusive)`.
pub(crate) fn plan_lcb2_range(
    plaintext_len: u64,
    start: u64,
    end_inclusive: Option<u64>,
) -> Result<Lcb2RangePlan, RangeError> {
    let total_ct_len =
        lcb2_ciphertext_len(plaintext_len).ok_or(RangeError::TooLong(plaintext_len))?;
    let num_chunks = lcb2_chunks(plaintext_len);
    let last_rec_len =
        (total_ct_len - LCB2_FOOTER_BYTES - (num_chunks - 1) * LCB2_FULL_RECORD_BYTES) as usize;

    if plaintext_len == 0 {
        if start != 0 || end_inclusive.is_some() {
            return Err(RangeError::OfEmpty);
        }
        return Ok(Lcb2RangePlan {
            plaintext_len: 0,
            total_ct_len,
            num_chunks,
            last_rec_len,
            content_length: 0,
            c_first: 0,
            c_last: 0,
            skip_first: 0,
            take_last: 0,
            ct_start: 0,
            ct_end: LCB2_RECORD_OVERHEAD_BYTES - 1,
            reads_all_chunks: true,
        });
    }

    if start >= plaintext_len {
        return Err(RangeError::Start {
            start,
            plaintext_len,
        });
    }
    let last = plaintext_len - 1;
    let end = end_inclusive.map_or(last, |end| end.min(last));
    if end < start {
        return Err(RangeError::End { start, end });
    }
    let content_length = end - start + 1;
    let c_first = start / LCB2_CHUNK_BYTES;
    let c_last = end / LCB2_CHUNK_BYTES;
    let skip_first = (start % LCB2_CHUNK_BYTES) as usize;
    let take_last = ((end % LCB2_CHUNK_BYTES) + 1) as usize;
    // Neither can overflow: there are at most `u32::MAX` records.
    let ct_start = c_first * LCB2_FULL_RECORD_BYTES;
    let ct_end = if c_last + 1 == num_chunks {
        total_ct_len - LCB2_FOOTER_BYTES - 1
    } else {
        (c_last + 1) * LCB2_FULL_RECORD_BYTES - 1
    };
    let reads_all_chunks = c_first == 0 && c_last + 1 == num_chunks;

    Ok(Lcb2RangePlan {
        plaintext_len,
        total_ct_len,
        num_chunks,
        last_rec_len,
        content_length,
        c_first,
        c_last,
        skip_first,
        take_last,
        ct_start,
        ct_end,
        reads_all_chunks,
    })
}

#[cfg(test)]
mod tests {
    use anyhow::Result;

    use super::*;

    #[test]
    fn a_range_needs_only_the_records_that_it_touches() -> Result<()> {
        // 10 MiB single byte: bytes=0-0 -> c 0..=0, ct 0..=1_048_615
        let p1 = plan_lcb2_range(10_485_760, 0, Some(0))?;
        assert_eq!(p1.total_ct_len, 10_486_320);
        assert_eq!((p1.c_first, p1.c_last), (0, 0));
        assert_eq!((p1.ct_start, p1.ct_end), (0, 1_048_615));
        assert_eq!((p1.skip_first, p1.take_last), (0, 1));
        assert!(!p1.reads_all_chunks);

        // 10 MiB cross-chunk: bytes=1048575-1048576 -> c 0..=1, ct 0..=2_097_231
        let p2 = plan_lcb2_range(10_485_760, 1_048_575, Some(1_048_576))?;
        assert_eq!((p2.c_first, p2.c_last), (0, 1));
        assert_eq!((p2.ct_start, p2.ct_end), (0, 2_097_231));
        assert_eq!(p2.expected_payload_bytes(), 2_097_232);
        assert_eq!((p2.skip_first, p2.take_last), (1_048_575, 1));
        assert!(!p2.reads_all_chunks);

        // 2_500_000 suffix 100 bytes: 2499900..=2499999 -> c 2..=2, ct 2097232..=2500119
        let p3 = plan_lcb2_range(2_500_000, 2_499_900, Some(2_499_999))?;
        assert_eq!(p3.total_ct_len, 2_500_280);
        assert_eq!((p3.c_first, p3.c_last), (2, 2));
        assert_eq!((p3.ct_start, p3.ct_end), (2_097_232, 2_500_119));
        assert!(!p3.reads_all_chunks);

        // Exact 1 MiB full: c 0..=0, ct 0..=1_048_615, reads_all_chunks = true
        let p4 = plan_lcb2_range(1_048_576, 0, None)?;
        assert_eq!(p4.total_ct_len, 1_048_776);
        assert_eq!((p4.c_first, p4.c_last), (0, 0));
        assert_eq!((p4.ct_start, p4.ct_end), (0, 1_048_615));
        assert!(p4.reads_all_chunks);

        // 0-byte full: c 0..=0, ct 0..=39, reads_all_chunks = true
        let p5 = plan_lcb2_range(0, 0, None)?;
        assert_eq!(p5.total_ct_len, 200);
        assert_eq!((p5.ct_start, p5.ct_end), (0, 39));
        assert!(p5.reads_all_chunks);

        // An end after the file means its last byte
        let p6 = plan_lcb2_range(10, 3, Some(99))?;
        assert_eq!(p6.content_length, 7);

        // All chunks are read for a part of a small file too
        assert!(p6.reads_all_chunks && !p6.is_whole_file());
        assert!(p4.is_whole_file() && p5.is_whole_file());
        assert!(plan_lcb2_range(10, 0, Some(9))?.is_whole_file());

        // Past EOF rejected
        assert!(matches!(
            plan_lcb2_range(2_500_000, 2_500_000, Some(2_500_099)),
            Err(RangeError::Start { .. })
        ));
        assert!(matches!(
            plan_lcb2_range(2_500_000, 2, Some(1)),
            Err(RangeError::End { .. })
        ));
        assert!(matches!(
            plan_lcb2_range(0, 0, Some(0)),
            Err(RangeError::OfEmpty)
        ));
        Ok(())
    }
}
