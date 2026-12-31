//! How long are the parts of an encrypted file, and the whole file?

/// Fixed plaintext chunk size for `LCB2` encrypted records (`2^20` = 1 MiB).
pub const LCB2_CHUNK_BYTES: u64 = 1_048_576;

/// Per-record AEAD overhead for `LCB2` (`24` B nonce + `16` B Poly1305 tag).
pub(crate) const LCB2_RECORD_OVERHEAD_BYTES: u64 = 40;

/// Full encrypted record byte length for `LCB2` (`LCB2_CHUNK_BYTES + LCB2_RECORD_OVERHEAD_BYTES`).
pub const LCB2_FULL_RECORD_BYTES: u64 = LCB2_CHUNK_BYTES + LCB2_RECORD_OVERHEAD_BYTES;

/// Fixed authenticated EOF footer length for `LCB2` (`160` bytes).
pub const LCB2_FOOTER_BYTES: u64 = 160;

/// XChaCha20-Poly1305 extended nonce length (`24` bytes).
pub const LCB2_NONCE_BYTES: usize = 24;

/// Maximum number of `LCB2` records (`u32::MAX`, `chunk_idx` in `0..num_chunks`).
const LCB2_MAX_CHUNKS: u64 = u32::MAX as u64;

/// Maximum plaintext byte length representable in `LCB2` (`(2^32 - 1) * 1 MiB`).
pub const LCB2_MAX_PLAINTEXT_BYTES: u64 = LCB2_MAX_CHUNKS * LCB2_CHUNK_BYTES;

/// Read buffer size for streaming `LCB2` encryption (`64 KiB` keeps RAM O(1)).
pub(crate) const STREAM_READ_CHUNK_BYTES: usize = 64 * 1024;

/// How many chunks a file of this size has. An empty file has one too.
pub fn lcb2_chunks(plaintext_len: u64) -> u64 {
    plaintext_len.div_ceil(LCB2_CHUNK_BYTES).max(1)
}

/// Compute exact total `LCB2` ciphertext object length `L_c` for a plaintext byte length `L_p`.
/// Returns `None` if `plaintext_len` exceeds `LCB2_MAX_PLAINTEXT_BYTES`.
pub fn lcb2_ciphertext_len(plaintext_len: u64) -> Option<u64> {
    if plaintext_len > LCB2_MAX_PLAINTEXT_BYTES {
        return None;
    }
    let overhead = lcb2_chunks(plaintext_len) * LCB2_RECORD_OVERHEAD_BYTES;
    Some(plaintext_len + overhead + LCB2_FOOTER_BYTES)
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::empty(0, Some(200))]
    #[case::one_byte(1, Some(201))]
    #[case::exact_1mib(1_048_576, Some(1_048_776))]
    #[case::one_mib_plus_one(1_048_577, Some(1_048_817))]
    #[case::two_point_five_mb(2_500_000, Some(2_500_280))]
    #[case::ten_mib(10_485_760, Some(10_486_320))]
    #[case::max_plaintext(LCB2_MAX_PLAINTEXT_BYTES, Some(LCB2_MAX_PLAINTEXT_BYTES + LCB2_MAX_CHUNKS * 40 + 160))]
    #[case::above_max_plaintext(LCB2_MAX_PLAINTEXT_BYTES + 1, None)]
    fn an_encrypted_file_has_40_bytes_more_for_each_chunk_and_160_at_the_end(
        #[case] pt: u64,
        #[case] expected: Option<u64>,
    ) {
        assert_eq!(lcb2_ciphertext_len(pt), expected);
    }
}
