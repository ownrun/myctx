use myctx_types::BlobId;
use sha2::{Digest as _, Sha256};

use crate::key_file::VerifiedKey;
use crate::lcb2::{FileKey, LCB2_CHUNK_BYTES, Lcb2Error, RecordSealer, lcb2_ciphertext_len};

/// Divides the contents of a file into chunks and encrypts them: a whole file, or one part of an upload.
///
/// The record of the last chunk is marked, so a full chunk waits here until another byte follows or the contents end.
/// Nobody has to know the size before. Only [`Self::finish`] makes a file that can be opened.
///
/// It has no `Debug`, because that would show the contents.
pub struct Lcb2Encryptor {
    sealer: RecordSealer,
    /// At most one chunk.
    pending: Vec<u8>,
}

impl Lcb2Encryptor {
    /// Starts a file with a new key.
    pub fn new(key: VerifiedKey, blob_id: BlobId) -> Result<Self, Lcb2Error> {
        Self::resume(key, blob_id, FileKey::generate(), 0, Sha256::new())
    }

    /// Goes on with a file at `next_chunk`. `hasher` has read all chunks before it.
    pub fn resume(
        key: VerifiedKey,
        blob_id: BlobId,
        file_key: FileKey,
        next_chunk: u32,
        hasher: Sha256,
    ) -> Result<Self, Lcb2Error> {
        Ok(Self {
            sealer: RecordSealer::resume(key, blob_id, file_key, next_chunk, hasher)?,
            pending: Vec::new(),
        })
    }

    /// Appends the record of each full chunk that another byte follows.
    pub fn push(&mut self, contents: &[u8], out: &mut Vec<u8>) -> Result<(), Lcb2Error> {
        let chunk_len = LCB2_CHUNK_BYTES as usize;
        let mut rest = contents;
        if !self.pending.is_empty() {
            let room = chunk_len - self.pending.len();
            let (first, others) = contents.split_at(contents.len().min(room));
            self.pending.extend_from_slice(first);
            if others.is_empty() {
                return Ok(());
            }
            self.seal_pending(out)?;
            rest = others;
        }
        let (full_chunks, last) =
            rest.split_at(rest.len().saturating_sub(1) / chunk_len * chunk_len);
        full_chunks
            .chunks(chunk_len)
            .try_for_each(|chunk| self.sealer.seal(chunk, out))?;
        self.pending.extend_from_slice(last);
        Ok(())
    }

    /// Appends the record of a full chunk now, because the caller knows that more contents follow. If then none come,
    /// [`Self::finish`] and [`Self::finish_part`] fail.
    pub fn more_follows(&mut self, out: &mut Vec<u8>) -> Result<(), Lcb2Error> {
        if self.pending.len() as u64 == LCB2_CHUNK_BYTES {
            self.seal_pending(out)?;
        }
        Ok(())
    }

    /// Ends a part that others follow. It must end with a full chunk. Returns the hash for [`Self::resume`].
    pub fn finish_part(mut self, out: &mut Vec<u8>) -> Result<Sha256, Lcb2Error> {
        self.seal_pending(out)?;
        Ok(self.sealer.into_hasher())
    }

    /// Ends the file with its last record and the footer. Returns the SHA-256 of all contents.
    pub fn finish(self, out: &mut Vec<u8>) -> Result<[u8; 32], Lcb2Error> {
        self.sealer.finish(&self.pending, out)
    }

    fn seal_pending(&mut self, out: &mut Vec<u8>) -> Result<(), Lcb2Error> {
        self.sealer.seal(&self.pending, out)?;
        self.pending.clear();
        Ok(())
    }
}

/// Encrypt an in-memory plaintext buffer into a complete `LCB2` object (`records || 160B footer`).
/// Returns `(ciphertext, plaintext_sha256)`.
pub fn encrypt_lcb2_bytes(
    plaintext: &[u8],
    key: &VerifiedKey,
    blob_id: BlobId,
) -> Result<(Vec<u8>, [u8; 32]), Lcb2Error> {
    let plaintext_len = plaintext.len() as u64;
    let expected_ct_len =
        lcb2_ciphertext_len(plaintext_len).ok_or(Lcb2Error::TooLong(plaintext_len))?;
    let mut out = Vec::with_capacity(usize::try_from(expected_ct_len).unwrap_or(0));
    let mut encryptor = Lcb2Encryptor::new(key.clone(), blob_id)?;
    encryptor.push(plaintext, &mut out)?;
    let plaintext_sha256 = encryptor.finish(&mut out)?;
    debug_assert_eq!(out.len() as u64, expected_ct_len);
    Ok((out, plaintext_sha256))
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use rstest::rstest;

    use super::*;
    use crate::lcb2::LCB2_FULL_RECORD_BYTES;
    use crate::lcb2::tests::{fixed_file_key, fixed_key, test_blob_id, write_again};
    use crate::upload_state::{deserialize_sha256_checkpoint, serialize_sha256_checkpoint};

    const MIB: usize = 1 << 20;

    /// Chunks in another order would give other bytes.
    fn contents(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    fn new_file() -> Result<Lcb2Encryptor> {
        Ok(Lcb2Encryptor::new(fixed_key()?, test_blob_id()?)?)
    }

    #[rstest]
    fn a_file_has_the_same_bytes_in_pieces_of_any_size(
        #[values(0, 1, MIB - 1, MIB, MIB + 1, 2 * MIB, 2 * MIB + 1, 3 * MIB + 77)] len: usize,
        #[values(65_536, 65_537, MIB, MIB + 1, 2 * MIB, 4 * MIB)] piece: usize,
    ) -> Result<()> {
        let contents = contents(len);
        let (mut encryptor, mut file) = (new_file()?, Vec::new());
        contents.chunks(piece).try_for_each(|piece| {
            encryptor.push(piece, &mut file)?;
            encryptor.push(&[], &mut file)?;
            assert!(encryptor.pending.len() <= MIB);
            anyhow::Ok(())
        })?;
        let sha256 = encryptor.finish(&mut file)?;
        assert_eq!(sha256[..], Sha256::digest(&contents)[..]);
        assert!(file == write_again(&file, &contents)?);
        Ok(())
    }

    /// Between two parts there is only what an upload saves.
    #[rstest]
    fn parts_give_the_same_bytes_as_a_whole_file(
        #[values(1, 2 * MIB, 2 * MIB + 1, 4 * MIB, 5 * MIB + 5)] len: usize,
        #[values(65_537, MIB, 3 * MIB)] piece: usize,
        #[values(false, true)] says_that_more_follows: bool,
    ) -> Result<()> {
        const CHUNKS_PER_PART: usize = 2;
        let contents = contents(len);
        let mut file = Vec::new();
        let mut checkpoint = serialize_sha256_checkpoint(&Sha256::new());
        let parts: Vec<_> = contents.chunks(CHUNKS_PER_PART * MIB).collect();
        parts.iter().enumerate().try_for_each(|(index, part)| {
            let mut encryptor = Lcb2Encryptor::resume(
                fixed_key()?,
                test_blob_id()?,
                fixed_file_key()?,
                (index * CHUNKS_PER_PART) as u32,
                deserialize_sha256_checkpoint(&checkpoint)?,
            )?;
            let mut left = part.len();
            part.chunks(piece).try_for_each(|piece| {
                encryptor.push(piece, &mut file)?;
                left -= piece.len();
                if says_that_more_follows && left > 0 {
                    encryptor.more_follows(&mut file)?;
                }
                anyhow::Ok(())
            })?;
            if index + 1 == parts.len() {
                encryptor.finish(&mut file)?;
            } else {
                checkpoint = serialize_sha256_checkpoint(&encryptor.finish_part(&mut file)?);
            }
            anyhow::Ok(())
        })?;
        assert!(file == write_again(&file, &contents)?);
        Ok(())
    }

    #[test]
    fn a_full_chunk_waits_unless_more_follows() -> Result<()> {
        let (mut encryptor, mut out) = (new_file()?, Vec::new());
        encryptor.push(&contents(MIB - 1), &mut out)?;
        encryptor.more_follows(&mut out)?;
        encryptor.push(&[1], &mut out)?;
        assert!(out.is_empty());
        encryptor.more_follows(&mut out)?;
        assert_eq!(out.len() as u64, LCB2_FULL_RECORD_BYTES);
        Ok(())
    }

    #[test]
    fn contents_that_end_too_early_make_no_file() -> Result<()> {
        let nothing_followed = |out: &mut Vec<u8>| -> Result<Lcb2Encryptor> {
            let mut encryptor = new_file()?;
            encryptor.push(&contents(MIB), out)?;
            encryptor.more_follows(out)?;
            Ok(encryptor)
        };
        let mut out = Vec::new();
        let finished = nothing_followed(&mut out)?.finish(&mut out);
        assert!(matches!(finished, Err(Lcb2Error::EmptyLastChunk)));
        let finished = nothing_followed(&mut out)?.finish_part(&mut out);
        assert!(matches!(finished, Err(Lcb2Error::ChunkNotFull(0))));

        let mut encryptor = new_file()?;
        encryptor.push(&contents(MIB + 5), &mut out)?;
        let finished = encryptor.finish_part(&mut out);
        assert!(matches!(finished, Err(Lcb2Error::ChunkNotFull(5))));
        assert_eq!(out.len() as u64, 3 * LCB2_FULL_RECORD_BYTES);
        Ok(())
    }
}
