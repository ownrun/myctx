//! Contents become an encrypted file, at once or in pieces.

use myctx_types::{BlobId, Sha256Hex};
use sha2::{Digest as _, Sha256};

use crate::chunk_records::{
    FileKey, StreamKey, append_lcb2_record, build_record_aad, derive_lcb2_stream_key,
};
use crate::error::Lcb2Error;
use crate::footer::seal_lcb2_footer;
use crate::sizes::{LCB2_CHUNK_BYTES, lcb2_ciphertext_len};
use crate::store_keys::VerifiedKey;
use crate::upload_state::{
    CheckpointError, SHA256_CHECKPOINT_BYTES, deserialize_sha256_checkpoint,
    serialize_sha256_checkpoint, unwrap_file_key,
};

/// What an encrypted file contains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentsSummary {
    pub plaintext_len: u64,
    pub plaintext_sha256_hex: Sha256Hex,
}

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
        Ok(Self {
            sealer: RecordSealer::resume(key, blob_id, FileKey::generate(), 0, Sha256::new())?,
            pending: Vec::new(),
        })
    }

    /// Goes on with an upload in parts at `next_chunk`. `wrapped_file_key` is from
    /// [`new_wrapped_file_key`](crate::new_wrapped_file_key) for the same file and size. `checkpoint` is what
    /// [`Self::finish_part`] returned for the part before. At the first chunk, a new hash starts without it.
    pub fn resume(
        key: VerifiedKey,
        blob_id: BlobId,
        total_size_bytes: u64,
        wrapped_file_key: &[u8],
        next_chunk: u32,
        checkpoint: Option<&[u8]>,
    ) -> Result<Self, Lcb2Error> {
        let file_key = unwrap_file_key(&key, blob_id, total_size_bytes, wrapped_file_key)?;
        let hasher = if next_chunk == 0 {
            Sha256::new()
        } else {
            deserialize_sha256_checkpoint(checkpoint.ok_or(CheckpointError::Missing)?)?
        };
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

    /// Ends a part that others follow. It must end with a full chunk. Returns the unfinished hash for
    /// [`Self::resume`].
    pub fn finish_part(
        mut self,
        out: &mut Vec<u8>,
    ) -> Result<[u8; SHA256_CHECKPOINT_BYTES], Lcb2Error> {
        self.seal_pending(out)?;
        Ok(serialize_sha256_checkpoint(&self.sealer.hasher))
    }

    /// Ends the file with its last record and the footer.
    pub fn finish(self, out: &mut Vec<u8>) -> Result<ContentsSummary, Lcb2Error> {
        self.sealer.finish(&self.pending, out)
    }

    fn seal_pending(&mut self, out: &mut Vec<u8>) -> Result<(), Lcb2Error> {
        self.sealer.seal(&self.pending, out)?;
        self.pending.clear();
        Ok(())
    }
}

/// Encrypts the chunks of one file in their order, and keeps the hash of its contents.
///
/// Only [`Self::finish`] marks a record as the last one and makes the footer, and nothing can follow it. So a file
/// that was cut off never looks complete.
#[derive(Debug)]
struct RecordSealer {
    key: VerifiedKey,
    blob_id: BlobId,
    file_key: FileKey,
    stream_key: StreamKey,
    next_chunk: u32,
    hasher: Sha256,
}

impl RecordSealer {
    /// Goes on with a file at `next_chunk`. `hasher` has read all chunks before it.
    fn resume(
        key: VerifiedKey,
        blob_id: BlobId,
        file_key: FileKey,
        next_chunk: u32,
        hasher: Sha256,
    ) -> Result<Self, Lcb2Error> {
        let stream_key = derive_lcb2_stream_key(&file_key, blob_id)?;
        Ok(Self {
            key,
            blob_id,
            file_key,
            stream_key,
            next_chunk,
            hasher,
        })
    }

    /// Appends the record of a full chunk that another one follows.
    fn seal(&mut self, chunk: &[u8], out: &mut Vec<u8>) -> Result<(), Lcb2Error> {
        if chunk.len() as u64 != LCB2_CHUNK_BYTES {
            return Err(Lcb2Error::ChunkNotFull(chunk.len()));
        }
        let following = self
            .next_chunk
            .checked_add(1)
            .ok_or_else(|| Lcb2Error::TooLong(self.plaintext_len(chunk)))?;
        self.append(chunk, false, out)?;
        self.next_chunk = following;
        Ok(())
    }

    /// Appends the last record and the footer. The last chunk has at least one byte, except in an empty file.
    fn finish(mut self, chunk: &[u8], out: &mut Vec<u8>) -> Result<ContentsSummary, Lcb2Error> {
        if chunk.is_empty() && self.next_chunk > 0 {
            return Err(Lcb2Error::EmptyLastChunk);
        }
        let plaintext_len = self.plaintext_len(chunk);
        self.append(chunk, true, out)?;
        let plaintext_sha256 = self.hasher.finalize().into();
        let footer = seal_lcb2_footer(
            &self.key,
            self.blob_id,
            plaintext_len,
            &self.file_key,
            &plaintext_sha256,
        )?;
        out.extend_from_slice(&footer);
        Ok(ContentsSummary {
            plaintext_len,
            plaintext_sha256_hex: Sha256Hex::try_from_bytes(plaintext_sha256)?,
        })
    }

    /// The size of the file if `chunk` is its last one.
    fn plaintext_len(&self, chunk: &[u8]) -> u64 {
        u64::from(self.next_chunk) * LCB2_CHUNK_BYTES + chunk.len() as u64
    }

    fn append(&mut self, chunk: &[u8], is_final: bool, out: &mut Vec<u8>) -> Result<(), Lcb2Error> {
        let aad = build_record_aad(
            self.key.store_id,
            self.key.gen_id,
            self.blob_id,
            self.next_chunk,
            is_final,
        );
        append_lcb2_record(&self.stream_key, &aad, chunk, out)?;
        self.hasher.update(chunk);
        Ok(())
    }
}

/// Encrypts a whole file that is in memory.
pub fn encrypt_lcb2_bytes(
    plaintext: &[u8],
    key: &VerifiedKey,
    blob_id: BlobId,
) -> Result<(Vec<u8>, ContentsSummary), Lcb2Error> {
    let plaintext_len = plaintext.len() as u64;
    let expected_ct_len =
        lcb2_ciphertext_len(plaintext_len).ok_or(Lcb2Error::TooLong(plaintext_len))?;
    let mut out = Vec::with_capacity(usize::try_from(expected_ct_len).unwrap_or(0));
    let mut encryptor = Lcb2Encryptor::new(key.clone(), blob_id)?;
    encryptor.push(plaintext, &mut out)?;
    let summary = encryptor.finish(&mut out)?;
    debug_assert_eq!(out.len() as u64, expected_ct_len);
    Ok((out, summary))
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use rstest::rstest;

    use super::*;
    use crate::fixed_values::{fixed_file_key, fixed_key, test_blob_id, write_again};
    use crate::sizes::{LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES};
    use crate::upload_state::{WrappedFileKeyError, new_wrapped_file_key, wrap_file_key};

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
        let summary = encryptor.finish(&mut file)?;
        assert_eq!(summary.plaintext_len, len as u64);
        assert_eq!(
            summary.plaintext_sha256_hex,
            Sha256Hex::try_from_bytes(Sha256::digest(&contents).into())?
        );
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
        let (key, blob_id) = (fixed_key()?, test_blob_id()?);
        let size = len as u64;
        let wrapped = wrap_file_key(&key, blob_id, size, &fixed_file_key()?)?;
        let mut checkpoint = None;
        let parts: Vec<_> = contents.chunks(CHUNKS_PER_PART * MIB).collect();
        parts.iter().enumerate().try_for_each(|(index, part)| {
            let mut encryptor = Lcb2Encryptor::resume(
                key.clone(),
                blob_id,
                size,
                &wrapped,
                (index * CHUNKS_PER_PART) as u32,
                checkpoint.as_ref().map(<[u8; 106]>::as_slice),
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
                checkpoint = Some(encryptor.finish_part(&mut file)?);
            }
            anyhow::Ok(())
        })?;
        assert!(file == write_again(&file, &contents)?);
        Ok(())
    }

    #[test]
    fn a_part_goes_on_only_with_the_key_of_its_upload_and_a_hash_state_that_can_be_read()
    -> Result<()> {
        let (key, blob_id) = (fixed_key()?, test_blob_id()?);
        let size = 3 * LCB2_CHUNK_BYTES;
        let wrapped = new_wrapped_file_key(&key, blob_id, size)?;
        let resume = |size, next_chunk, checkpoint| {
            Lcb2Encryptor::resume(key.clone(), blob_id, size, &wrapped, next_chunk, checkpoint)
                .err()
        };
        let damaged = [0xFF; SHA256_CHECKPOINT_BYTES];

        // Nothing was hashed before the first chunk, so nobody looks at the saved hash.
        assert!(resume(size, 0, None).is_none());
        assert!(resume(size, 0, Some(&damaged[..])).is_none());
        assert!(matches!(
            resume(size, 2, None),
            Some(Lcb2Error::Checkpoint(CheckpointError::Missing))
        ));
        assert!(matches!(
            resume(size, 2, Some(&damaged[..])),
            Some(Lcb2Error::Checkpoint(CheckpointError::Version(0xFFFF)))
        ));
        assert!(matches!(
            resume(size + 1, 0, None),
            Some(Lcb2Error::WrappedFileKey(WrappedFileKeyError::CannotOpen(
                _
            )))
        ));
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

    fn fixed_sealer() -> Result<RecordSealer> {
        Ok(RecordSealer::resume(
            fixed_key()?,
            test_blob_id()?,
            fixed_file_key()?,
            0,
            Sha256::new(),
        )?)
    }

    #[rstest]
    #[case::empty(0)]
    #[case::one_byte_less(1_048_575)]
    #[case::one_byte_more(1_048_577)]
    fn only_the_last_chunk_may_have_another_size(#[case] length: usize) -> Result<()> {
        let mut out = Vec::new();
        assert!(matches!(
            fixed_sealer()?.seal(&vec![0; length], &mut out),
            Err(Lcb2Error::ChunkNotFull(found)) if found == length
        ));
        assert!(out.is_empty());
        Ok(())
    }

    /// A part of an upload that failed can be sent again with other contents.
    #[test]
    fn a_chunk_that_is_sealed_again_gets_another_nonce() -> Result<()> {
        let seal = || -> Result<Vec<u8>> {
            let mut out = Vec::new();
            fixed_sealer()?.finish(b"x", &mut out)?;
            Ok(out)
        };
        let (first, second) = (seal()?, seal()?);
        assert_ne!(first[..24], second[..24]);
        let footer = first.len() - LCB2_FOOTER_BYTES as usize;
        assert_ne!(
            first[footer + 52..footer + 76],
            second[footer + 52..footer + 76]
        );
        Ok(())
    }

    #[test]
    fn a_file_never_ends_with_an_empty_chunk_after_others() -> Result<()> {
        let (mut sealer, mut out) = (fixed_sealer()?, Vec::new());
        sealer.seal(&vec![0; LCB2_CHUNK_BYTES as usize], &mut out)?;
        assert!(matches!(
            sealer.finish(&[], &mut out),
            Err(Lcb2Error::EmptyLastChunk)
        ));
        assert_eq!(out.len() as u64, LCB2_FULL_RECORD_BYTES);
        Ok(())
    }
}
