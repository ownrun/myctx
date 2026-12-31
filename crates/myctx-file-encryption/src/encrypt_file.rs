//! Contents become an encrypted file, at once or in pieces.

use anyhow::Context as _;
use myctx_types::blob::BlobError;
use myctx_types::{BlobId, Sha256Hex};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::chunk_records::{
    FileKey, StreamKey, append_lcb2_record, build_record_aad, derive_lcb2_stream_key,
};
use crate::error::Lcb2Error;
use crate::footer::seal_lcb2_footer;
use crate::sizes::{
    LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES, STREAM_READ_CHUNK_BYTES,
    lcb2_ciphertext_len,
};
use crate::store_keys::VerifiedKey;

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

    /// The hash of all chunks until now.
    fn into_hasher(self) -> Sha256 {
        self.hasher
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

    /// Appends the last record and the footer. The last chunk has at least one byte, except in an empty file. Returns
    /// the SHA-256 of the contents.
    fn finish(mut self, chunk: &[u8], out: &mut Vec<u8>) -> Result<[u8; 32], Lcb2Error> {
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
        Ok(plaintext_sha256)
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

/// Final summary emitted by [`LimitedLcb2Encryptor::finish`] and [`encrypt_lcb2_stream_to_writer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lcb2EncryptedStreamSummary {
    pub plaintext_len: u64,
    pub ciphertext_len: u64,
    pub plaintext_sha256_hex: Sha256Hex,
}

/// An [`Lcb2Encryptor`] for a whole file with a size limit.
pub struct LimitedLcb2Encryptor {
    encryptor: Lcb2Encryptor,
    max_bytes: u64,
    plaintext_len: u64,
}

impl LimitedLcb2Encryptor {
    pub fn new(key: VerifiedKey, blob_id: BlobId, max_bytes: u64) -> Result<Self, BlobError> {
        Ok(Self {
            encryptor: Lcb2Encryptor::new(key, blob_id).map_err(anyhow::Error::from)?,
            max_bytes,
            plaintext_len: 0,
        })
    }

    /// Like [`Lcb2Encryptor::push`]. Refuses `data` if the file would be larger than the limit.
    pub fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), BlobError> {
        let plaintext_len = self.plaintext_len.saturating_add(data.len() as u64);
        if plaintext_len > self.max_bytes {
            return Err(BlobError::PayloadTooLarge(format!(
                "File exceeds maximum allowed size of {} bytes.",
                self.max_bytes
            )));
        }
        if lcb2_ciphertext_len(plaintext_len).is_none() {
            return Err(BlobError::PayloadTooLarge(
                "File exceeds LCB2 maximum plaintext size.".to_string(),
            ));
        }
        self.encryptor
            .push(data, out)
            .context("LCB2 record encryption failed")?;
        self.plaintext_len = plaintext_len;
        Ok(())
    }

    /// Like [`Lcb2Encryptor::finish`].
    pub fn finish(self, out: &mut Vec<u8>) -> Result<Lcb2EncryptedStreamSummary, BlobError> {
        let plaintext_sha256 = self
            .encryptor
            .finish(out)
            .context("sealing the end of the LCB2 file failed")?;
        Ok(Lcb2EncryptedStreamSummary {
            plaintext_len: self.plaintext_len,
            ciphertext_len: lcb2_ciphertext_len(self.plaintext_len)
                .context("LCB2 file is too long")?,
            plaintext_sha256_hex: Sha256Hex::try_new(hex::encode(plaintext_sha256))
                .context("invalid computed sha256 hex")?,
        })
    }
}

/// Stream plaintext from `reader` through [`LimitedLcb2Encryptor`] into `writer` with O(1) RAM.
pub async fn encrypt_lcb2_stream_to_writer<R, W>(
    mut reader: R,
    mut writer: W,
    key: VerifiedKey,
    blob_id: BlobId,
    max_bytes: u64,
) -> Result<Lcb2EncryptedStreamSummary, BlobError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut encryptor = LimitedLcb2Encryptor::new(key, blob_id, max_bytes)?;
    let mut read_buf = vec![0u8; STREAM_READ_CHUNK_BYTES];
    let mut ct_buf =
        Vec::with_capacity(LCB2_FULL_RECORD_BYTES as usize + LCB2_FOOTER_BYTES as usize);

    loop {
        let n = reader.read(&mut read_buf).await.map_err(BlobError::Io)?;
        if n == 0 {
            break;
        }
        encryptor.push(&read_buf[..n], &mut ct_buf)?;
        if !ct_buf.is_empty() {
            writer.write_all(&ct_buf).await.map_err(BlobError::Io)?;
            ct_buf.clear();
        }
    }

    let summary = encryptor.finish(&mut ct_buf)?;
    if !ct_buf.is_empty() {
        writer.write_all(&ct_buf).await.map_err(BlobError::Io)?;
        ct_buf.clear();
    }
    writer.flush().await.map_err(BlobError::Io)?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use rstest::rstest;

    use super::*;
    use crate::fixed_values::{fixed_file_key, fixed_key, test_blob_id, write_again};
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

    #[tokio::test]
    async fn a_stream_becomes_a_whole_file() -> Result<()> {
        let contents = contents(2 * MIB + 123);
        let mut file = Vec::new();
        let summary = encrypt_lcb2_stream_to_writer(
            &contents[..],
            &mut file,
            fixed_key()?,
            test_blob_id()?,
            contents.len() as u64,
        )
        .await?;
        assert!(file == write_again(&file, &contents)?);
        assert_eq!(summary.plaintext_len, contents.len() as u64);
        assert_eq!(summary.ciphertext_len, file.len() as u64);
        assert_eq!(
            summary.plaintext_sha256_hex.as_str(),
            hex::encode(Sha256::digest(&contents))
        );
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
