//! An encrypted file, or a range of it, becomes its contents again, and nobody gets a chunk that was not checked.

use std::future::Future;
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::pin::Pin;

use anyhow::Context as _;
use bytes::Bytes;
use futures_util::{TryStreamExt as _, stream};
use myctx_types::blob::BlobError;
use myctx_types::{BlobId, GenerationId, Sha256Hex, StoreId};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio_util::io::StreamReader;

use crate::byte_ranges::{Lcb2RangePlan, plan_lcb2_range};
use crate::chunk_records::{
    StreamKey, build_record_aad, decrypt_lcb2_record, derive_lcb2_stream_key,
};
use crate::error::Lcb2Error;
use crate::footer::{
    AuthenticatedLcb2Footer, Lcb2FooterHeader, open_lcb2_footer, open_lcb2_footer_with_lookup,
};
use crate::sizes::{LCB2_FOOTER_BYTES, LCB2_RECORD_OVERHEAD_BYTES, STREAM_READ_CHUNK_BYTES};
use crate::store_keys::{RecoveryKey, StoreKeys};

/// Decrypts the records of one file, or of a range of it, in their order.
///
/// Whoever reads the whole file gets its last chunk only if the hash of all chunks is the one in the footer.
#[derive(Debug)]
pub struct RecordOpener {
    header: Lcb2FooterHeader,
    stream_key: StreamKey,
    plan: Lcb2RangePlan,
    next_index: u64,
    hasher: Option<Sha256>,
    plaintext_sha256: [u8; 32],
}

/// The record that [`RecordOpener::open`] wants next.
#[derive(Debug, Clone, Copy)]
pub struct NextRecord {
    pub index: u64,
    pub len: usize,
}

impl RecordOpener {
    /// For the records of `plan`, which was made for the size in this footer.
    pub fn new(footer: &AuthenticatedLcb2Footer, plan: Lcb2RangePlan) -> Result<Self, Lcb2Error> {
        Ok(Self {
            header: footer.header,
            stream_key: derive_lcb2_stream_key(&footer.file_key, footer.header.blob_id)?,
            plan,
            next_index: plan.c_first,
            hasher: plan.is_full_span.then(Sha256::new),
            plaintext_sha256: footer.plaintext_sha256,
        })
    }

    /// For all records of the file.
    pub fn whole(footer: &AuthenticatedLcb2Footer) -> Result<Self, Lcb2Error> {
        let plaintext_len = footer.header.plaintext_len;
        let plan = plan_lcb2_range(plaintext_len, 0, None)
            .map_err(|_too_long| Lcb2Error::TooLong(plaintext_len))?;
        Self::new(footer, plan)
    }

    /// `None` after the last record.
    pub fn next_record(&self) -> Option<NextRecord> {
        (self.next_index <= self.plan.c_last).then(|| NextRecord {
            index: self.next_index,
            len: self.plan.record_len(self.next_index),
        })
    }

    /// Decrypts the next record.
    pub fn open(&mut self, record: &[u8]) -> Result<Vec<u8>, Lcb2Error> {
        let NextRecord { index, .. } = self
            .next_record()
            .filter(|next| next.len == record.len())
            .ok_or(Lcb2Error::RecordsEnd)?;
        let is_final = index + 1 == self.plan.num_chunks;
        let aad = build_record_aad(
            self.header.store_id,
            self.header.gen_id,
            self.header.blob_id,
            u32::try_from(index)
                .map_err(|_out_of_range| Lcb2Error::TooLong(self.plan.plaintext_len))?,
            is_final,
        );
        let chunk = decrypt_lcb2_record(&self.stream_key, &aad, record).map_err(|source| {
            Lcb2Error::Record {
                index,
                source: Box::new(source),
            }
        })?;
        self.next_index += 1;
        if let Some(hasher) = &mut self.hasher {
            hasher.update(&chunk);
            if is_final {
                let sha256: [u8; 32] = hasher.finalize_reset().into();
                if !bool::from(sha256.ct_eq(&self.plaintext_sha256)) {
                    return Err(Lcb2Error::DamagedContents);
                }
            }
        }
        Ok(chunk)
    }
}

/// Decrypt and completely authenticate an in-memory `LCB2` object (used by small-object single-trip
/// `GET` fast path so every record and whole-object SHA-256 are verified before sending headers).
pub fn decrypt_lcb2_bytes(
    ciphertext: &[u8],
    keys: &StoreKeys,
    expected_blob_id: BlobId,
    expected_size: Option<u64>,
    expected_sha256: Option<&Sha256Hex>,
) -> Result<(Vec<u8>, AuthenticatedLcb2Footer), Lcb2Error> {
    let total_ct_len = ciphertext.len() as u64;
    if total_ct_len < LCB2_RECORD_OVERHEAD_BYTES + LCB2_FOOTER_BYTES {
        return Err(Lcb2Error::TooShort(total_ct_len));
    }

    let footer_offset = ciphertext.len() - LCB2_FOOTER_BYTES as usize;
    let footer = open_lcb2_footer(
        &ciphertext[footer_offset..],
        keys,
        expected_blob_id,
        total_ct_len,
        expected_size,
        expected_sha256,
    )?;

    let mut opener = RecordOpener::whole(&footer)?;
    let mut rest = &ciphertext[..footer_offset];
    let mut plaintext =
        Vec::with_capacity(usize::try_from(footer.header.plaintext_len).unwrap_or(0));
    std::iter::from_fn(|| {
        let next = opener.next_record()?;
        let Some((record, after)) = rest.split_at_checked(next.len) else {
            return Some(Err(Lcb2Error::RecordsEnd));
        };
        rest = after;
        Some(opener.open(record))
    })
    .try_for_each(|chunk| {
        plaintext.extend_from_slice(&chunk?);
        Ok::<_, Lcb2Error>(())
    })?;
    Ok((plaintext, footer))
}

/// Summary returned by standalone offline `decrypt_lcb2_reader_to_writer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredBlobInfo {
    pub store_id: StoreId,
    pub gen_id: GenerationId,
    pub blob_id: BlobId,
    pub plaintext_len: u64,
    pub plaintext_sha256_hex: String,
}

/// Standalone O(1)-RAM offline `LCB2` decryptor for `recover-blob`.
///
/// Seeks to the trailing 160-byte EOF footer, authenticates `store_id`, `blob_id`, `gen_id`,
/// `plaintext_len`, and exact ciphertext length bijection, then streams records `0..num_chunks`
/// in O(1) RAM while holding back the final record until whole-object SHA-256 matches
/// `footer.plaintext_sha256`. Zero PostgreSQL dependency.
pub fn decrypt_lcb2_reader_to_writer(
    reader: &mut (impl Read + Seek),
    writer: &mut impl Write,
    recovery_key: RecoveryKey,
    expected_blob_id: BlobId,
) -> Result<RecoveredBlobInfo, Lcb2Error> {
    let total_ct_len = reader.seek(SeekFrom::End(0)).map_err(Lcb2Error::Read)?;
    if total_ct_len < LCB2_RECORD_OVERHEAD_BYTES + LCB2_FOOTER_BYTES {
        return Err(Lcb2Error::TooShort(total_ct_len));
    }

    let footer_offset = total_ct_len - LCB2_FOOTER_BYTES;
    reader
        .seek(SeekFrom::Start(footer_offset))
        .map_err(Lcb2Error::Read)?;
    let mut footer_buf = [0u8; LCB2_FOOTER_BYTES as usize];
    reader
        .read_exact(&mut footer_buf)
        .map_err(Lcb2Error::Read)?;

    let RecoveryKey {
        store_id,
        gen_id: found,
        key,
    } = recovery_key;
    // The key is wiped after it opened the end of the file.
    let footer = open_lcb2_footer_with_lookup(
        &footer_buf,
        store_id,
        expected_blob_id,
        move |needed| {
            if needed != found {
                return Err(Lcb2Error::OtherGeneration { needed, found });
            }
            Ok(key)
        },
        total_ct_len,
        None,
        None,
    )?;

    reader.seek(SeekFrom::Start(0)).map_err(Lcb2Error::Read)?;
    let mut opener = RecordOpener::whole(&footer)?;
    // No record is longer than the first one.
    let mut buffer = vec![0u8; opener.next_record().map_or(0, |next| next.len)];
    std::iter::from_fn(|| {
        let NextRecord { index, len } = opener.next_record()?;
        let chunk = reader
            .read_exact(&mut buffer[..len])
            .map_err(|err| Lcb2Error::Record {
                index,
                source: Box::new(Lcb2Error::Read(err)),
            })
            .and_then(|()| opener.open(&buffer[..len]));
        Some(chunk)
    })
    .try_for_each(|chunk| writer.write_all(&chunk?).map_err(Lcb2Error::Write))?;
    writer.flush().map_err(Lcb2Error::Write)?;

    Ok(RecoveredBlobInfo {
        store_id: footer.header.store_id,
        gen_id: footer.header.gen_id,
        blob_id: footer.header.blob_id,
        plaintext_len: footer.header.plaintext_len,
        plaintext_sha256_hex: footer.plaintext_sha256_hex(),
    })
}

/// Result of verifying an encrypted `LCB2` blob (`myctx verify-blobs` and migration readback).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBlobReport {
    pub blob_id: BlobId,
    pub store_id: StoreId,
    pub gen_id: GenerationId,
    pub plaintext_len: u64,
    pub ciphertext_len: u64,
    pub plaintext_sha256_hex: Sha256Hex,
    pub full_payload_verified: bool,
}

/// Reads the records of a file and opens them.
struct RecordReader {
    upstream: Pin<Box<dyn AsyncRead + Send>>,
    opener: RecordOpener,
    buffer: Vec<u8>,
}

impl RecordReader {
    /// The next chunk and its index, or `None` after the last one. Nothing may follow the last record.
    async fn next_chunk(&mut self) -> std::io::Result<Option<(u64, Vec<u8>)>> {
        let Some(NextRecord { index, len }) = self.opener.next_record() else {
            return Ok(None);
        };
        self.upstream
            .read_exact(&mut self.buffer[..len])
            .await
            .map_err(|err| {
                std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    anyhow::Error::from(err).context(format!("truncated LCB2 record {index}")),
                )
            })?;
        let chunk = self
            .opener
            .open(&self.buffer[..len])
            .map_err(|err| std::io::Error::new(ErrorKind::InvalidData, err))?;
        if self.opener.next_record().is_none() && self.upstream.read(&mut [0u8; 1]).await? != 0 {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "LCB2 upstream payload contained unexpected trailing bytes",
            ));
        }
        Ok(Some((index, chunk)))
    }
}

/// Decrypts the records from `plan.ct_start` to `plan.ct_end`, which is all that `upstream` has.
///
/// It yields the exact bytes of the range, each chunk after its record was checked. Whoever reads the whole file gets
/// the last chunk only if the hash of the contents is right. An empty file is checked before this returns, because
/// nobody reads its contents. Opening the footer has compared it with the size and checksum of the caller, if there
/// are any.
pub async fn build_lcb2_decrypt_stream(
    upstream: Pin<Box<dyn AsyncRead + Send>>,
    footer: &AuthenticatedLcb2Footer,
    plan: Lcb2RangePlan,
) -> Result<Pin<Box<dyn AsyncRead + Send>>, BlobError> {
    let blob_id = footer.header().blob_id;
    let opener = RecordOpener::new(footer, plan).map_err(anyhow::Error::from)?;
    // No record is longer than the first one.
    let buffer = vec![0u8; opener.next_record().map_or(0, |next| next.len)];
    let mut records = RecordReader {
        upstream,
        opener,
        buffer,
    };
    if plan.plaintext_len == 0 {
        records
            .next_chunk()
            .await
            .with_context(|| format!("failed reading blob {blob_id}"))?;
    }

    let chunks = stream::try_unfold(records, move |mut records| async move {
        let Some((index, chunk)) = records.next_chunk().await? else {
            return Ok(None);
        };
        let start = if index == plan.c_first {
            plan.skip_first
        } else {
            0
        };
        let end = if index == plan.c_last {
            plan.take_last
        } else {
            chunk.len()
        };
        let wanted = Bytes::from(chunk).slice(start..end);
        Ok(Some((wanted, records)))
    });

    // The caller only sees a reader that fails, so its errors name the file.
    let chunks = chunks.map_err(move |err: std::io::Error| {
        std::io::Error::new(
            err.kind(),
            anyhow::Error::from(err).context(format!("failed reading blob {blob_id}")),
        )
    });
    Ok(Box::pin(StreamReader::new(Box::pin(chunks))))
}

/// Single-pass `LCB2` verification using an already-authenticated footer.
///
/// Captures `VerifiedBlobReport` metadata directly from `footer` so callers never perform a
/// redundant second footer fetch after draining the payload stream.
pub async fn verify_lcb2_blob_with_footer<F, Fut>(
    footer: AuthenticatedLcb2Footer,
    footer_only: bool,
    open_payload: F,
) -> Result<VerifiedBlobReport, BlobError>
where
    F: FnOnce(Lcb2RangePlan) -> Fut,
    Fut: Future<Output = Result<Pin<Box<dyn AsyncRead + Send>>, BlobError>>,
{
    let Lcb2FooterHeader {
        store_id,
        gen_id,
        blob_id,
        plaintext_len,
    } = *footer.header();
    let plan = plan_lcb2_range(plaintext_len, 0, None).context("LCB2 plan error")?;
    let plaintext_sha256_hex =
        Sha256Hex::try_new(footer.plaintext_sha256_hex()).context("invalid footer sha256 hex")?;

    if footer_only {
        return Ok(VerifiedBlobReport {
            blob_id,
            store_id,
            gen_id,
            plaintext_len,
            ciphertext_len: plan.total_ct_len,
            plaintext_sha256_hex,
            full_payload_verified: false,
        });
    }

    let upstream = open_payload(plan).await?;
    let mut reader = build_lcb2_decrypt_stream(upstream, &footer, plan).await?;

    let mut sink = vec![0u8; STREAM_READ_CHUNK_BYTES];
    let mut total_read = 0u64;
    loop {
        let n = reader
            .read(&mut sink)
            .await
            .context("LCB2 verify stream failed")?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
    }
    if total_read != plaintext_len {
        return Err(BlobError::Internal(anyhow::anyhow!(
            "LCB2 verify short read: got {total_read} bytes, expected {plaintext_len}"
        )));
    }

    Ok(VerifiedBlobReport {
        blob_id,
        store_id,
        gen_id,
        plaintext_len,
        ciphertext_len: plan.total_ct_len,
        plaintext_sha256_hex,
        full_payload_verified: true,
    })
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::sync::Arc;

    use anyhow::{Context, Result};
    use rstest::rstest;

    use super::*;
    use crate::encrypt_file::{encrypt_lcb2_bytes, encrypt_lcb2_stream_to_writer};
    use crate::fixed_values::{
        fixed_generation_key, generation_key_from, make_store_keys, test_blob_id, test_store_id,
        write_file,
    };
    use crate::footer::seal_lcb2_footer;
    use crate::sizes::{LCB2_CHUNK_BYTES, LCB2_FULL_RECORD_BYTES, lcb2_ciphertext_len};
    use crate::store_keys::GenerationKey;
    use crate::store_keys::tests::{store_keys, verified_key};

    /// The key of [`write_file`].
    fn fixed_recovery_key() -> Result<RecoveryKey> {
        Ok(RecoveryKey {
            store_id: test_store_id()?,
            gen_id: GenerationId::try_from(7)?,
            key: Arc::new(fixed_generation_key()?),
        })
    }

    #[rstest]
    #[case::empty(0)]
    #[case::one_byte(1)]
    #[case::exact_1mib(1_048_576)]
    #[case::one_mib_plus_one(1_048_577)]
    #[case::two_point_five_mib(2_621_440)]
    fn lcb2_roundtrip_and_offline_recover_sizes(#[case] size: usize) -> Result<()> {
        let store_id = test_store_id()?;
        let blob_id = test_blob_id()?;
        let gen_id = GenerationId::FIRST;
        let generation_key = [0xABu8; 32];
        let key = verified_key(store_id, gen_id, generation_key_from(generation_key)?);
        let keys = store_keys(&key)?;

        let plaintext: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        let (ct, sha) = encrypt_lcb2_bytes(&plaintext, &key, blob_id)?;
        let expected_ct_len =
            lcb2_ciphertext_len(size as u64).context("expected_ct_len must be Some")?;
        assert_eq!(ct.len() as u64, expected_ct_len);
        if size == 0 {
            assert_eq!(ct.len(), 200);
        }

        let sha_hex = hex::encode(sha);
        let (dec, footer) = decrypt_lcb2_bytes(
            &ct,
            &keys,
            blob_id,
            Some(size as u64),
            Some(&Sha256Hex::try_new(&sha_hex)?),
        )?;
        assert_eq!(dec, plaintext);
        assert_eq!(footer.header.plaintext_len, size as u64);

        // Standalone offline recovery reader->writer
        let mut cursor = Cursor::new(ct);
        let mut recovered = Vec::new();
        let key = RecoveryKey {
            store_id,
            gen_id,
            key: Arc::new(generation_key_from(generation_key)?),
        };
        let info = decrypt_lcb2_reader_to_writer(&mut cursor, &mut recovered, key, blob_id)?;
        assert_eq!(recovered, plaintext);
        assert_eq!(info.plaintext_len, size as u64);
        assert_eq!(info.plaintext_sha256_hex, sha_hex);
        Ok(())
    }

    #[test]
    fn lcb2_rejects_tampering_reorder_truncation_extension_and_cross_domain() -> Result<()> {
        let store_id = test_store_id()?;
        let blob_id = test_blob_id()?;
        let gen_id = GenerationId::FIRST;
        let generation_key = [0x5Au8; 32];
        let key = verified_key(store_id, gen_id, generation_key_from(generation_key)?);
        let keys = store_keys(&key)?;

        // 2.2 MiB => 3 records (0, 1, 2)
        let plaintext: Vec<u8> = (0..2_300_000usize).map(|i| (i % 251) as u8).collect();
        let (ct, _sha) = encrypt_lcb2_bytes(&plaintext, &key, blob_id)?;

        // 1. Bit-flip in record 0 ciphertext
        let mut flipped_rec = ct.clone();
        flipped_rec[40] ^= 0x80;
        assert!(matches!(
            decrypt_lcb2_bytes(&flipped_rec, &keys, blob_id, None, None),
            Err(Lcb2Error::Record { index: 0, source }) if matches!(*source, Lcb2Error::DamagedRecord(_))
        ));

        // 2. Bit-flip in footer
        let mut flipped_footer = ct.clone();
        let len = flipped_footer.len();
        flipped_footer[len - 10] ^= 0x01;
        assert!(matches!(
            decrypt_lcb2_bytes(&flipped_footer, &keys, blob_id, None, None),
            Err(Lcb2Error::DamagedFooter(_))
        ));

        // 3. Reorder record 0 and record 1 (identical length R = 1_048_616)
        let r = LCB2_FULL_RECORD_BYTES as usize;
        let mut reordered = ct.clone();
        let rec0 = reordered[0..r].to_vec();
        let rec1 = reordered[r..2 * r].to_vec();
        reordered[0..r].copy_from_slice(&rec1);
        reordered[r..2 * r].copy_from_slice(&rec0);
        assert!(matches!(
            decrypt_lcb2_bytes(&reordered, &keys, blob_id, None, None),
            Err(Lcb2Error::Record { index: 0, source }) if matches!(*source, Lcb2Error::DamagedRecord(_))
        ));

        // 4. Truncation (drop 1 byte)
        assert!(matches!(
            decrypt_lcb2_bytes(&ct[..ct.len() - 1], &keys, blob_id, None, None),
            Err(Lcb2Error::Magic)
        ));

        // A chunk is missing, and the end of the file is whole
        let mut shortened = ct.clone();
        shortened.drain(..LCB2_FULL_RECORD_BYTES as usize);
        assert!(matches!(
            decrypt_lcb2_bytes(&shortened, &keys, blob_id, None, None),
            Err(Lcb2Error::Length { .. })
        ));

        // 5. Extension (append 1 byte)
        let mut extended = ct.clone();
        extended.push(0x00);
        assert!(matches!(
            decrypt_lcb2_bytes(&extended, &keys, blob_id, None, None),
            Err(Lcb2Error::Magic)
        ));

        // Each mark of the footer is checked
        [ct.len() - 160, ct.len() - 1].into_iter().for_each(|mark| {
            let mut damaged = ct.clone();
            damaged[mark] ^= 0x01;
            assert!(matches!(
                decrypt_lcb2_bytes(&damaged, &keys, blob_id, None, None),
                Err(Lcb2Error::Magic)
            ));
        });

        // 6. Cross-blob swap
        assert!(matches!(
            decrypt_lcb2_bytes(&ct, &keys, BlobId::now_v7(), None, None),
            Err(Lcb2Error::OtherBlob { .. })
        ));

        // 7. Cross-store swap
        let other_store_keys = make_store_keys(
            StoreId::now_v7(),
            gen_id,
            generation_key_from(generation_key)?,
        )?;
        assert!(matches!(
            decrypt_lcb2_bytes(&ct, &other_store_keys, blob_id, None, None),
            Err(Lcb2Error::OtherStore { .. })
        ));

        // 8. Cross-gen (gen 1 revoked / only gen 2 loaded)
        let other_generation_keys = make_store_keys(
            store_id,
            GenerationId::try_from(2)?,
            generation_key_from(generation_key)?,
        )?;
        assert!(matches!(
            decrypt_lcb2_bytes(&ct, &other_generation_keys, blob_id, None, None),
            Err(Lcb2Error::NoKey {
                gen_id: GenerationId::FIRST,
                ..
            })
        ));

        // 9. Wrong expected checksum
        assert!(matches!(
            decrypt_lcb2_bytes(
                &ct,
                &keys,
                blob_id,
                None,
                Some(&Sha256Hex::try_new("0".repeat(64))?)
            ),
            Err(Lcb2Error::OtherHash)
        ));

        // 10. Wrong expected size
        assert!(matches!(
            decrypt_lcb2_bytes(&ct, &keys, blob_id, Some(2_300_001), None),
            Err(Lcb2Error::OtherSize {
                expected: 2_300_001,
                found: 2_300_000
            })
        ));
        Ok(())
    }

    #[test]
    fn only_the_next_record_is_opened() -> Result<()> {
        let blob_id = test_blob_id()?;
        let file = write_file(blob_id, b"x")?;
        let (record, footer) = file.split_at(41);
        let (gen_id, key) = (GenerationId::try_from(7)?, fixed_generation_key()?);
        let keys = make_store_keys(test_store_id()?, gen_id, key)?;
        let mut opener = RecordOpener::whole(&open_lcb2_footer(
            footer,
            &keys,
            blob_id,
            file.len() as u64,
            None,
            None,
        )?)?;

        assert!(matches!(
            opener.open(&record[..40]),
            Err(Lcb2Error::RecordsEnd)
        ));
        assert_eq!(opener.open(record)?, b"x");
        assert!(matches!(opener.open(record), Err(Lcb2Error::RecordsEnd)));
        Ok(())
    }

    #[test]
    fn offline_recovery_refuses_bytes_between_the_last_chunk_and_the_footer() -> Result<()> {
        let mut file = write_file(test_blob_id()?, b"x")?;
        file.insert(41, 0);
        let mut out = Vec::new();
        let recovered = decrypt_lcb2_reader_to_writer(
            &mut Cursor::new(file),
            &mut out,
            fixed_recovery_key()?,
            test_blob_id()?,
        );
        assert!(matches!(recovered, Err(Lcb2Error::Length { .. })));
        assert!(out.is_empty());
        Ok(())
    }

    #[test]
    fn offline_recovery_names_the_damaged_chunk() -> Result<()> {
        let mut file = write_file(test_blob_id()?, &vec![7; (2 << 20) + 1])?;
        file[LCB2_FULL_RECORD_BYTES as usize + 40] ^= 0x01;
        let recovered = decrypt_lcb2_reader_to_writer(
            &mut Cursor::new(file),
            &mut Vec::new(),
            fixed_recovery_key()?,
            test_blob_id()?,
        );
        assert!(matches!(recovered, Err(Lcb2Error::Record { index: 1, .. })));
        Ok(())
    }

    #[rstest]
    #[case::nothing(0)]
    #[case::one_byte_less(199)]
    fn a_file_too_short_for_a_chunk_and_a_footer_is_refused(#[case] length: usize) -> Result<()> {
        let file = vec![0; length];
        let keys = make_store_keys(
            test_store_id()?,
            GenerationId::try_from(7)?,
            fixed_generation_key()?,
        )?;
        assert!(matches!(
            decrypt_lcb2_bytes(&file, &keys, test_blob_id()?, None, None),
            Err(Lcb2Error::TooShort(found)) if found == length as u64
        ));

        let recovered = decrypt_lcb2_reader_to_writer(
            &mut Cursor::new(file),
            &mut Vec::new(),
            fixed_recovery_key()?,
            test_blob_id()?,
        );
        assert!(matches!(recovered, Err(Lcb2Error::TooShort(found)) if found == length as u64));
        Ok(())
    }

    #[tokio::test]
    async fn stream_encryptor_matches_one_shot_format_across_boundaries() -> Result<()> {
        let store_id = StoreId::now_v7();
        let gen_id = GenerationId::FIRST;
        let key = verified_key(store_id, gen_id, GenerationKey::generate());
        let keys = store_keys(&key)?;

        let chunk = LCB2_CHUNK_BYTES as usize;
        let sizes = [0usize, 1, 17, chunk - 1, chunk, chunk + 1, chunk * 2 + 123];

        for size in sizes {
            let blob_id = BlobId::now_v7();
            let plaintext: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();

            let mut ct_stream = Vec::new();
            let summary = encrypt_lcb2_stream_to_writer(
                Cursor::new(plaintext.clone()),
                &mut ct_stream,
                key.clone(),
                blob_id,
                (size as u64).max(1024),
            )
            .await?;

            assert_eq!(summary.plaintext_len, size as u64);
            assert_eq!(summary.ciphertext_len, ct_stream.len() as u64);
            assert_eq!(
                Some(summary.ciphertext_len),
                lcb2_ciphertext_len(size as u64)
            );

            // One-shot decryptor must decrypt streaming output identically
            let (dec_pt, footer) = decrypt_lcb2_bytes(
                &ct_stream,
                &keys,
                blob_id,
                Some(size as u64),
                Some(&summary.plaintext_sha256_hex),
            )?;
            assert_eq!(dec_pt, plaintext);
            assert_eq!(footer.header().plaintext_len, size as u64);

            // Streaming decryptor must also decrypt one-shot output identically
            let (ct_oneshot, oneshot_sha) = encrypt_lcb2_bytes(&plaintext, &key, blob_id)?;
            let footer_slice = &ct_oneshot[ct_oneshot.len() - LCB2_FOOTER_BYTES as usize..];
            let footer2 = open_lcb2_footer(
                footer_slice,
                &keys,
                blob_id,
                ct_oneshot.len() as u64,
                None,
                None,
            )?;
            let plan = plan_lcb2_range(size as u64, 0, None)?;
            let payload_slice = ct_oneshot[plan.ct_start as usize..=plan.ct_end as usize].to_vec();
            assert_eq!(footer2.plaintext_sha256, oneshot_sha);
            let mut dec_stream =
                build_lcb2_decrypt_stream(Box::pin(Cursor::new(payload_slice)), &footer2, plan)
                    .await?;
            let mut got = Vec::new();
            dec_stream.read_to_end(&mut got).await?;
            assert_eq!(got, plaintext);
        }

        Ok(())
    }

    #[tokio::test]
    async fn decrypt_stream_rejects_trailing_junk_and_truncation() -> Result<()> {
        let store_id = StoreId::now_v7();
        let gen_id = GenerationId::FIRST;
        let key = verified_key(store_id, gen_id, GenerationKey::generate());
        let keys = store_keys(&key)?;
        let blob_id = BlobId::now_v7();
        let plaintext = b"hello trailing junk test".to_vec();
        let (ct, _) = encrypt_lcb2_bytes(&plaintext, &key, blob_id)?;
        let footer_bytes = &ct[ct.len() - LCB2_FOOTER_BYTES as usize..];
        let plan = plan_lcb2_range(plaintext.len() as u64, 0, None)?;

        // Trailing extra byte rejected
        let footer = open_lcb2_footer(footer_bytes, &keys, blob_id, ct.len() as u64, None, None)?;
        let mut with_junk = ct[plan.ct_start as usize..=plan.ct_end as usize].to_vec();
        with_junk.push(0xAA);
        let mut stream =
            build_lcb2_decrypt_stream(Box::pin(Cursor::new(with_junk)), &footer, plan).await?;
        let mut out = Vec::new();
        assert!(stream.read_to_end(&mut out).await.is_err());

        // Truncated record rejected
        let truncated = ct[plan.ct_start as usize..plan.ct_end as usize].to_vec();
        let mut stream =
            build_lcb2_decrypt_stream(Box::pin(Cursor::new(truncated)), &footer, plan).await?;
        let mut out = Vec::new();
        assert!(stream.read_to_end(&mut out).await.is_err());

        Ok(())
    }

    #[rstest]
    #[case::no_chunk(0)]
    #[case::one_of_three(1)]
    #[case::two_of_three(2)]
    #[tokio::test]
    async fn a_stream_that_ends_before_its_last_chunk_is_refused(
        #[case] chunks: usize,
    ) -> Result<()> {
        let store_id = StoreId::now_v7();
        let key = verified_key(store_id, GenerationId::FIRST, GenerationKey::generate());
        let keys = store_keys(&key)?;
        let blob_id = BlobId::now_v7();
        let chunk = LCB2_CHUNK_BYTES as usize;
        let plaintext = vec![7u8; 2 * chunk + 17];
        let (mut ct, _) = encrypt_lcb2_bytes(&plaintext, &key, blob_id)?;
        let end = ct.len() - LCB2_FOOTER_BYTES as usize;
        let footer = open_lcb2_footer(&ct[end..], &keys, blob_id, ct.len() as u64, None, None)?;
        let plan = plan_lcb2_range(plaintext.len() as u64, 0, None)?;
        ct.truncate(chunks * LCB2_FULL_RECORD_BYTES as usize);

        let mut stream =
            build_lcb2_decrypt_stream(Box::pin(Cursor::new(ct)), &footer, plan).await?;
        let mut out = Vec::new();
        let read = stream.read_to_end(&mut out).await;
        assert!(matches!(read, Err(error) if error.kind() == ErrorKind::UnexpectedEof));
        assert_eq!(out.len(), chunks * chunk);
        Ok(())
    }

    #[tokio::test]
    async fn contents_with_another_hash_than_the_footer_are_refused() -> Result<()> {
        let store_id = StoreId::now_v7();
        let key = verified_key(store_id, GenerationId::FIRST, GenerationKey::generate());
        let keys = store_keys(&key)?;
        let blob_id = BlobId::now_v7();
        let chunk = LCB2_CHUNK_BYTES as usize;

        // How much a reader gets before the end is checked: all but the last chunk.
        for (size, given) in [(0, 0), (17, 0), (chunk + 1, chunk)] {
            let plaintext = vec![7u8; size];
            let (mut ct, sha256) = encrypt_lcb2_bytes(&plaintext, &key, blob_id)?;
            let end = ct.len() - LCB2_FOOTER_BYTES as usize;
            let file_key =
                open_lcb2_footer(&ct[end..], &keys, blob_id, ct.len() as u64, None, None)?.file_key;
            let other = seal_lcb2_footer(
                &key,
                blob_id,
                size as u64,
                &file_key,
                &sha256.map(|byte| !byte),
            )?;
            ct[end..].copy_from_slice(&other);

            assert!(matches!(
                decrypt_lcb2_bytes(&ct, &keys, blob_id, None, None),
                Err(Lcb2Error::DamagedContents)
            ));

            let mut out = Vec::new();
            let recovered = decrypt_lcb2_reader_to_writer(
                &mut Cursor::new(&ct),
                &mut out,
                RecoveryKey {
                    store_id,
                    gen_id: GenerationId::FIRST,
                    key: key.key.clone(),
                },
                blob_id,
            );
            assert!(matches!(recovered, Err(Lcb2Error::DamagedContents)));
            assert_eq!(out.len(), given);

            let footer = open_lcb2_footer(&ct[end..], &keys, blob_id, ct.len() as u64, None, None)?;
            let plan = plan_lcb2_range(size as u64, 0, None)?;
            let records = Cursor::new(ct[..end].to_vec());
            let mut out = Vec::new();
            let opened = build_lcb2_decrypt_stream(Box::pin(records), &footer, plan).await;
            // Nobody reads the contents of an empty file, so it is refused before.
            assert_eq!(opened.is_err(), size == 0);
            let read = async {
                opened?.read_to_end(&mut out).await?;
                anyhow::Ok(())
            };
            let error = format!("{:#}", read.await.err().context("must be refused")?);
            assert!(error.contains("SHA-256 mismatch"), "{error}");
            assert_eq!(out.len(), given);
        }
        Ok(())
    }
}
