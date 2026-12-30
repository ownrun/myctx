//! An upload in parts: encrypts a file part by part into one S3 object.
//!
//! One request starts the upload, one stores each part and one finishes it. They can reach
//! different servers. The caller keeps [`SavedUpload`] in between, and decides who may upload
//! and in which order. Parts go in order, one at a time.

use std::fmt::Display;
use std::future::Future;
use std::sync::Arc;

use bytes::Bytes;
use futures_util::{Stream, StreamExt as _};
use myctx_types::blob::{
    BlobError, LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES,
    LCB2_MAX_PLAINTEXT_BYTES, LCB2_RECORD_OVERHEAD_BYTES, lcb2_ciphertext_len,
};
use myctx_types::{BlobId, GenerationCommitment, Sha256Hex, StoreId};
use sha2::{Digest as _, Sha256};

use crate::blob_store::encode_hex_lower;
use crate::crypto::{
    FileKey, GenerationKey, SHA256_CHECKPOINT_BYTES, build_record_aad, compute_gen_kek_commitment,
    derive_lcb2_stream_key, deserialize_sha256_checkpoint, encrypt_lcb2_record, open_lcb2_footer,
    seal_lcb2_footer, serialize_sha256_checkpoint, unwrap_session_dek, verify_gen_kek_commitment,
    wrap_session_dek,
};
use crate::encrypted_store::resolve_write_gen_kek;
use crate::options::{RecipientPolicy, S3StoreOptions};
pub use crate::s3::{CompletedPart, S3Error};
use crate::s3_store::{S3EncryptedBlobStore, S3EncryptedGcStore};

/// Minimum `LCB2` chunks per non-final multipart part (`5 * 1_048_616 B = 5_243_080 B >= 5 MiB`).
const MIN_CHUNKS_PER_PART: u64 = 5;

/// S3 / Cloudflare R2 maximum number of multipart upload parts (`10_000`).
const MAX_S3_MULTIPART_PARTS: u64 = 10_000;

/// R2-compliant framing plan computed for a resumable `LCB2` multipart upload (RFC 0006 Section 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultipartFraming {
    pub total_size_bytes: u64,
    pub chunks_per_part: u32,
    pub part_size_bytes: u64,
    pub total_parts: u32,
    pub final_plaintext_bytes: u64,
    pub final_chunks: u32,
    pub total_ciphertext_bytes: u64,
}

impl MultipartFraming {
    /// Compute and validate the R2-compliant `LCB2` multipart framing plan (RFC 0006 Section 4.1).
    ///
    /// Guarantees every non-final S3 part carries identical `K * 1_048_616` ciphertext bytes,
    /// total parts fit in `1..=10_000`, `K <= max_proxied_chunks_per_part`, `K <= K_provider_max`,
    /// and `lcb2_ciphertext_len(total_size_bytes) <= provider_max_object_bytes`.
    pub fn compute(
        total_size_bytes: u64,
        max_proxied_chunks_per_part: u32,
        store: &S3StoreOptions,
    ) -> Result<Self, BlobError> {
        if total_size_bytes == 0 {
            return Err(BlobError::BadRequest("Uploaded file is empty.".to_string()));
        }
        if total_size_bytes > LCB2_MAX_PLAINTEXT_BYTES {
            return Err(BlobError::PayloadTooLarge(
                "File exceeds LCB2 maximum plaintext size.".to_string(),
            ));
        }
        let total_ciphertext_bytes = lcb2_ciphertext_len(total_size_bytes).ok_or_else(|| {
            BlobError::PayloadTooLarge("File exceeds LCB2 maximum plaintext size.".to_string())
        })?;
        if total_ciphertext_bytes > store.provider_max_object_bytes {
            return Err(BlobError::PayloadTooLarge(
                "Encrypted file exceeds S3 provider maximum object size.".to_string(),
            ));
        }

        let expected_chunks = ((total_size_bytes - 1) / LCB2_CHUNK_BYTES) + 1;
        let min_k_for_10k = expected_chunks.div_ceil(MAX_S3_MULTIPART_PARTS);
        let configured_k = u64::from(store.chunks_per_part);
        let k_provider_max = u64::from(store.provider_max_chunks_per_part);
        let max_proxied_k = u64::from(max_proxied_chunks_per_part);

        let k = configured_k.max(min_k_for_10k).max(MIN_CHUNKS_PER_PART);
        if k > max_proxied_k {
            return Err(BlobError::PayloadTooLarge(format!(
                "File requires {k} chunks per part, exceeding max_proxied_chunks_per_part ({max_proxied_k})."
            )));
        }
        if k > k_provider_max {
            return Err(BlobError::PayloadTooLarge(format!(
                "File requires {k} chunks per part, exceeding S3 provider ceiling ({k_provider_max})."
            )));
        }

        let chunks_per_part = u32::try_from(k).map_err(|_out_of_range| {
            BlobError::PayloadTooLarge("Computed chunks_per_part exceeds u32 maximum.".to_string())
        })?;
        let part_size_bytes = k.checked_mul(LCB2_CHUNK_BYTES).ok_or_else(|| {
            BlobError::PayloadTooLarge("Computed part_size_bytes overflow.".to_string())
        })?;
        let total_parts_u64 = ((total_size_bytes - 1) / part_size_bytes) + 1;
        if total_parts_u64 == 0 || total_parts_u64 > MAX_S3_MULTIPART_PARTS {
            return Err(BlobError::PayloadTooLarge(format!(
                "Upload requires {total_parts_u64} parts, exceeding S3 limit of {MAX_S3_MULTIPART_PARTS}."
            )));
        }
        let total_parts = u32::try_from(total_parts_u64).map_err(|_out_of_range| {
            BlobError::PayloadTooLarge("Computed total_parts exceeds u32 maximum.".to_string())
        })?;
        let final_plaintext_bytes = total_size_bytes - (total_parts_u64 - 1) * part_size_bytes;
        let final_chunks_u64 = ((final_plaintext_bytes - 1) / LCB2_CHUNK_BYTES) + 1;
        let final_chunks = u32::try_from(final_chunks_u64).map_err(|_out_of_range| {
            BlobError::PayloadTooLarge("Computed final_chunks exceeds u32 maximum.".to_string())
        })?;

        Ok(Self {
            total_size_bytes,
            chunks_per_part,
            part_size_bytes,
            total_parts,
            final_plaintext_bytes,
            final_chunks,
            total_ciphertext_bytes,
        })
    }

    /// Expected plaintext byte count for 1-based `part_number` (`None` if out of range).
    pub fn expected_part_plaintext_bytes(&self, part_number: u32) -> Option<u64> {
        if part_number == 0 || part_number > self.total_parts {
            return None;
        }
        if part_number < self.total_parts {
            Some(self.part_size_bytes)
        } else {
            Some(self.final_plaintext_bytes)
        }
    }

    /// Expected outbound S3 ciphertext byte count for 1-based `part_number` (`None` if out of range).
    pub fn expected_part_ciphertext_bytes(&self, part_number: u32) -> Option<u64> {
        if part_number == 0 || part_number > self.total_parts {
            return None;
        }
        if part_number < self.total_parts {
            Some(u64::from(self.chunks_per_part) * LCB2_FULL_RECORD_BYTES)
        } else {
            Some(
                self.final_plaintext_bytes
                    + u64::from(self.final_chunks) * LCB2_RECORD_OVERHEAD_BYTES
                    + LCB2_FOOTER_BYTES,
            )
        }
    }
}

/// What the caller must save between the requests of one upload, in the form it is saved.
///
/// The caller must protect it from changes. [`S3EncryptedBlobStore::resume_upload`] checks the store
/// and the key, and the wrapped key opens only for the same store, generation, blob and size. But
/// a checkpoint of another upload is not noticed, and gives the file a wrong hash.
#[derive(Clone)]
pub struct SavedUpload {
    pub store_id: StoreId,
    pub blob_id: BlobId,
    pub s3_key: String,
    /// Empty until [`S3EncryptedBlobStore::start_upload`] returned it.
    pub s3_upload_id: Option<String>,
    pub chunks_per_part: i32,
    pub gen_id: i64,
    pub gen_commitment: String,
    /// The key of the file, encrypted with the key of the store. Empty once the upload ended.
    pub encrypted_dek: Option<Vec<u8>>,
    pub total_size_bytes: i64,
    pub part_size_bytes: i64,
    pub total_parts: i32,
    /// From [`PartHash::Checkpoint`] of the part before.
    pub sha256_checkpoint: Option<Vec<u8>>,
    /// From [`PartHash::Final`].
    pub computed_sha256: Option<Sha256Hex>,
}

impl SavedUpload {
    pub fn total_size_u64(&self) -> anyhow::Result<u64> {
        u64::try_from(self.total_size_bytes)
            .map_err(|_out_of_range| anyhow::anyhow!("negative total_size_bytes in DB row"))
    }

    pub fn part_size_u64(&self) -> anyhow::Result<u64> {
        u64::try_from(self.part_size_bytes)
            .map_err(|_out_of_range| anyhow::anyhow!("negative part_size_bytes in DB row"))
    }

    pub fn total_parts_u32(&self) -> anyhow::Result<u32> {
        u32::try_from(self.total_parts)
            .map_err(|_out_of_range| anyhow::anyhow!("invalid total_parts in DB row"))
    }

    fn chunks_per_part_u32(&self) -> anyhow::Result<u32> {
        u32::try_from(self.chunks_per_part)
            .map_err(|_out_of_range| anyhow::anyhow!("invalid chunks_per_part in DB row"))
    }
}

/// Why a saved upload cannot go on in this store.
#[derive(Debug, thiserror::Error)]
pub enum ResumeUploadError {
    #[error("Upload store_id no longer matches live store configuration.")]
    OtherStore,
    #[error("Upload generation id is invalid.")]
    InvalidGeneration,
    #[error("Upload encryption generation has been revoked.")]
    GenerationNotLoaded,
    #[error("Upload generation commitment is invalid.")]
    InvalidCommitment,
    #[error("Upload encryption generation commitment no longer matches live runtime.")]
    OtherKey,
    #[error("{0}")]
    Internal(#[source] anyhow::Error),
}

impl S3EncryptedBlobStore {
    /// Whether new files can be written. A store kept only for reading old files cannot.
    pub fn accepts_uploads(&self) -> bool {
        self.options().encryption.recipient_policy != RecipientPolicy::LegacyReadOnly
    }

    /// Choose the blob and make its key. Save the result before [`Self::start_upload`].
    pub fn new_upload(&self, framing: &MultipartFraming) -> Result<SavedUpload, BlobError> {
        let store_id = self.key_runtime().store_id();
        let (gen_id, gen_kek) = resolve_write_gen_kek(
            self.store_name(),
            self.options().encryption.recipient_policy,
            self.key_runtime(),
            None,
        )?;
        let gen_commitment =
            compute_gen_kek_commitment(store_id, gen_id, &gen_kek).map_err(anyhow::Error::from)?;
        let blob_id = BlobId::now_v7();

        let wrapped_dek = wrap_session_dek(
            &gen_kek,
            store_id,
            gen_id,
            blob_id,
            framing.total_size_bytes,
            &FileKey::generate(),
        )?;

        Ok(SavedUpload {
            store_id,
            blob_id,
            s3_key: self.options().connection.blob_object_key(blob_id),
            s3_upload_id: None,
            chunks_per_part: i32::try_from(framing.chunks_per_part).map_err(|_out_of_range| {
                BlobError::PayloadTooLarge("chunks_per_part exceeds INTEGER maximum.".to_string())
            })?,
            gen_id: i64::from(gen_id),
            gen_commitment: gen_commitment.as_hex().to_string(),
            encrypted_dek: Some(wrapped_dek.to_vec()),
            total_size_bytes: i64::try_from(framing.total_size_bytes).map_err(|_out_of_range| {
                BlobError::PayloadTooLarge("File size exceeds BIGINT maximum.".to_string())
            })?,
            part_size_bytes: i64::try_from(framing.part_size_bytes).map_err(|_out_of_range| {
                BlobError::PayloadTooLarge("Part size exceeds BIGINT maximum.".to_string())
            })?,
            total_parts: i32::try_from(framing.total_parts).map_err(|_out_of_range| {
                BlobError::PayloadTooLarge("total_parts exceeds INTEGER maximum.".to_string())
            })?,
            sha256_checkpoint: None,
            computed_sha256: None,
        })
    }

    /// Open the upload in S3 and return its `s3_upload_id`.
    pub async fn start_upload(&self, upload: &SavedUpload) -> Result<String, S3Error> {
        self.s3_client()
            .create_multipart_upload(&upload.s3_key, Some("application/octet-stream"))
            .await
    }

    /// Check that `saved` belongs to this store and to a key that is still loaded.
    pub fn resume_upload(
        self: &Arc<Self>,
        saved: &SavedUpload,
    ) -> Result<PartUpload, ResumeUploadError> {
        let runtime = self.key_runtime();
        let store_id = runtime.store_id();
        if store_id != saved.store_id {
            return Err(ResumeUploadError::OtherStore);
        }
        let gen_id = u32::try_from(saved.gen_id)
            .map_err(|_out_of_range| ResumeUploadError::InvalidGeneration)?;
        let Some(gen_kek) = runtime.gen_kek(gen_id) else {
            return Err(ResumeUploadError::GenerationNotLoaded);
        };
        let expected_commitment = GenerationCommitment::try_new(&saved.gen_commitment)
            .map_err(|_invalid| ResumeUploadError::InvalidCommitment)?;
        if !verify_gen_kek_commitment(store_id, gen_id, gen_kek, &expected_commitment)
            .map_err(|err| ResumeUploadError::Internal(err.into()))?
        {
            return Err(ResumeUploadError::OtherKey);
        }
        Ok(PartUpload {
            store: Arc::clone(self),
            saved: saved.clone(),
            gen_id,
            gen_kek: Arc::clone(gen_kek),
        })
    }
}

/// Cleaning up needs no key of the store. Both refuse an `s3_key` that is not of a file of this store.
impl S3EncryptedGcStore {
    /// Drop an unfinished upload and its parts. Succeeds if S3 no longer knows it.
    pub async fn abort_upload(&self, s3_key: &str, s3_upload_id: &str) -> Result<(), S3Error> {
        self.s3_client()
            .abort_multipart_upload(self.file_key(s3_key)?, s3_upload_id)
            .await
    }

    /// Delete the object of an upload. The caller must know that nothing refers to it.
    pub async fn delete_uploaded_object(&self, s3_key: &str) -> Result<(), S3Error> {
        self.s3_client().delete_object(self.file_key(s3_key)?).await
    }
}

/// A saved upload whose store and key were checked.
pub struct PartUpload {
    store: Arc<S3EncryptedBlobStore>,
    saved: SavedUpload,
    gen_id: u32,
    gen_kek: Arc<GenerationKey>,
}

/// The expected sizes of one part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartSizes {
    pub total_size_bytes: u64,
    pub part_size_bytes: u64,
    pub total_parts: u32,
    pub is_final_part: bool,
    pub expected_pt_len: u64,
    pub expected_ct_len: u64,
}

/// One part that is ready to be stored.
pub struct UploadPart<'a> {
    upload: &'a PartUpload,
    part_number: u32,
    s3_upload_id: &'a str,
    sizes: PartSizes,
    start_chunk_idx: u32,
}

/// The running hash after a part. Save it with the part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartHash {
    Checkpoint([u8; SHA256_CHECKPOINT_BYTES]),
    /// SHA-256 of the whole file, in hex.
    Final(String),
}

/// A part that S3 has saved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPart {
    pub completed: CompletedPart,
    pub hash: PartHash,
}

/// Why a part was not stored. The same part can be sent again.
#[derive(Debug, thiserror::Error)]
pub enum StorePartError<E> {
    /// Reading the contents failed, or the caller stopped the upload.
    #[error("{0}")]
    Caller(E),
    #[error("Part {part_number} exceeds expected {expected} bytes.")]
    TooLong { part_number: u32, expected: u64 },
    #[error("Part {part_number} truncated: received {received} bytes, expected {expected} bytes.")]
    TooShort {
        part_number: u32,
        received: u64,
        expected: u64,
    },
    #[error("corrupt sha256_checkpoint: {0}")]
    CorruptCheckpoint(#[source] anyhow::Error),
    #[error("{0}")]
    Internal(#[source] anyhow::Error),
    /// S3 stopped reading in the middle of the part, with an error or without one.
    #[error("object storage stopped reading the part")]
    StorageStopped(Option<S3Error>),
    /// S3 did not confirm a part that was sent whole.
    #[error("{0}")]
    Storage(#[source] S3Error),
}

/// What became of an upload whose parts are all stored.
#[derive(Debug)]
pub enum FinishedUpload {
    /// The object exists. Without an `etag`, S3 did not name it.
    Stored { etag: Option<String> },
    /// S3 knows neither the upload nor the object.
    Absent,
    /// There is an object, but it is not this file. It stays in S3.
    Damaged(String),
    /// S3 no longer knows the upload, and the object could not be checked now.
    Unchecked(String),
    /// S3 refused for good.
    Rejected(S3Error),
    /// The object may exist. Try again.
    Uncertain(S3Error),
    /// The upload has no `s3_upload_id`.
    NotStarted,
}

impl PartUpload {
    /// Prepare to store the 1-based `part_number`.
    pub fn part(&self, part_number: u32) -> anyhow::Result<UploadPart<'_>> {
        if !self.store.accepts_uploads() {
            anyhow::bail!("the store is read-only and cannot accept parts");
        }
        let total_size_bytes = self.saved.total_size_u64()?;
        let part_size_bytes = self.saved.part_size_u64()?;
        let total_parts = self.saved.total_parts_u32()?;
        let chunks_per_part = self.saved.chunks_per_part_u32()?;
        let Some(ref s3_upload_id) = self.saved.s3_upload_id else {
            anyhow::bail!("open multipart upload missing s3_upload_id");
        };
        if part_number == 0 || part_number > total_parts {
            anyhow::bail!("part number {part_number} is out of range (1..={total_parts})");
        }

        if part_size_bytes != u64::from(chunks_per_part) * LCB2_CHUNK_BYTES {
            anyhow::bail!("part size of the multipart upload does not match its chunks");
        }
        let final_pt_len = u64::from(total_parts - 1)
            .checked_mul(part_size_bytes)
            .and_then(|before| total_size_bytes.checked_sub(before))
            .filter(|len| (1..=part_size_bytes).contains(len))
            .ok_or_else(|| anyhow::anyhow!("sizes of the multipart upload do not fit together"))?;
        let is_final_part = part_number == total_parts;
        let expected_pt_len = if is_final_part {
            final_pt_len
        } else {
            part_size_bytes
        };
        let part_chunks = ((expected_pt_len - 1) / LCB2_CHUNK_BYTES) + 1;
        let expected_ct_len = if is_final_part {
            expected_pt_len + part_chunks * LCB2_RECORD_OVERHEAD_BYTES + LCB2_FOOTER_BYTES
        } else {
            u64::from(chunks_per_part) * LCB2_FULL_RECORD_BYTES
        };
        let start_chunk_idx = (part_number - 1)
            .checked_mul(chunks_per_part)
            .ok_or_else(|| anyhow::anyhow!("LCB2 chunk_idx overflow in upload_part"))?;

        Ok(UploadPart {
            upload: self,
            part_number,
            s3_upload_id,
            sizes: PartSizes {
                total_size_bytes,
                part_size_bytes,
                total_parts,
                is_final_part,
                expected_pt_len,
                expected_ct_len,
            },
            start_chunk_idx,
        })
    }

    /// Join the parts into one object. If S3 no longer knows the upload, an earlier attempt may
    /// have done it, and the footer of the object decides.
    pub async fn finish(&self, parts: &[CompletedPart]) -> FinishedUpload {
        let Some(ref s3_upload_id) = self.saved.s3_upload_id else {
            return FinishedUpload::NotStarted;
        };
        match self
            .store
            .s3_client()
            .complete_multipart_upload(&self.saved.s3_key, s3_upload_id, parts)
            .await
        {
            Ok(out) => FinishedUpload::Stored {
                etag: Some(out.etag),
            },
            Err(s3_err) if s3_err.is_no_such_upload() => self.check_footer().await,
            Err(s3_err) if is_definite_complete_rejection(&s3_err) => {
                FinishedUpload::Rejected(s3_err)
            }
            Err(s3_err) => FinishedUpload::Uncertain(s3_err),
        }
    }

    /// Whether the object is this whole file, by its authenticated 160B EOF footer.
    async fn check_footer(&self) -> FinishedUpload {
        let saved = &self.saved;
        let Ok(total_size_bytes) = saved.total_size_u64() else {
            return FinishedUpload::Damaged("invalid total_size_bytes".to_string());
        };
        let blob_id = saved.blob_id;
        let Some(ref expected_sha) = saved.computed_sha256 else {
            return FinishedUpload::Damaged("missing computed_sha256".to_string());
        };
        let Some(expected_ct_len) = lcb2_ciphertext_len(total_size_bytes) else {
            return FinishedUpload::Damaged("ciphertext length overflow".to_string());
        };

        let range = format!(
            "bytes={}-{}",
            expected_ct_len - LCB2_FOOTER_BYTES,
            expected_ct_len - 1
        );
        let resp = match self
            .store
            .s3_client()
            .get_object(&saved.s3_key, Some(&range), None)
            .await
        {
            Ok(r) => r,
            Err(S3Error::NotFound { .. }) => return FinishedUpload::Absent,
            Err(S3Error::RangeNotSatisfiable { message, .. }) => {
                return FinishedUpload::Damaged(format!(
                    "S3 416 Range Not Satisfiable on EOF footer fetch: {message}"
                ));
            }
            Err(err) => return FinishedUpload::Unchecked(err.to_string()),
        };

        let Some(cr) = resp.content_range else {
            return FinishedUpload::Damaged(
                "missing Content-Range header on EOF footer fetch".to_string(),
            );
        };
        if cr.total != expected_ct_len
            || cr.start != expected_ct_len - LCB2_FOOTER_BYTES
            || cr.end_inclusive != expected_ct_len - 1
        {
            return FinishedUpload::Damaged(format!(
                "EOF footer Content-Range mismatch: got {cr:?}, expected total {expected_ct_len}"
            ));
        }
        if let Some(cl) = resp.content_length
            && cl != LCB2_FOOTER_BYTES
        {
            return FinishedUpload::Damaged(format!(
                "EOF footer Content-Length {cl} != {LCB2_FOOTER_BYTES}"
            ));
        }
        let etag = resp.etag.clone();
        let footer_bytes = match resp.into_bytes_bounded(LCB2_FOOTER_BYTES as usize).await {
            Ok(b) => b,
            Err(S3Error::Transport(e)) => return FinishedUpload::Unchecked(e.to_string()),
            Err(e) => return FinishedUpload::Damaged(e.to_string()),
        };
        if footer_bytes.len() != LCB2_FOOTER_BYTES as usize {
            return FinishedUpload::Damaged(format!(
                "EOF footer truncated ({} bytes)",
                footer_bytes.len()
            ));
        }

        let footer = match open_lcb2_footer(&footer_bytes, self.store.key_runtime(), blob_id) {
            Ok(f) => f,
            Err(e) => return FinishedUpload::Damaged(format!("AEAD open failed: {e}")),
        };
        if footer.header.store_id != saved.store_id {
            return FinishedUpload::Damaged("footer store_id mismatch".to_string());
        }
        if footer.header.gen_id != self.gen_id {
            return FinishedUpload::Damaged("footer gen_id mismatch".to_string());
        }
        if footer.header.blob_id != blob_id {
            return FinishedUpload::Damaged("footer blob_id mismatch".to_string());
        }
        if footer.header.plaintext_len != total_size_bytes {
            return FinishedUpload::Damaged(format!(
                "footer plaintext_len {} != expected {total_size_bytes}",
                footer.header.plaintext_len
            ));
        }
        if !footer.matches_sha256_hex(expected_sha) {
            return FinishedUpload::Damaged(
                "footer plaintext_sha256 mismatch against computed_sha256".to_string(),
            );
        }

        FinishedUpload::Stored { etag }
    }
}

impl UploadPart<'_> {
    pub fn number(&self) -> u32 {
        self.part_number
    }

    pub fn sizes(&self) -> PartSizes {
        self.sizes
    }

    /// Encrypt the part and stream it to S3. Memory holds a few records, and all of `head` or of one
    /// item of `rest`.
    ///
    /// `head` is what the caller already read from the contents. `rest` is empty if they ended
    /// there. After each record from `rest` except the last one of the part, `after_record` gets its
    /// plaintext size, and its error stops the upload.
    pub async fn store<S, E, F>(
        &self,
        head: Vec<u8>,
        rest: Option<S>,
        mut after_record: impl FnMut(u64) -> F,
    ) -> Result<StoredPart, StorePartError<E>>
    where
        S: Stream<Item = Result<Bytes, E>> + Unpin,
        E: Display,
        F: Future<Output = Result<(), E>>,
    {
        let PartUpload {
            store,
            saved,
            gen_id,
            gen_kek,
        } = self.upload;
        let gen_id = *gen_id;
        let store_id = saved.store_id;
        let blob_id = saved.blob_id;
        let part_number = self.part_number;
        let start_chunk_idx = self.start_chunk_idx;
        let PartSizes {
            total_size_bytes,
            is_final_part,
            expected_pt_len,
            expected_ct_len,
            ..
        } = self.sizes;

        let Some(ref encrypted_dek) = saved.encrypted_dek else {
            return Err(StorePartError::Internal(anyhow::anyhow!(
                "open multipart upload missing encrypted_dek"
            )));
        };
        let (per_blob_dek, stream_key) = unwrap_session_dek(
            gen_kek,
            store_id,
            gen_id,
            blob_id,
            total_size_bytes,
            encrypted_dek,
        )
        .and_then(|dek| {
            let key = derive_lcb2_stream_key(&dek, blob_id)?;
            Ok((dek, key))
        })
        .map_err(|err| {
            StorePartError::Internal(err.context("failed preparing multipart session keys"))
        })?;

        let initial_hasher = if part_number == 1 {
            Sha256::new()
        } else {
            let Some(ref cp) = saved.sha256_checkpoint else {
                return Err(StorePartError::Internal(anyhow::anyhow!(
                    "missing sha256_checkpoint on multipart part {part_number}"
                )));
            };
            deserialize_sha256_checkpoint(cp).map_err(StorePartError::CorruptCheckpoint)?
        };

        // Bounded 2-record channel: a slow S3 slows down the reading of the part.
        let (tx_ct, rx_ct) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(2);
        let outbound_stream = futures_util::stream::unfold(rx_ct, |mut rx| async move {
            rx.recv().await.map(|chunk| (chunk, rx))
        });
        let s3_body = reqwest::Body::wrap_stream(outbound_stream);

        let s3_upload_fut = store.s3_client().upload_part_stream(
            &saved.s3_key,
            self.s3_upload_id,
            part_number,
            expected_ct_len,
            s3_body,
        );

        let producer_fut = async move {
            let mut hasher = initial_hasher;
            let mut chunk_idx = start_chunk_idx;
            let mut total_read = 0u64;
            let mut total_emitted_pt = 0u64;
            let mut pending = Vec::with_capacity(
                (LCB2_CHUNK_BYTES as usize).min(usize::try_from(expected_pt_len).unwrap_or(0)),
            );

            // Helper closure to feed incoming plaintext slices and flush full non-last chunks.
            let mut process_slice = |mut slice: &[u8]| -> Result<Vec<Bytes>, StorePartError<E>> {
                std::iter::from_fn(|| {
                    if slice.is_empty() {
                        return None;
                    }
                    let mut next_record = || -> Result<Option<Bytes>, StorePartError<E>> {
                        let next_total = total_read.saturating_add(slice.len() as u64);
                        if next_total > expected_pt_len {
                            return Err(StorePartError::TooLong {
                                part_number,
                                expected: expected_pt_len,
                            });
                        }
                        let room = (LCB2_CHUNK_BYTES as usize).saturating_sub(pending.len());
                        let take = slice.len().min(room);
                        pending.extend_from_slice(&slice[..take]);
                        total_read += take as u64;
                        slice = &slice[take..];

                        // Flush immediately only when strictly more plaintext bytes remain in this part.
                        // The final record of the part stays in `pending` until EOF is confirmed!
                        if pending.len() == LCB2_CHUNK_BYTES as usize
                            && total_emitted_pt + LCB2_CHUNK_BYTES < expected_pt_len
                        {
                            hasher.update(&pending);
                            let aad = build_record_aad(store_id, gen_id, blob_id, chunk_idx, false);
                            let rec = encrypt_lcb2_record(&stream_key, &aad, &pending)
                                .map_err(StorePartError::Internal)?;
                            chunk_idx = chunk_idx.checked_add(1).ok_or_else(|| {
                                StorePartError::Internal(anyhow::anyhow!("LCB2 chunk_idx overflow"))
                            })?;
                            total_emitted_pt += LCB2_CHUNK_BYTES;
                            pending.clear();
                            return Ok(Some(Bytes::from(rec)));
                        }
                        Ok(None)
                    };
                    Some(next_record())
                })
                .filter_map(Result::transpose)
                .collect()
            };

            if !head.is_empty() {
                let ready = match process_slice(&head) {
                    Ok(r) => r,
                    Err(e) => {
                        send_stream_error(
                            &tx_ct,
                            std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()),
                        )
                        .await;
                        return Err(ProducerError::Failed(e));
                    }
                };
                for rec in ready {
                    if tx_ct.send(Ok(rec)).await.is_err() {
                        return Err(ProducerError::ChannelClosed);
                    }
                }
            }

            if let Some(mut rest) = rest {
                while let Some(part) = rest.next().await {
                    let chunk = match part {
                        Ok(c) => c,
                        Err(e) => {
                            send_stream_error(
                                &tx_ct,
                                std::io::Error::new(std::io::ErrorKind::BrokenPipe, e.to_string()),
                            )
                            .await;
                            return Err(ProducerError::Failed(StorePartError::Caller(e)));
                        }
                    };
                    if chunk.is_empty() {
                        continue;
                    }
                    let ready = match process_slice(&chunk) {
                        Ok(r) => r,
                        Err(e) => {
                            send_stream_error(
                                &tx_ct,
                                std::io::Error::new(
                                    std::io::ErrorKind::InvalidInput,
                                    e.to_string(),
                                ),
                            )
                            .await;
                            return Err(ProducerError::Failed(e));
                        }
                    };
                    for rec in ready {
                        if tx_ct.send(Ok(rec)).await.is_err() {
                            return Err(ProducerError::ChannelClosed);
                        }
                        if let Err(e) = after_record(LCB2_CHUNK_BYTES).await {
                            send_stream_error(
                                &tx_ct,
                                std::io::Error::new(std::io::ErrorKind::Interrupted, e.to_string()),
                            )
                            .await;
                            return Err(ProducerError::Failed(StorePartError::Caller(e)));
                        }
                    }
                }
            }

            // EOF reached: verify exact byte length before emitting the final record of this part.
            if total_read != expected_pt_len {
                let err = StorePartError::TooShort {
                    part_number,
                    received: total_read,
                    expected: expected_pt_len,
                };
                send_stream_error(
                    &tx_ct,
                    std::io::Error::new(std::io::ErrorKind::UnexpectedEof, err.to_string()),
                )
                .await;
                return Err(ProducerError::Failed(err));
            }
            if pending.is_empty() || total_emitted_pt + (pending.len() as u64) != expected_pt_len {
                let err = StorePartError::Internal(anyhow::anyhow!(
                    "internal LCB2 part framing invariant violation"
                ));
                send_stream_error(&tx_ct, std::io::Error::other(err.to_string())).await;
                return Err(ProducerError::Failed(err));
            }

            hasher.update(&pending);
            let aad = build_record_aad(store_id, gen_id, blob_id, chunk_idx, is_final_part);
            let final_rec = match encrypt_lcb2_record(&stream_key, &aad, &pending) {
                Ok(r) => r,
                Err(e) => {
                    send_stream_error(&tx_ct, std::io::Error::other(e.to_string())).await;
                    return Err(ProducerError::Failed(StorePartError::Internal(e)));
                }
            };
            if tx_ct.send(Ok(Bytes::from(final_rec))).await.is_err() {
                return Err(ProducerError::ChannelClosed);
            }

            let outcome = if is_final_part {
                let digest: [u8; 32] = hasher.finalize().into();
                let footer = match seal_lcb2_footer(
                    gen_kek,
                    store_id,
                    gen_id,
                    blob_id,
                    total_size_bytes,
                    &per_blob_dek,
                    &digest,
                ) {
                    Ok(f) => f,
                    Err(e) => {
                        send_stream_error(&tx_ct, std::io::Error::other(e.to_string())).await;
                        return Err(ProducerError::Failed(StorePartError::Internal(e)));
                    }
                };
                if tx_ct
                    .send(Ok(Bytes::copy_from_slice(&footer)))
                    .await
                    .is_err()
                {
                    return Err(ProducerError::ChannelClosed);
                }
                PartHash::Final(encode_hex_lower(&digest))
            } else {
                PartHash::Checkpoint(serialize_sha256_checkpoint(&hasher))
            };

            drop(tx_ct);
            Ok(outcome)
        };

        let (prod_res, s3_res) = tokio::join!(producer_fut, s3_upload_fut);

        let hash = match prod_res {
            Ok(hash) => hash,
            Err(ProducerError::Failed(err)) => return Err(err),
            Err(ProducerError::ChannelClosed) => {
                return Err(StorePartError::StorageStopped(s3_res.err()));
            }
        };
        let completed = s3_res.map_err(StorePartError::Storage)?;
        Ok(StoredPart { completed, hash })
    }
}

enum ProducerError<E> {
    Failed(StorePartError<E>),
    ChannelClosed,
}

async fn send_stream_error(
    tx: &tokio::sync::mpsc::Sender<std::io::Result<Bytes>>,
    err: std::io::Error,
) {
    if tx.send(Err(err)).await.is_err() {
        tracing::debug!("stream receiver closed before error delivery");
    }
}

/// Returns `true` ONLY for definite S3 `CompleteMultipartUpload` rejections (`400..=499`,
/// excluding `404`/`NoSuchUpload` which triggers footer reconciliation and `429` which is transient).
///
/// Every other error (`Transport` body/reset after HTTP 200, `Protocol`, `Signing`, `5xx`, `429`)
/// is uncertain/transient: the object may exist, so the caller MUST keep the upload and try again.
fn is_definite_complete_rejection(err: &S3Error) -> bool {
    matches!(
        err,
        S3Error::HttpStatus { status, .. }
            if (400..=499).contains(status) && *status != 404 && *status != 429
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn definite_complete_rejection_classifies_only_non_404_429_4xx() {
        // Definite S3 4xx rejections (must transition completing -> abort_requested + 409 UPLOAD_CONFLICT).
        assert!(is_definite_complete_rejection(&S3Error::HttpStatus {
            status: 400,
            code: "InvalidPart".to_string(),
            message: "ETag mismatch".to_string(),
            retry_after: None,
        }));
        assert!(is_definite_complete_rejection(&S3Error::HttpStatus {
            status: 400,
            code: "EntityTooSmall".to_string(),
            message: "too small".to_string(),
            retry_after: None,
        }));
        assert!(is_definite_complete_rejection(&S3Error::HttpStatus {
            status: 403,
            code: "AccessDenied".to_string(),
            message: "denied".to_string(),
            retry_after: None,
        }));

        // Ambiguous or transient errors MUST preserve `completing` (return 503).
        assert!(!is_definite_complete_rejection(&S3Error::HttpStatus {
            status: 404,
            code: "NoSuchUpload".to_string(),
            message: "gone".to_string(),
            retry_after: None,
        }));
        assert!(!is_definite_complete_rejection(&S3Error::HttpStatus {
            status: 429,
            code: "SlowDown".to_string(),
            message: "rate limited".to_string(),
            retry_after: Some(Duration::from_secs(5)),
        }));
        assert!(!is_definite_complete_rejection(&S3Error::HttpStatus {
            status: 503,
            code: "ServiceUnavailable".to_string(),
            message: "busy".to_string(),
            retry_after: None,
        }));
        assert!(!is_definite_complete_rejection(&S3Error::HttpStatus {
            status: 200,
            code: "AmbiguousPost200Error".to_string(),
            message: "HTTP 200 error body".to_string(),
            retry_after: None,
        }));
        assert!(!is_definite_complete_rejection(&S3Error::Protocol(
            "malformed XML after HTTP 200".to_string()
        )));
        assert!(!is_definite_complete_rejection(&S3Error::Signing(
            "clock skew".to_string()
        )));
        assert!(!is_definite_complete_rejection(&S3Error::NotFound {
            key: "prod/blobs/aa/bb/id".to_string()
        }));
    }
}
