//! Why a file cannot be encrypted or decrypted.

use std::io;

use chacha20poly1305::aead;
use hkdf::InvalidLength;
use myctx_secret::KeyLengthError;
use myctx_types::{BlobId, BlobIdError, GenerationId, Sha256HexError, StoreId, StoreIdError};

use crate::sizes::{
    LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES, LCB2_MAX_PLAINTEXT_BYTES,
    LCB2_RECORD_OVERHEAD_BYTES,
};
use crate::upload_state::{CheckpointError, WrappedFileKeyError};

/// Why a file in the `LCB2` format cannot be written or read.
#[derive(Debug, thiserror::Error)]
pub enum Lcb2Error {
    #[error("LCB2 record plaintext length {0} exceeds maximum chunk size {max}", max = LCB2_CHUNK_BYTES)]
    ChunkTooLong(usize),
    #[error("each LCB2 chunk except the last must have {max} bytes, not {0}", max = LCB2_CHUNK_BYTES)]
    ChunkNotFull(usize),
    #[error("only the chunk of an empty file may be empty")]
    EmptyLastChunk,
    #[error("LCB2 record must have {min} to {max} bytes, not {0}", min = LCB2_RECORD_OVERHEAD_BYTES, max = LCB2_FULL_RECORD_BYTES)]
    RecordLength(usize),
    #[error("XChaCha20-Poly1305 encryption failed")]
    Encrypt(#[source] aead::Error),
    #[error("LCB2 record authentication failed")]
    DamagedRecord(#[source] aead::Error),
    /// Which record of the file it was.
    #[error("failed opening LCB2 record {index}")]
    Record {
        index: u64,
        #[source]
        source: Box<Self>,
    },
    #[error("LCB2 footer must be exactly {expected} bytes (got {0})", expected = LCB2_FOOTER_BYTES)]
    FooterLength(usize),
    #[error("invalid LCB2 footer magic")]
    Magic,
    #[error("unsupported LCB2 {field} {found} (expected {expected})")]
    Unsupported {
        field: &'static str,
        found: u16,
        expected: u16,
    },
    #[error("invalid store_id UUIDv7 in LCB2 footer")]
    StoreId(#[source] StoreIdError),
    #[error("invalid blob_id UUIDv7 in LCB2 footer")]
    BlobId(#[source] BlobIdError),
    #[error("LCB2 gen_id must be >= 1")]
    ZeroGeneration,
    #[error("plaintext_len {0} is more than {max}", max = LCB2_MAX_PLAINTEXT_BYTES)]
    TooLong(u64),
    #[error("LCB2 footer store_id mismatch: expected {expected}, got {found}")]
    OtherStore { expected: StoreId, found: StoreId },
    #[error("LCB2 footer blob_id mismatch: expected {expected}, got {found}")]
    OtherBlob { expected: BlobId, found: BlobId },
    #[error("LCB2 blob references generation {gen_id}, which is not in store {store_id} allowlist")]
    NoKey {
        gen_id: GenerationId,
        store_id: StoreId,
    },
    /// For recovering a file with one key.
    #[error("blob requires generation {needed}, but the key file contains generation {found}")]
    OtherGeneration {
        needed: GenerationId,
        found: GenerationId,
    },
    #[error("LCB2 EOF footer authentication failed")]
    DamagedFooter(#[source] aead::Error),
    #[error(transparent)]
    Derive(#[from] InvalidLength),
    #[error(transparent)]
    KeyLength(#[from] KeyLengthError),
    #[error("LCB2 ciphertext too short ({0} bytes, at least {min})", min = LCB2_RECORD_OVERHEAD_BYTES + LCB2_FOOTER_BYTES)]
    TooShort(u64),
    #[error(
        "LCB2 ciphertext length mismatch: expected {expected} for plaintext_len {plaintext_len}, got {found}"
    )]
    Length {
        expected: u64,
        plaintext_len: u64,
        found: u64,
    },
    #[error("LCB2 plaintext_len mismatch: footer has {found}, expected {expected}")]
    OtherSize { expected: u64, found: u64 },
    #[error("LCB2 plaintext_sha256 does not match the expected checksum")]
    OtherHash,
    /// For an upload in parts.
    #[error(transparent)]
    WrappedFileKey(#[from] WrappedFileKeyError),
    /// For an upload in parts.
    #[error(transparent)]
    Checkpoint(#[from] CheckpointError),
    #[error(transparent)]
    Sha256(#[from] Sha256HexError),
    #[error("LCB2 whole-object SHA-256 mismatch against authenticated EOF footer")]
    DamagedContents,
    #[error("LCB2 records do not end where the footer says")]
    RecordsEnd,
    #[error("failed reading LCB2 input")]
    Read(#[source] io::Error),
    #[error("failed writing recovered plaintext")]
    Write(#[source] io::Error),
}

impl Lcb2Error {
    /// For a reader that fails with this error. Only a file that is wrong has invalid data, not one that cannot be read.
    pub(crate) fn io_kind(&self) -> io::ErrorKind {
        match self {
            Self::Read(err) => err.kind(),
            Self::Record { source, .. } => source.io_kind(),
            _ => io::ErrorKind::InvalidData,
        }
    }
}
