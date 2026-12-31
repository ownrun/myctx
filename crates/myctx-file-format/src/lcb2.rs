use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::Arc;

use chacha20poly1305::aead::{self, Aead, AeadInOut as _, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::{Hkdf, InvalidLength};
use myctx_secret::{KeyLengthError, SecretKey};
use myctx_types::{BlobId, BlobIdError, GenerationId, Sha256Hex, StoreId, StoreIdError};
use nutype::nutype;
use rand::Rng as _;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::encryptor::Encryptor;
use crate::key_file::{GenerationKey, RecoveryKey, StoreKeys, VerifiedKey};

/// Fixed plaintext chunk size for `LCB2` encrypted records (`2^20` = 1 MiB).
pub const LCB2_CHUNK_BYTES: u64 = 1_048_576;

/// Per-record AEAD overhead for `LCB2` (`24` B nonce + `16` B Poly1305 tag).
pub const LCB2_RECORD_OVERHEAD_BYTES: u64 = 40;

/// Full encrypted record byte length for `LCB2` (`LCB2_CHUNK_BYTES + LCB2_RECORD_OVERHEAD_BYTES`).
pub const LCB2_FULL_RECORD_BYTES: u64 = LCB2_CHUNK_BYTES + LCB2_RECORD_OVERHEAD_BYTES;

/// Fixed authenticated EOF footer length for `LCB2` (`160` bytes).
pub const LCB2_FOOTER_BYTES: u64 = 160;

/// Maximum number of `LCB2` records (`u32::MAX`, `chunk_idx` in `0..num_chunks`).
const LCB2_MAX_CHUNKS: u64 = u32::MAX as u64;

/// Maximum plaintext byte length representable in `LCB2` (`(2^32 - 1) * 1 MiB`).
pub const LCB2_MAX_PLAINTEXT_BYTES: u64 = LCB2_MAX_CHUNKS * LCB2_CHUNK_BYTES;

/// Compute exact total `LCB2` ciphertext object length `L_c` for a plaintext byte length `L_p`.
/// Returns `None` if `plaintext_len` exceeds `LCB2_MAX_PLAINTEXT_BYTES` or overflows `u64`.
pub fn lcb2_ciphertext_len(plaintext_len: u64) -> Option<u64> {
    if plaintext_len == 0 {
        return Some(LCB2_RECORD_OVERHEAD_BYTES + LCB2_FOOTER_BYTES);
    }
    if plaintext_len > LCB2_MAX_PLAINTEXT_BYTES {
        return None;
    }
    let num_chunks = ((plaintext_len - 1) / LCB2_CHUNK_BYTES) + 1;
    plaintext_len
        .checked_add(num_chunks.checked_mul(LCB2_RECORD_OVERHEAD_BYTES)?)?
        .checked_add(LCB2_FOOTER_BYTES)
}

/// 4-byte `LCB2` leading magic bytes.
const LCB2_MAGIC: &[u8; 4] = b"LCB2";

/// 4-byte `LCB2` trailing EOF footer magic bytes.
const LCB2_FOOTER_MAGIC: &[u8; 4] = b"2BCL";

/// `LCB2` container wire format version. Version 3 uses the myctx stream key domain.
const LCB2_VERSION: u16 = 3;

/// Fixed `log2(chunk_size)` for `LCB2` (`2^20 = 1_048_576` B).
const LCB2_CHUNK_LOG2: u8 = 20;

/// Reserved `LCB2` flags byte (must be `0x00`).
const LCB2_FLAGS: u8 = 0x00;

/// HKDF-SHA256 `info` string for deriving `stream_key` from `file_key`.
const LCB2_STREAM_KEY_INFO: &[u8] = b"myctx-lcb2-stream-v1";

/// XChaCha20-Poly1305 extended nonce length (`24` bytes).
pub const LCB2_NONCE_BYTES: usize = 24;

/// Exact per-record AAD length (`4 + 16 + 4 + 16 + 4 + 1 = 45` bytes).
const LCB2_RECORD_AAD_BYTES: usize = 45;

/// Exact EOF footer AAD prefix length (`0..52`).
const LCB2_FOOTER_AAD_BYTES: usize = 52;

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
    #[error("plaintext_len {0} exceeds LCB2_MAX_PLAINTEXT_BYTES")]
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
    #[error("LCB2 ciphertext too short ({0} bytes, minimum 200)")]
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
    #[error("LCB2 whole-object SHA-256 mismatch against authenticated EOF footer")]
    DamagedContents,
    #[error("LCB2 records do not end where the footer says")]
    RecordsEnd,
    #[error("failed reading LCB2 input")]
    Read(#[source] io::Error),
    #[error("failed writing recovered plaintext")]
    Write(#[source] io::Error),
}

/// Why a part of a file cannot be read. It is about the question and not about the file.
#[derive(Debug, thiserror::Error)]
pub enum RangeError {
    #[error("plaintext_len {0} exceeds LCB2_MAX_PLAINTEXT_BYTES")]
    TooLong(u64),
    #[error("invalid byte range for 0-byte LCB2 blob")]
    OfEmpty,
    #[error("range start {start} >= plaintext_len {plaintext_len}")]
    Start { start: u64, plaintext_len: u64 },
    #[error("range end {end} < start {start}")]
    End { start: u64, end: u64 },
}

/// Each file has its own. The end of the file has it, encrypted with a key of the store.
#[nutype(constructor(visibility = pub(crate)), derive(Debug, AsRef))]
pub struct FileKey(SecretKey<32>);

impl FileKey {
    pub fn generate() -> Self {
        Self::new(SecretKey::generate())
    }
}

/// Encrypts the contents of one file. It is derived from the [`FileKey`] and never saved.
#[nutype(constructor(visibility = private), derive(Debug, AsRef))]
struct StreamKey(SecretKey<32>);

/// Derive the domain-separated 32-byte `LCB2` record stream key from `file_key` and `blob_id`:
/// `HKDF-SHA256(ikm = file_key, salt = blob_id[16], info = b"myctx-lcb2-stream-v1")`.
fn derive_lcb2_stream_key(file_key: &FileKey, blob_id: BlobId) -> Result<StreamKey, Lcb2Error> {
    file_key.as_ref().expose_to(|key| {
        let hk = Hkdf::<Sha256>::new(Some(blob_id.as_bytes()), key);
        let mut out = vec![0u8; 32];
        hk.expand(LCB2_STREAM_KEY_INFO, &mut out)?;
        Ok(StreamKey::new(out.try_into()?))
    })
}

/// Construct the exact 45-byte per-record Associated Data:
/// `b"LCB2" || store_id[16] || gen_id_be32 || blob_id[16] || chunk_idx_be32 || is_final[1]`.
fn build_record_aad(
    store_id: StoreId,
    gen_id: GenerationId,
    blob_id: BlobId,
    chunk_idx: u32,
    is_final: bool,
) -> [u8; LCB2_RECORD_AAD_BYTES] {
    let mut aad = [0u8; LCB2_RECORD_AAD_BYTES];
    aad[0..4].copy_from_slice(LCB2_MAGIC);
    aad[4..20].copy_from_slice(store_id.as_bytes());
    aad[20..24].copy_from_slice(&gen_id.get().to_be_bytes());
    aad[24..40].copy_from_slice(blob_id.as_bytes());
    aad[40..44].copy_from_slice(&chunk_idx.to_be_bytes());
    aad[44] = u8::from(is_final);
    aad
}

/// Appends one record to `out` and encrypts it there. Only tests choose the nonce.
fn append_lcb2_record(
    stream_key: &StreamKey,
    nonce: &[u8; LCB2_NONCE_BYTES],
    aad: &[u8; LCB2_RECORD_AAD_BYTES],
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), Lcb2Error> {
    if plaintext.len() > LCB2_CHUNK_BYTES as usize {
        return Err(Lcb2Error::ChunkTooLong(plaintext.len()));
    }
    let start = out.len();
    out.reserve(plaintext.len() + LCB2_RECORD_OVERHEAD_BYTES as usize);
    out.extend_from_slice(nonce);
    out.extend_from_slice(plaintext);
    let tag = stream_key
        .as_ref()
        .expose_to(|key| {
            XChaCha20Poly1305::new(key.into()).encrypt_inout_detached(
                &XNonce::from(*nonce),
                aad,
                (&mut out[start + LCB2_NONCE_BYTES..]).into(),
            )
        })
        .map_err(|err| {
            // The contents must not stay there unencrypted.
            out.truncate(start);
            Lcb2Error::Encrypt(err)
        })?;
    out.extend_from_slice(&tag);
    Ok(())
}

/// Decrypt and authenticate a single `LCB2` record (`nonce[24] || ct || tag[16]`).
fn decrypt_lcb2_record(
    stream_key: &StreamKey,
    aad: &[u8; LCB2_RECORD_AAD_BYTES],
    record: &[u8],
) -> Result<Vec<u8>, Lcb2Error> {
    let allowed = LCB2_RECORD_OVERHEAD_BYTES as usize..=LCB2_FULL_RECORD_BYTES as usize;
    let (nonce, ct_and_tag) = record
        .split_first_chunk::<LCB2_NONCE_BYTES>()
        .filter(|_| allowed.contains(&record.len()))
        .ok_or(Lcb2Error::RecordLength(record.len()))?;
    let nonce = XNonce::from(*nonce);
    stream_key
        .as_ref()
        .expose_to(|key| {
            XChaCha20Poly1305::new(key.into()).decrypt(
                &nonce,
                Payload {
                    msg: ct_and_tag,
                    aad: aad.as_slice(),
                },
            )
        })
        .map_err(Lcb2Error::DamagedRecord)
}

/// Unauthenticated header fields parsed from bytes `0..52` of a 160-byte `LCB2` EOF footer.
/// Must be authenticated via `open_lcb2_footer_*` before trusting any field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lcb2FooterHeader {
    pub store_id: StoreId,
    pub gen_id: GenerationId,
    pub blob_id: BlobId,
    pub plaintext_len: u64,
}

/// Authenticated 160-byte `LCB2` EOF footer with unwrapped `file_key` and `plaintext_sha256`.
#[derive(Debug)]
pub struct AuthenticatedLcb2Footer {
    header: Lcb2FooterHeader,
    pub(crate) file_key: FileKey,
    pub(crate) plaintext_sha256: [u8; 32],
}

impl AuthenticatedLcb2Footer {
    /// Which file this is, and its size. All of it was checked.
    pub fn header(&self) -> &Lcb2FooterHeader {
        &self.header
    }

    pub(crate) fn plaintext_sha256_hex(&self) -> String {
        hex::encode(self.plaintext_sha256)
    }

    /// Constant-time comparison with the recorded checksum.
    fn matches_sha256_hex(&self, expected_hex: &Sha256Hex) -> bool {
        let actual_hex = self.plaintext_sha256_hex();
        bool::from(actual_hex.as_bytes().ct_eq(expected_hex.as_bytes()))
    }

    /// Whether the encrypted file has the length that the footer says, and is the file that the caller wants.
    fn check(
        &self,
        total_ct_len: u64,
        expected_size: Option<u64>,
        expected_sha256: Option<&Sha256Hex>,
    ) -> Result<(), Lcb2Error> {
        let plaintext_len = self.header.plaintext_len;
        let expected_ct_len =
            lcb2_ciphertext_len(plaintext_len).ok_or(Lcb2Error::TooLong(plaintext_len))?;
        if total_ct_len != expected_ct_len {
            return Err(Lcb2Error::Length {
                expected: expected_ct_len,
                plaintext_len,
                found: total_ct_len,
            });
        }
        if let Some(expected) = expected_size
            && plaintext_len != expected
        {
            return Err(Lcb2Error::OtherSize {
                expected,
                found: plaintext_len,
            });
        }
        if let Some(expected) = expected_sha256
            && !self.matches_sha256_hex(expected)
        {
            return Err(Lcb2Error::OtherHash);
        }
        Ok(())
    }
}

/// Parse and structurally validate a 160-byte `LCB2` EOF footer prefix/suffix (before AEAD open).
fn parse_lcb2_footer_header(footer_bytes: &[u8]) -> Result<Lcb2FooterHeader, Lcb2Error> {
    if footer_bytes.len() != LCB2_FOOTER_BYTES as usize {
        return Err(Lcb2Error::FooterLength(footer_bytes.len()));
    }
    if &footer_bytes[0..4] != LCB2_MAGIC || &footer_bytes[156..160] != LCB2_FOOTER_MAGIC {
        return Err(Lcb2Error::Magic);
    }
    let version = u16::from_be_bytes([footer_bytes[4], footer_bytes[5]]);
    [
        ("version", version, LCB2_VERSION),
        ("chunk_log2", footer_bytes[6].into(), LCB2_CHUNK_LOG2.into()),
        ("flags", footer_bytes[7].into(), LCB2_FLAGS.into()),
    ]
    .into_iter()
    .try_for_each(|(field, found, expected)| {
        if found == expected {
            return Ok(());
        }
        Err(Lcb2Error::Unsupported {
            field,
            found,
            expected,
        })
    })?;

    let mut store_bytes = [0u8; 16];
    store_bytes.copy_from_slice(&footer_bytes[8..24]);
    let store_id = StoreId::from_uuid(Uuid::from_bytes(store_bytes)).map_err(Lcb2Error::StoreId)?;

    let gen_id = GenerationId::try_from(u32::from_be_bytes([
        footer_bytes[24],
        footer_bytes[25],
        footer_bytes[26],
        footer_bytes[27],
    ]))
    .map_err(|_zero| Lcb2Error::ZeroGeneration)?;

    let mut blob_bytes = [0u8; 16];
    blob_bytes.copy_from_slice(&footer_bytes[28..44]);
    let blob_id = BlobId::from_uuid(Uuid::from_bytes(blob_bytes)).map_err(Lcb2Error::BlobId)?;

    let plaintext_len = u64::from_be_bytes([
        footer_bytes[44],
        footer_bytes[45],
        footer_bytes[46],
        footer_bytes[47],
        footer_bytes[48],
        footer_bytes[49],
        footer_bytes[50],
        footer_bytes[51],
    ]);
    if plaintext_len > LCB2_MAX_PLAINTEXT_BYTES {
        return Err(Lcb2Error::TooLong(plaintext_len));
    }

    Ok(Lcb2FooterHeader {
        store_id,
        gen_id,
        blob_id,
        plaintext_len,
    })
}

/// Seal the exact 160-byte authenticated `LCB2` EOF footer using an explicit 24-byte nonce.
fn seal_lcb2_footer_with_nonce(
    generation_key: &GenerationKey,
    footer_nonce: &[u8; LCB2_NONCE_BYTES],
    header: Lcb2FooterHeader,
    file_key: &FileKey,
    plaintext_sha256: &[u8; 32],
) -> Result<[u8; LCB2_FOOTER_BYTES as usize], Lcb2Error> {
    let Lcb2FooterHeader {
        store_id,
        gen_id,
        blob_id,
        plaintext_len,
    } = header;
    if plaintext_len > LCB2_MAX_PLAINTEXT_BYTES {
        return Err(Lcb2Error::TooLong(plaintext_len));
    }

    let mut footer = [0u8; LCB2_FOOTER_BYTES as usize];
    footer[0..4].copy_from_slice(LCB2_MAGIC);
    footer[4..6].copy_from_slice(&LCB2_VERSION.to_be_bytes());
    footer[6] = LCB2_CHUNK_LOG2;
    footer[7] = LCB2_FLAGS;
    footer[8..24].copy_from_slice(store_id.as_bytes());
    footer[24..28].copy_from_slice(&gen_id.get().to_be_bytes());
    footer[28..44].copy_from_slice(blob_id.as_bytes());
    footer[44..52].copy_from_slice(&plaintext_len.to_be_bytes());
    footer[52..76].copy_from_slice(footer_nonce);

    let wrapped = generation_key
        .as_ref()
        .expose_to(|key| {
            let mut secret_payload = Zeroizing::new([0u8; 64]);
            secret_payload[0..32].copy_from_slice(file_key.as_ref().expose());
            secret_payload[32..64].copy_from_slice(plaintext_sha256);
            XChaCha20Poly1305::new(key.into()).encrypt(
                &XNonce::from(*footer_nonce),
                Payload {
                    msg: &secret_payload[..],
                    aad: &footer[0..LCB2_FOOTER_AAD_BYTES],
                },
            )
        })
        .map_err(Lcb2Error::Encrypt)?;
    footer[76..156].copy_from_slice(&wrapped);
    footer[156..160].copy_from_slice(LCB2_FOOTER_MAGIC);
    Ok(footer)
}

/// Seal the 160-byte authenticated `LCB2` EOF footer with a fresh 192-bit OS CSPRNG nonce.
pub fn seal_lcb2_footer(
    key: &VerifiedKey,
    blob_id: BlobId,
    plaintext_len: u64,
    file_key: &FileKey,
    plaintext_sha256: &[u8; 32],
) -> Result<[u8; LCB2_FOOTER_BYTES as usize], Lcb2Error> {
    let mut nonce = [0u8; LCB2_NONCE_BYTES];
    rand::rng().fill_bytes(&mut nonce);
    seal_lcb2_footer_with_nonce(
        &key.key,
        &nonce,
        Lcb2FooterHeader {
            store_id: key.store_id,
            gen_id: key.gen_id,
            blob_id,
            plaintext_len,
        },
        file_key,
        plaintext_sha256,
    )
}

/// Open and authenticate a 160-byte `LCB2` EOF footer using a `gen_id -> generation_key` lookup closure.
fn open_lcb2_footer_with_lookup(
    footer_bytes: &[u8],
    expected_store_id: StoreId,
    expected_blob_id: BlobId,
    lookup_key: impl FnOnce(GenerationId) -> Result<Arc<GenerationKey>, Lcb2Error>,
    total_ct_len: u64,
    expected_size: Option<u64>,
    expected_sha256: Option<&Sha256Hex>,
) -> Result<AuthenticatedLcb2Footer, Lcb2Error> {
    let header = parse_lcb2_footer_header(footer_bytes)?;
    if header.store_id != expected_store_id {
        return Err(Lcb2Error::OtherStore {
            expected: expected_store_id,
            found: header.store_id,
        });
    }
    if header.blob_id != expected_blob_id {
        return Err(Lcb2Error::OtherBlob {
            expected: expected_blob_id,
            found: header.blob_id,
        });
    }

    let generation_key = lookup_key(header.gen_id)?;
    let mut footer_nonce = [0u8; LCB2_NONCE_BYTES];
    footer_nonce.copy_from_slice(&footer_bytes[52..76]);
    let (file_key, plaintext_sha256) = (*generation_key).as_ref().expose_to(|key| {
        let decrypted = Zeroizing::new(
            XChaCha20Poly1305::new(key.into())
                .decrypt(
                    &XNonce::from(footer_nonce),
                    Payload {
                        msg: &footer_bytes[76..156],
                        aad: &footer_bytes[0..LCB2_FOOTER_AAD_BYTES],
                    },
                )
                .map_err(Lcb2Error::DamagedFooter)?,
        );
        let mut plaintext_sha256 = [0u8; 32];
        plaintext_sha256.copy_from_slice(&decrypted[32..64]);
        let file_key = FileKey::new(decrypted[0..32].to_vec().try_into()?);
        Ok::<_, Lcb2Error>((file_key, plaintext_sha256))
    })?;

    // It can be the last copy, and nobody needs it any more.
    drop(generation_key);

    let footer = AuthenticatedLcb2Footer {
        header,
        file_key,
        plaintext_sha256,
    };
    footer.check(total_ct_len, expected_size, expected_sha256)?;
    Ok(footer)
}

/// Opens the 160 bytes at the end of the file `expected_blob_id`, and checks that they belong to it. The encrypted file
/// has `total_ct_len` bytes, and that must be the length that they say. `expected_size` and `expected_sha256` are those
/// of the contents, if the caller knows them.
pub fn open_lcb2_footer(
    footer_bytes: &[u8],
    keys: &StoreKeys,
    expected_blob_id: BlobId,
    total_ct_len: u64,
    expected_size: Option<u64>,
    expected_sha256: Option<&Sha256Hex>,
) -> Result<AuthenticatedLcb2Footer, Lcb2Error> {
    open_lcb2_footer_with_lookup(
        footer_bytes,
        keys.store_id(),
        expected_blob_id,
        |gen_id| {
            keys.key(gen_id)
                .map(|key| Arc::clone(&key.key))
                .ok_or(Lcb2Error::NoKey {
                    gen_id,
                    store_id: keys.store_id(),
                })
        },
        total_ct_len,
        expected_size,
        expected_sha256,
    )
}

/// Computed `LCB2` record-slice plan for an HTTP `Range` or full-object read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lcb2RangePlan {
    pub plaintext_len: u64,
    pub total_ct_len: u64,
    pub(crate) num_chunks: u64,
    pub(crate) last_rec_len: usize,
    pub start: u64,
    pub end_inclusive: u64,
    pub content_length: u64,
    pub(crate) c_first: u64,
    pub(crate) c_last: u64,
    pub(crate) skip_first: usize,
    pub(crate) take_last: usize,
    pub ct_start: u64,
    pub ct_end: u64,
    pub(crate) is_full_span: bool,
}

impl Lcb2RangePlan {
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

/// Compute `num_chunks` for `plaintext_len` (`1` for 0-byte empty file).
fn lcb2_num_chunks(plaintext_len: u64) -> Result<u64, Lcb2Error> {
    if plaintext_len == 0 {
        return Ok(1);
    }
    if plaintext_len > LCB2_MAX_PLAINTEXT_BYTES {
        return Err(Lcb2Error::TooLong(plaintext_len));
    }
    Ok(((plaintext_len - 1) / LCB2_CHUNK_BYTES) + 1)
}

/// Compute exact encrypted record byte length for the final record (`chunk_idx = num_chunks - 1`).
fn lcb2_last_record_len(plaintext_len: u64) -> Result<usize, Lcb2Error> {
    if plaintext_len == 0 {
        return Ok(LCB2_RECORD_OVERHEAD_BYTES as usize);
    }
    let num_chunks = lcb2_num_chunks(plaintext_len)?;
    let last_pt_len = plaintext_len - (num_chunks - 1) * LCB2_CHUNK_BYTES;
    Ok((last_pt_len + LCB2_RECORD_OVERHEAD_BYTES) as usize)
}

/// Compute the exact O(1) `LCB2` ciphertext fetch range and chunk bounds for `(start, end_inclusive)`.
pub fn plan_lcb2_range(
    plaintext_len: u64,
    start: u64,
    end_inclusive: Option<u64>,
) -> Result<Lcb2RangePlan, RangeError> {
    let too_long = || RangeError::TooLong(plaintext_len);
    let total_ct_len = lcb2_ciphertext_len(plaintext_len).ok_or_else(too_long)?;
    let num_chunks = lcb2_num_chunks(plaintext_len).map_err(|_too_long| too_long())?;
    let last_rec_len = lcb2_last_record_len(plaintext_len).map_err(|_too_long| too_long())?;

    if plaintext_len == 0 {
        if start != 0 || end_inclusive.is_some() {
            return Err(RangeError::OfEmpty);
        }
        return Ok(Lcb2RangePlan {
            plaintext_len: 0,
            total_ct_len,
            num_chunks: 1,
            last_rec_len: LCB2_RECORD_OVERHEAD_BYTES as usize,
            start: 0,
            end_inclusive: 0,
            content_length: 0,
            c_first: 0,
            c_last: 0,
            skip_first: 0,
            take_last: 0,
            ct_start: 0,
            ct_end: LCB2_RECORD_OVERHEAD_BYTES - 1,
            is_full_span: true,
        });
    }

    if start >= plaintext_len {
        return Err(RangeError::Start {
            start,
            plaintext_len,
        });
    }
    let end = end_inclusive
        .unwrap_or(plaintext_len - 1)
        .min(plaintext_len - 1);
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
    let is_full_span = c_first == 0 && c_last + 1 == num_chunks;

    Ok(Lcb2RangePlan {
        plaintext_len,
        total_ct_len,
        num_chunks,
        last_rec_len,
        start,
        end_inclusive: end,
        content_length,
        c_first,
        c_last,
        skip_first,
        take_last,
        ct_start,
        ct_end,
        is_full_span,
    })
}

/// Encrypts the chunks of one file in their order, and keeps the hash of its contents.
///
/// Only [`Self::finish`] marks a record as the last one and makes the footer, and nothing can follow it. So a file
/// that was cut off never looks complete.
#[derive(Debug)]
pub(crate) struct RecordSealer {
    key: VerifiedKey,
    blob_id: BlobId,
    file_key: FileKey,
    stream_key: StreamKey,
    next_chunk: u32,
    hasher: Sha256,
}

impl RecordSealer {
    /// Goes on with a file at `next_chunk`. `hasher` has read all chunks before it.
    pub(crate) fn resume(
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
    pub(crate) fn into_hasher(self) -> Sha256 {
        self.hasher
    }

    /// Appends the record of a full chunk that another one follows.
    pub(crate) fn seal(&mut self, chunk: &[u8], out: &mut Vec<u8>) -> Result<(), Lcb2Error> {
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
    pub(crate) fn finish(mut self, chunk: &[u8], out: &mut Vec<u8>) -> Result<[u8; 32], Lcb2Error> {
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
        let mut nonce = [0u8; LCB2_NONCE_BYTES];
        rand::rng().fill_bytes(&mut nonce);
        append_lcb2_record(&self.stream_key, &nonce, &aad, chunk, out)?;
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
    let mut encryptor = Encryptor::new(key.clone(), blob_id)?;
    encryptor.push(plaintext, &mut out)?;
    let plaintext_sha256 = encryptor.finish(&mut out)?;
    debug_assert_eq!(out.len() as u64, expected_ct_len);
    Ok((out, plaintext_sha256))
}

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

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashSet;
    use std::io::Cursor;

    use anyhow::{Context, Result};
    use rstest::rstest;

    use super::*;
    use crate::key_file::tests::{store_keys, verified_key};

    pub(crate) fn test_store_id() -> Result<StoreId> {
        Ok(StoreId::parse("01950a1b-0000-7000-8000-000000000001")?)
    }

    pub(crate) fn test_blob_id() -> Result<BlobId> {
        Ok(BlobId::parse("01950a1b-0000-7000-8000-000000000099")?)
    }

    /// A key or nonce for the fixed values. No byte is in it twice, so bytes in another order give other values.
    fn fixed<const N: usize>(first: usize, step: usize) -> [u8; N] {
        std::array::from_fn(|i| (first + i * step) as u8)
    }

    pub(crate) fn fixed_generation_key() -> Result<GenerationKey> {
        generation_key_from(fixed(3, 17))
    }

    pub(crate) fn fixed_file_key() -> Result<FileKey> {
        Ok(FileKey::new(fixed::<32>(0xE1, 251).to_vec().try_into()?))
    }

    /// The nonce of a chunk. The first one is also the nonce of the saved uploads.
    pub(crate) fn fixed_nonce(chunk: usize) -> [u8; 24] {
        fixed(0x51 + chunk, 7)
    }

    fn fixed_footer_nonce() -> [u8; 24] {
        fixed(0x0B, 11)
    }

    pub(crate) fn generation_key_from(bytes: [u8; 32]) -> Result<GenerationKey> {
        Ok(GenerationKey::new(bytes.to_vec().try_into()?))
    }

    fn make_store_keys(
        store_id: StoreId,
        gen_id: GenerationId,
        generation_key: GenerationKey,
    ) -> Result<StoreKeys> {
        store_keys(&verified_key(store_id, gen_id, generation_key))
    }

    pub(crate) fn fixed_key() -> Result<VerifiedKey> {
        let store_id = test_store_id()?;
        Ok(verified_key(
            store_id,
            GenerationId::FIRST,
            fixed_generation_key()?,
        ))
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

    /// The key of [`write_file`].
    fn fixed_recovery_key() -> Result<RecoveryKey> {
        Ok(RecoveryKey {
            store_id: test_store_id()?,
            gen_id: GenerationId::try_from(7)?,
            key: Arc::new(fixed_generation_key()?),
        })
    }

    #[test]
    fn deterministic_lcb2_vector_record_and_footer() -> Result<()> {
        let store_id = test_store_id()?;
        let blob_id = BlobId::parse("01950a1b-0000-7000-8000-00000000a1b2")?;
        let gen_id = GenerationId::try_from(7)?;
        let generation_key = fixed_generation_key()?;
        let file_key = fixed_file_key()?;
        let rec_nonce = fixed_nonce(0);
        let footer_nonce = fixed_footer_nonce();
        let plaintext = b"deterministic LCB2 vector payload";
        let pt_sha: [u8; 32] = Sha256::digest(plaintext).into();

        let stream_key = derive_lcb2_stream_key(&file_key, blob_id)?;
        // Re-deriving produces identical stream_key; different blob_id produces different stream_key
        assert_eq!(
            stream_key.as_ref(),
            derive_lcb2_stream_key(&file_key, blob_id)?.as_ref()
        );
        assert_ne!(
            stream_key.as_ref(),
            derive_lcb2_stream_key(&file_key, BlobId::now_v7())?.as_ref()
        );

        let aad = build_record_aad(store_id, gen_id, blob_id, 0, true);
        assert_eq!(aad.len(), 45);
        assert_eq!(&aad[0..4], b"LCB2");
        assert_eq!(&aad[20..24], &7u32.to_be_bytes());
        assert_eq!(aad[44], 1);

        let mut rec = Vec::new();
        append_lcb2_record(&stream_key, &rec_nonce, &aad, plaintext, &mut rec)?;
        assert_eq!(rec.len(), 24 + plaintext.len() + 16);

        let header = Lcb2FooterHeader {
            store_id,
            gen_id,
            blob_id,
            plaintext_len: plaintext.len() as u64,
        };
        let footer = seal_lcb2_footer_with_nonce(
            &generation_key,
            &footer_nonce,
            header,
            &file_key,
            &pt_sha,
        )?;
        assert_eq!(footer.len(), 160);
        assert_eq!(&footer[0..4], b"LCB2");
        assert_eq!(&footer[4..6], &3u16.to_be_bytes());
        let mut rc1_footer = footer;
        rc1_footer[4..6].copy_from_slice(&2u16.to_be_bytes());
        assert!(matches!(
            parse_lcb2_footer_header(&rc1_footer),
            Err(Lcb2Error::Unsupported {
                field: "version",
                found: 2,
                expected: 3
            })
        ));
        assert_eq!(footer[6], 20);
        assert_eq!(footer[7], 0);
        assert_eq!(&footer[156..160], b"2BCL");

        let mut blob = Vec::with_capacity(rec.len() + footer.len());
        blob.extend_from_slice(&rec);
        blob.extend_from_slice(&footer);

        assert_eq!(
            hex::encode(stream_key.as_ref().expose()),
            "c6f496e36fc5c8ee7f2956d235f82f05c2de14033e0566f921b9a93bfec6972a"
        );
        assert_eq!(blob, include_bytes!("../tests/saved/small.lcb2"));

        let keys = make_store_keys(store_id, gen_id, generation_key)?;
        let (decrypted, auth_footer) = decrypt_lcb2_bytes(
            &blob,
            &keys,
            blob_id,
            Some(plaintext.len() as u64),
            Some(&Sha256Hex::try_new(hex::encode(pt_sha))?),
        )?;
        assert_eq!(decrypted, plaintext);
        assert_eq!(auth_footer.header.gen_id, gen_id);
        assert_eq!(auth_footer.plaintext_sha256, pt_sha);
        Ok(())
    }

    /// A file as the code writes it, only with these keys and nonces.
    fn write_file_with(
        key: &VerifiedKey,
        file_key: &FileKey,
        blob_id: BlobId,
        contents: &[u8],
        nonces: &[[u8; 24]],
        footer_nonce: &[u8; 24],
    ) -> Result<Vec<u8>> {
        let stream_key = derive_lcb2_stream_key(file_key, blob_id)?;
        assert_eq!(nonces.len(), contents.len().div_ceil(1 << 20).max(1));
        let mut file = Vec::new();
        nonces.iter().enumerate().try_for_each(|(index, nonce)| {
            let chunk = &contents[index << 20..contents.len().min((index + 1) << 20)];
            let is_final = index + 1 == nonces.len();
            let aad = build_record_aad(key.store_id, key.gen_id, blob_id, index as u32, is_final);
            append_lcb2_record(&stream_key, nonce, &aad, chunk, &mut file)
        })?;
        let header = Lcb2FooterHeader {
            store_id: key.store_id,
            gen_id: key.gen_id,
            blob_id,
            plaintext_len: contents.len() as u64,
        };
        file.extend(seal_lcb2_footer_with_nonce(
            &key.key,
            footer_nonce,
            header,
            file_key,
            &Sha256::digest(contents).into(),
        )?);
        Ok(file)
    }

    fn write_file(blob_id: BlobId, contents: &[u8]) -> Result<Vec<u8>> {
        let key = verified_key(
            test_store_id()?,
            GenerationId::try_from(7)?,
            fixed_generation_key()?,
        );
        let chunks = contents.len().div_ceil(1 << 20).max(1);
        let nonces: Vec<_> = (0..chunks).map(fixed_nonce).collect();
        write_file_with(
            &key,
            &fixed_file_key()?,
            blob_id,
            contents,
            &nonces,
            &fixed_footer_nonce(),
        )
    }

    /// Writes the same contents again with the keys and nonces of `file`. The saved files below fix the bytes that this
    /// gives.
    pub(crate) fn write_again(file: &[u8], contents: &[u8]) -> Result<Vec<u8>> {
        let (key, blob_id) = (fixed_key()?, test_blob_id()?);
        let (records, footer) = file
            .split_last_chunk::<{ LCB2_FOOTER_BYTES as usize }>()
            .context("no footer")?;
        let opened = open_lcb2_footer(
            footer,
            &store_keys(&key)?,
            blob_id,
            file.len() as u64,
            None,
            None,
        )?;
        let nonces = records
            .chunks(LCB2_FULL_RECORD_BYTES as usize)
            .map(|record| record.first_chunk().copied().context("no nonce"))
            .collect::<Result<Vec<_>>>()?;
        assert_eq!(nonces.iter().collect::<HashSet<_>>().len(), nonces.len());
        let footer_nonce = footer[52..76].try_into()?;
        write_file_with(
            &key,
            &opened.file_key,
            blob_id,
            contents,
            &nonces,
            &footer_nonce,
        )
    }

    /// `tests/stores/saved.rs` of `myctx-blobs` opens the same files. Never make them again to repair a test.
    #[test]
    fn empty_and_large_files_keep_their_bytes() -> Result<()> {
        let empty = BlobId::parse("01950a1b-0000-7000-8000-00000000010a")?;
        assert_eq!(
            write_file(empty, b"")?,
            include_bytes!("../tests/saved/empty.lcb2")
        );

        let two_chunks = BlobId::parse("01950a1b-0000-7000-8000-00000000f7e8")?;
        let contents: Vec<u8> = (0..(1 << 20) + 17).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            hex::encode(Sha256::digest(write_file(two_chunks, &contents)?)),
            "37dcbd33ba52c00fef77a33d85eb979addc58da0e09df1160f6bdf7c973ccf27"
        );
        Ok(())
    }

    /// Each of these numbers uses more bytes than the ones in the other saved values.
    #[test]
    fn large_numbers_keep_their_bytes() -> Result<()> {
        let store_id = test_store_id()?;
        let blob_id = BlobId::parse("01950a1b-0000-7000-8000-00000000a1b2")?;
        let (chunk, size) = (0x0102, 0x01_0203_0405);
        let gen_id = GenerationId::try_from(0x0102_0304)?;
        let (generation_key, file_key) = (fixed_generation_key()?, fixed_file_key()?);

        let stream_key = derive_lcb2_stream_key(&file_key, blob_id)?;
        let aad = build_record_aad(store_id, gen_id, blob_id, chunk, false);
        let mut record = Vec::new();
        append_lcb2_record(&stream_key, &fixed_nonce(0), &aad, b"block", &mut record)?;
        assert_eq!(
            hex::encode(record),
            "51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2dde25bca3bc264793462def4ad47e717\
             eededc1e9b"
        );

        let header = Lcb2FooterHeader {
            store_id,
            gen_id,
            blob_id,
            plaintext_len: size,
        };
        let hash = fixed(0x21, 3);
        let footer = seal_lcb2_footer_with_nonce(
            &generation_key,
            &fixed_footer_nonce(),
            header,
            &file_key,
            &hash,
        )?;
        assert_eq!(
            hex::encode(footer),
            "4c4342320003140001950a1b0000700080000000000000010102030401950a1b0000700080000000\
             0000a1b200000001020304050b16212c37424d58636e79848f9aa5b0bbc6d1dce7f2fd08735173d1\
             736c66035b0d8572c6624a96c29213286fb52d55750055e08e6df887dbada8ea5810a0c3ab14d14b\
             6c2c0bdece4982970daac1e174d7a0274c7143018d6b7035b52ccd040c9ed699d1d732403242434c"
        );
        let keys = make_store_keys(store_id, gen_id, fixed_generation_key()?)?;
        let total = lcb2_ciphertext_len(header.plaintext_len).context("too long")?;
        let opened = open_lcb2_footer(&footer, &keys, blob_id, total, None, None)?;
        assert_eq!(opened.header, header);
        assert!(matches!(
            open_lcb2_footer(&footer, &keys, blob_id, total + 1, None, None),
            Err(Lcb2Error::Length { .. })
        ));
        Ok(())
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

    #[rstest]
    #[case::too_short(39)]
    #[case::too_long(1_048_617)]
    fn a_record_of_a_wrong_length_is_refused(#[case] length: usize) -> Result<()> {
        let stream_key = derive_lcb2_stream_key(&fixed_file_key()?, test_blob_id()?)?;
        let aad = build_record_aad(
            test_store_id()?,
            GenerationId::FIRST,
            test_blob_id()?,
            0,
            true,
        );
        assert!(matches!(
            decrypt_lcb2_record(&stream_key, &aad, &vec![0; length]),
            Err(Lcb2Error::RecordLength(found)) if found == length
        ));
        Ok(())
    }

    #[test]
    fn lcb2_range_plan_matches_rfc_boundary_table() -> Result<()> {
        // 10 MiB single byte: bytes=0-0 -> c 0..=0, ct 0..=1_048_615
        let p1 = plan_lcb2_range(10_485_760, 0, Some(0))?;
        assert_eq!(p1.total_ct_len, 10_486_320);
        assert_eq!((p1.c_first, p1.c_last), (0, 0));
        assert_eq!((p1.ct_start, p1.ct_end), (0, 1_048_615));
        assert_eq!((p1.skip_first, p1.take_last), (0, 1));
        assert!(!p1.is_full_span);

        // 10 MiB cross-chunk: bytes=1048575-1048576 -> c 0..=1, ct 0..=2_097_231
        let p2 = plan_lcb2_range(10_485_760, 1_048_575, Some(1_048_576))?;
        assert_eq!((p2.c_first, p2.c_last), (0, 1));
        assert_eq!((p2.ct_start, p2.ct_end), (0, 2_097_231));
        assert_eq!((p2.skip_first, p2.take_last), (1_048_575, 1));
        assert!(!p2.is_full_span);

        // 2_500_000 suffix 100 bytes: 2499900..=2499999 -> c 2..=2, ct 2097232..=2500119
        let p3 = plan_lcb2_range(2_500_000, 2_499_900, Some(2_499_999))?;
        assert_eq!(p3.total_ct_len, 2_500_280);
        assert_eq!((p3.c_first, p3.c_last), (2, 2));
        assert_eq!((p3.ct_start, p3.ct_end), (2_097_232, 2_500_119));
        assert!(!p3.is_full_span);

        // Exact 1 MiB full: c 0..=0, ct 0..=1_048_615, is_full_span = true
        let p4 = plan_lcb2_range(1_048_576, 0, None)?;
        assert_eq!(p4.total_ct_len, 1_048_776);
        assert_eq!((p4.c_first, p4.c_last), (0, 0));
        assert_eq!((p4.ct_start, p4.ct_end), (0, 1_048_615));
        assert!(p4.is_full_span);

        // 0-byte full: c 0..=0, ct 0..=39, is_full_span = true
        let p5 = plan_lcb2_range(0, 0, None)?;
        assert_eq!(p5.total_ct_len, 200);
        assert_eq!((p5.ct_start, p5.ct_end), (0, 39));
        assert!(p5.is_full_span);

        // An end after the file means its last byte
        let p6 = plan_lcb2_range(10, 3, Some(99))?;
        assert_eq!((p6.end_inclusive, p6.content_length), (9, 7));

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

    #[rstest]
    #[case::empty(0, Some(200))]
    #[case::one_byte(1, Some(201))]
    #[case::exact_1mib(1_048_576, Some(1_048_776))]
    #[case::one_mib_plus_one(1_048_577, Some(1_048_817))]
    #[case::two_point_five_mb(2_500_000, Some(2_500_280))]
    #[case::ten_mib(10_485_760, Some(10_486_320))]
    #[case::max_plaintext(LCB2_MAX_PLAINTEXT_BYTES, Some(LCB2_MAX_PLAINTEXT_BYTES + LCB2_MAX_CHUNKS * 40 + 160))]
    #[case::above_max_plaintext(LCB2_MAX_PLAINTEXT_BYTES + 1, None)]
    fn lcb2_ciphertext_len_matches_rfc_vectors(#[case] pt: u64, #[case] expected: Option<u64>) {
        assert_eq!(lcb2_ciphertext_len(pt), expected);
    }
}
