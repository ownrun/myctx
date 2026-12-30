use chacha20poly1305::aead::{self, Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use myctx_secret::KeyLengthError;
use myctx_types::blob::LCB2_MAX_PLAINTEXT_BYTES;
use myctx_types::{BlobId, StoreId};
use rand::Rng as _;
use sha2::Sha256;
use sha2::digest::common::hazmat::{DeserializeStateError, SerializableState, SerializedState};

use super::envelope::GenerationKey;
use super::lcb2::{FileKey, LCB2_NONCE_BYTES};

/// 14-byte domain-separated prefix for Phase 2 multipart session DEK AAD (RFC 0006 Section 3.3).
pub const LCB2_SESSION_DEK_AAD_PREFIX: &[u8; 14] = b"LCB2-UPLOAD-V2";

/// Exact Phase 2 multipart session DEK AAD length (`14 + 16 + 4 + 16 + 8 = 58` bytes).
pub const LCB2_SESSION_DEK_AAD_BYTES: usize = 58;

/// Exact Phase 2 wrapped session DEK length (`24` B nonce + `32` B DEK + `16` B tag = `72` B).
pub const LCB2_WRAPPED_SESSION_DEK_BYTES: usize = 72;

/// Version tag (`u16` BE = `1`) prefixed to serialized `sha2::Sha256` checkpoints.
pub const SHA256_CHECKPOINT_VERSION: u16 = 1;

/// Raw `sha2::Sha256` `SerializableState` byte length (`32` state + `8` block_len + `64` buffer).
pub const SHA256_SERIALIZED_STATE_BYTES: usize = 104;

/// Exact versioned `Sha256` checkpoint byte length (`2` B version + `104` B state = `106` B).
pub const SHA256_CHECKPOINT_BYTES: usize = 106;

// ============================================================================
// Phase 2: Session DEK Wrapping (72 B) & Versioned Sha256 Checkpoint (106 B)
// ============================================================================

/// Why the wrapped key of an unfinished upload cannot be made or opened.
#[derive(Debug, thiserror::Error)]
pub enum SessionKeyError {
    #[error("session DEK gen_id must be >= 1")]
    ZeroGeneration,
    #[error("session DEK total_size_bytes {0} exceeds LCB2_MAX_PLAINTEXT_BYTES")]
    TooLong(u64),
    #[error("XChaCha20-Poly1305 session DEK encryption failed")]
    Encrypt(#[source] aead::Error),
    #[error("encrypted session DEK must be exactly {expected} bytes (got {0})", expected = LCB2_WRAPPED_SESSION_DEK_BYTES)]
    Length(usize),
    #[error("session DEK authentication failed")]
    CannotOpen(#[source] aead::Error),
    #[error(transparent)]
    KeyLength(#[from] KeyLengthError),
}

/// Why the saved hash of an unfinished upload cannot go on.
#[derive(Debug, thiserror::Error)]
pub enum CheckpointError {
    #[error("Sha256 checkpoint must be exactly {expected} bytes (got {0})", expected = SHA256_CHECKPOINT_BYTES)]
    Length(usize),
    #[error("unsupported Sha256 checkpoint version {0} (expected {expected})", expected = SHA256_CHECKPOINT_VERSION)]
    Version(u16),
    #[error("corrupt Sha256 checkpoint state")]
    State(#[source] DeserializeStateError),
}

/// Construct the exact 58-byte domain-separated AAD for Phase 2 multipart session DEK wrapping:
/// `b"LCB2-UPLOAD-V2" || store_id[16] || gen_id_be32 || blob_id[16] || total_size_bytes_be64`.
pub fn build_session_dek_aad(
    store_id: StoreId,
    gen_id: u32,
    blob_id: BlobId,
    total_size_bytes: u64,
) -> [u8; LCB2_SESSION_DEK_AAD_BYTES] {
    let mut aad = [0u8; LCB2_SESSION_DEK_AAD_BYTES];
    aad[0..14].copy_from_slice(LCB2_SESSION_DEK_AAD_PREFIX);
    aad[14..30].copy_from_slice(store_id.as_bytes());
    aad[30..34].copy_from_slice(&gen_id.to_be_bytes());
    aad[34..50].copy_from_slice(blob_id.as_bytes());
    aad[50..58].copy_from_slice(&total_size_bytes.to_be_bytes());
    aad
}

/// Wrap a 32-byte `per_blob_dek` under `gen_kek` with an explicit 24-byte nonce and
/// 58-byte `session_dek_aad`, returning `nonce[24] || wrapped_dek[48]` (exact 72 bytes).
pub fn wrap_session_dek_with_nonce(
    gen_kek: &GenerationKey,
    nonce: &[u8; LCB2_NONCE_BYTES],
    store_id: StoreId,
    gen_id: u32,
    blob_id: BlobId,
    total_size_bytes: u64,
    per_blob_dek: &FileKey,
) -> Result<[u8; LCB2_WRAPPED_SESSION_DEK_BYTES], SessionKeyError> {
    if gen_id == 0 {
        return Err(SessionKeyError::ZeroGeneration);
    }
    if total_size_bytes > LCB2_MAX_PLAINTEXT_BYTES {
        return Err(SessionKeyError::TooLong(total_size_bytes));
    }

    let aad = build_session_dek_aad(store_id, gen_id, blob_id, total_size_bytes);
    let cipher = XChaCha20Poly1305::new(gen_kek.as_ref().expose().into());
    let xnonce = XNonce::from(*nonce);
    let wrapped = cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: per_blob_dek.as_ref().expose(),
                aad: aad.as_slice(),
            },
        )
        .map_err(SessionKeyError::Encrypt)?;

    let mut out = [0u8; LCB2_WRAPPED_SESSION_DEK_BYTES];
    out[0..LCB2_NONCE_BYTES].copy_from_slice(nonce);
    out[LCB2_NONCE_BYTES..LCB2_WRAPPED_SESSION_DEK_BYTES].copy_from_slice(&wrapped);
    Ok(out)
}

/// Wrap a 32-byte `per_blob_dek` under `gen_kek` with a fresh 24-byte OS CSPRNG nonce and
/// 58-byte `session_dek_aad`, returning exact 72 bytes (`nonce[24] || wrapped_dek[48]`).
pub fn wrap_session_dek(
    gen_kek: &GenerationKey,
    store_id: StoreId,
    gen_id: u32,
    blob_id: BlobId,
    total_size_bytes: u64,
    per_blob_dek: &FileKey,
) -> Result<[u8; LCB2_WRAPPED_SESSION_DEK_BYTES], SessionKeyError> {
    let mut nonce = [0u8; LCB2_NONCE_BYTES];
    rand::rng().fill_bytes(&mut nonce);
    wrap_session_dek_with_nonce(
        gen_kek,
        &nonce,
        store_id,
        gen_id,
        blob_id,
        total_size_bytes,
        per_blob_dek,
    )
}

/// Unwrap and authenticate a 72-byte `encrypted_dek` (`nonce[24] || wrapped_dek[48]`)
/// using `gen_kek` and the 58-byte `session_dek_aad`.
pub fn unwrap_session_dek(
    gen_kek: &GenerationKey,
    store_id: StoreId,
    gen_id: u32,
    blob_id: BlobId,
    total_size_bytes: u64,
    encrypted_dek: &[u8],
) -> Result<FileKey, SessionKeyError> {
    if gen_id == 0 {
        return Err(SessionKeyError::ZeroGeneration);
    }
    let (nonce, wrapped_dek) = encrypted_dek
        .split_first_chunk::<LCB2_NONCE_BYTES>()
        .filter(|_| encrypted_dek.len() == LCB2_WRAPPED_SESSION_DEK_BYTES)
        .ok_or(SessionKeyError::Length(encrypted_dek.len()))?;

    let aad = build_session_dek_aad(store_id, gen_id, blob_id, total_size_bytes);
    let cipher = XChaCha20Poly1305::new(gen_kek.as_ref().expose().into());
    let dek = cipher
        .decrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: wrapped_dek,
                aad: aad.as_slice(),
            },
        )
        .map_err(SessionKeyError::CannotOpen)?;
    Ok(FileKey::new(dek.try_into()?))
}

/// Serialize a running `sha2::Sha256` into the versioned 106-byte checkpoint format:
/// `[version: u16 BE = 1] || [sha2::Sha256 SerializableState: 104 B]`.
pub fn serialize_sha256_checkpoint(hasher: &Sha256) -> [u8; SHA256_CHECKPOINT_BYTES] {
    let raw = SerializableState::serialize(hasher);
    debug_assert_eq!(raw.len(), SHA256_SERIALIZED_STATE_BYTES);

    let mut out = [0u8; SHA256_CHECKPOINT_BYTES];
    out[0..2].copy_from_slice(&SHA256_CHECKPOINT_VERSION.to_be_bytes());
    out[2..SHA256_CHECKPOINT_BYTES].copy_from_slice(raw.as_slice());
    out
}

/// Restore a `sha2::Sha256` from a 106-byte versioned checkpoint, validating length (`106`),
/// version (`1`), and internal block-buffer state.
pub fn deserialize_sha256_checkpoint(bytes: &[u8]) -> Result<Sha256, CheckpointError> {
    let wrong_length = CheckpointError::Length(bytes.len());
    let Some((version, state)) = bytes.split_first_chunk::<2>() else {
        return Err(wrong_length);
    };
    let Ok(state) = SerializedState::<Sha256>::try_from(state) else {
        return Err(wrong_length);
    };
    let version = u16::from_be_bytes(*version);
    if version != SHA256_CHECKPOINT_VERSION {
        return Err(CheckpointError::Version(version));
    }
    <Sha256 as SerializableState>::deserialize(&state).map_err(CheckpointError::State)
}
