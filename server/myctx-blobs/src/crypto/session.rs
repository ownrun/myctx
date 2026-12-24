use anyhow::Result;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use myctx_types::blob::LCB2_MAX_PLAINTEXT_BYTES;
use myctx_types::validated::{BlobId, StoreId};
use rand::Rng as _;
use sha2::Sha256;
use sha2::digest::common::hazmat::{SerializableState, SerializedState};
use zeroize::Zeroizing;

use super::lcb2::{LCB2_NONCE_BYTES, LCB2_TAG_BYTES};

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
    gen_kek: &[u8; 32],
    nonce: &[u8; LCB2_NONCE_BYTES],
    store_id: StoreId,
    gen_id: u32,
    blob_id: BlobId,
    total_size_bytes: u64,
    per_blob_dek: &[u8; 32],
) -> Result<[u8; LCB2_WRAPPED_SESSION_DEK_BYTES]> {
    if gen_id == 0 {
        anyhow::bail!("session DEK gen_id must be >= 1");
    }
    if total_size_bytes > LCB2_MAX_PLAINTEXT_BYTES {
        anyhow::bail!(
            "session DEK total_size_bytes {total_size_bytes} exceeds LCB2_MAX_PLAINTEXT_BYTES"
        );
    }

    let aad = build_session_dek_aad(store_id, gen_id, blob_id, total_size_bytes);
    let cipher = XChaCha20Poly1305::new(gen_kek.into());
    let xnonce = XNonce::from(*nonce);
    let wrapped = cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: per_blob_dek.as_slice(),
                aad: aad.as_slice(),
            },
        )
        .map_err(|_| anyhow::anyhow!("XChaCha20-Poly1305 session DEK encryption failed"))?;
    if wrapped.len() != 32 + LCB2_TAG_BYTES {
        anyhow::bail!(
            "unexpected wrapped session DEK length {} (expected 48)",
            wrapped.len()
        );
    }

    let mut out = [0u8; LCB2_WRAPPED_SESSION_DEK_BYTES];
    out[0..LCB2_NONCE_BYTES].copy_from_slice(nonce);
    out[LCB2_NONCE_BYTES..LCB2_WRAPPED_SESSION_DEK_BYTES].copy_from_slice(&wrapped);
    Ok(out)
}

/// Wrap a 32-byte `per_blob_dek` under `gen_kek` with a fresh 24-byte OS CSPRNG nonce and
/// 58-byte `session_dek_aad`, returning exact 72 bytes (`nonce[24] || wrapped_dek[48]`).
pub fn wrap_session_dek(
    gen_kek: &[u8; 32],
    store_id: StoreId,
    gen_id: u32,
    blob_id: BlobId,
    total_size_bytes: u64,
    per_blob_dek: &[u8; 32],
) -> Result<[u8; LCB2_WRAPPED_SESSION_DEK_BYTES]> {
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
    gen_kek: &[u8; 32],
    store_id: StoreId,
    gen_id: u32,
    blob_id: BlobId,
    total_size_bytes: u64,
    encrypted_dek: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    if gen_id == 0 {
        anyhow::bail!("session DEK gen_id must be >= 1");
    }
    if encrypted_dek.len() != LCB2_WRAPPED_SESSION_DEK_BYTES {
        anyhow::bail!(
            "encrypted session DEK must be exactly {LCB2_WRAPPED_SESSION_DEK_BYTES} bytes (got {})",
            encrypted_dek.len()
        );
    }

    let aad = build_session_dek_aad(store_id, gen_id, blob_id, total_size_bytes);
    let cipher = XChaCha20Poly1305::new(gen_kek.into());
    let nonce = XNonce::try_from(&encrypted_dek[0..LCB2_NONCE_BYTES])
        .map_err(|_| anyhow::anyhow!("invalid session DEK nonce length"))?;
    let decrypted = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &encrypted_dek[LCB2_NONCE_BYTES..LCB2_WRAPPED_SESSION_DEK_BYTES],
                    aad: aad.as_slice(),
                },
            )
            .map_err(|_| anyhow::anyhow!("session DEK authentication failed"))?,
    );
    if decrypted.len() != 32 {
        anyhow::bail!("decrypted session DEK length {} != 32", decrypted.len());
    }

    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&decrypted);
    Ok(dek)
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
pub fn deserialize_sha256_checkpoint(bytes: &[u8]) -> Result<Sha256> {
    if bytes.len() != SHA256_CHECKPOINT_BYTES {
        anyhow::bail!(
            "Sha256 checkpoint must be exactly {SHA256_CHECKPOINT_BYTES} bytes (got {})",
            bytes.len()
        );
    }
    let version = u16::from_be_bytes([bytes[0], bytes[1]]);
    if version != SHA256_CHECKPOINT_VERSION {
        anyhow::bail!(
            "unsupported Sha256 checkpoint version {version} (expected {SHA256_CHECKPOINT_VERSION})"
        );
    }
    let serialized = SerializedState::<Sha256>::try_from(&bytes[2..SHA256_CHECKPOINT_BYTES])
        .map_err(|_| anyhow::anyhow!("invalid Sha256 serialized state length"))?;
    <Sha256 as SerializableState>::deserialize(&serialized)
        .map_err(|_| anyhow::anyhow!("corrupt Sha256 checkpoint state"))
}
