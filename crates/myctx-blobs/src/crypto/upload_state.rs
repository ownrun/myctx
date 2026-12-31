use chacha20poly1305::aead::{self, Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use myctx_secret::KeyLengthError;
use myctx_types::blob::LCB2_MAX_PLAINTEXT_BYTES;
use myctx_types::{BlobId, StoreId};
use rand::Rng as _;
use sha2::Sha256;
use sha2::digest::common::hazmat::{DeserializeStateError, SerializableState, SerializedState};

use crate::crypto::key_file::GenerationKey;
use crate::crypto::lcb2::{FileKey, LCB2_NONCE_BYTES};

/// 14-byte domain-separated prefix for multipart session DEK AAD.
const LCB2_SESSION_DEK_AAD_PREFIX: &[u8; 14] = b"LCB2-UPLOAD-V2";

/// Exact multipart session DEK AAD length (`14 + 16 + 4 + 16 + 8 = 58` bytes).
const LCB2_SESSION_DEK_AAD_BYTES: usize = 58;

/// Exact wrapped session DEK length (`24` B nonce + `32` B DEK + `16` B tag = `72` B).
const LCB2_WRAPPED_SESSION_DEK_BYTES: usize = 72;

/// Version tag (`u16` BE = `1`) prefixed to serialized `sha2::Sha256` checkpoints.
const SHA256_CHECKPOINT_VERSION: u16 = 1;

/// Raw `sha2::Sha256` `SerializableState` byte length (`32` state + `8` block_len + `64` buffer).
const SHA256_SERIALIZED_STATE_BYTES: usize = 104;

/// Exact versioned `Sha256` checkpoint byte length (`2` B version + `104` B state = `106` B).
pub const SHA256_CHECKPOINT_BYTES: usize = 106;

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

/// Construct the exact 58-byte domain-separated AAD for multipart session DEK wrapping:
/// `b"LCB2-UPLOAD-V2" || store_id[16] || gen_id_be32 || blob_id[16] || total_size_bytes_be64`.
fn build_session_dek_aad(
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
fn wrap_session_dek_with_nonce(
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
    let xnonce = XNonce::from(*nonce);
    let wrapped = gen_kek
        .as_ref()
        .expose_to(|key| {
            XChaCha20Poly1305::new(key.into()).encrypt(
                &xnonce,
                Payload {
                    msg: per_blob_dek.as_ref().expose(),
                    aad: aad.as_slice(),
                },
            )
        })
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
    gen_kek.as_ref().expose_to(|key| {
        let dek = XChaCha20Poly1305::new(key.into())
            .decrypt(
                &XNonce::from(*nonce),
                Payload {
                    msg: wrapped_dek,
                    aad: aad.as_slice(),
                },
            )
            .map_err(SessionKeyError::CannotOpen)?;
        Ok(FileKey::new(dek.try_into()?))
    })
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

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use rstest::rstest;
    use sha2::Digest;

    use super::*;
    use crate::crypto::lcb2::tests::{
        fixed_file_key, fixed_generation_key, fixed_nonce, generation_key, test_blob_id,
        test_store_id,
    };

    #[test]
    fn session_dek_wrap_unwrap_and_tamper_aad_rejection() -> Result<()> {
        let store_id = test_store_id()?;
        let blob_id = test_blob_id()?;
        let gen_id = 3u32;
        let gen_kek_bytes = [0x3Cu8; 32];
        let gen_kek = generation_key(gen_kek_bytes)?;
        let per_blob_dek = FileKey::generate();
        let total_size_bytes = 33_554_433u64;

        let aad = build_session_dek_aad(store_id, gen_id, blob_id, total_size_bytes);
        assert_eq!(aad.len(), 58);
        assert_eq!(&aad[0..14], b"LCB2-UPLOAD-V2");
        assert_eq!(&aad[14..30], store_id.as_bytes());
        assert_eq!(&aad[30..34], &gen_id.to_be_bytes());
        assert_eq!(&aad[34..50], blob_id.as_bytes());
        assert_eq!(&aad[50..58], &total_size_bytes.to_be_bytes());

        let wrapped = wrap_session_dek(
            &gen_kek,
            store_id,
            gen_id,
            blob_id,
            total_size_bytes,
            &per_blob_dek,
        )?;
        assert_eq!(wrapped.len(), 72);

        let unwrapped = unwrap_session_dek(
            &gen_kek,
            store_id,
            gen_id,
            blob_id,
            total_size_bytes,
            &wrapped,
        )?;
        assert_eq!(unwrapped.as_ref(), per_blob_dek.as_ref());

        // Two random wraps use distinct nonces
        let wrapped2 = wrap_session_dek(
            &gen_kek,
            store_id,
            gen_id,
            blob_id,
            total_size_bytes,
            &per_blob_dek,
        )?;
        assert_ne!(wrapped[0..24], wrapped2[0..24]);

        // A changed nonce, ciphertext or tag, another key and each part of the AAD
        let open = |wrapped: &[u8], kek: &GenerationKey, store_id, gen_id, blob_id, size| {
            unwrap_session_dek(kek, store_id, gen_id, blob_id, size, wrapped)
        };
        let size = total_size_bytes;
        [0usize, 23, 24, 55, 56, 71].into_iter().for_each(|idx| {
            let mut tampered = wrapped;
            tampered[idx] ^= 0x01;
            assert!(
                matches!(
                    open(&tampered, &gen_kek, store_id, gen_id, blob_id, size),
                    Err(SessionKeyError::CannotOpen(_))
                ),
                "tampered byte at index {idx} must fail"
            );
        });
        let mut wrong_kek = gen_kek_bytes;
        wrong_kek[0] ^= 0xFF;
        let wrong_kek = generation_key(wrong_kek)?;
        [
            open(&wrapped, &wrong_kek, store_id, gen_id, blob_id, size),
            open(&wrapped, &gen_kek, StoreId::now_v7(), gen_id, blob_id, size),
            open(&wrapped, &gen_kek, store_id, gen_id + 1, blob_id, size),
            open(&wrapped, &gen_kek, store_id, gen_id, BlobId::now_v7(), size),
            open(&wrapped, &gen_kek, store_id, gen_id, blob_id, size + 1),
        ]
        .into_iter()
        .enumerate()
        .for_each(|(case, opened)| {
            assert!(
                matches!(opened, Err(SessionKeyError::CannotOpen(_))),
                "case {case}"
            );
        });

        // Wrong lengths and gen_id = 0 rejected
        let longer = [&wrapped[..], &[0]].concat();
        [&[][..], &wrapped[..71], &longer]
            .into_iter()
            .for_each(|bytes| {
                assert!(matches!(
                    open(bytes, &gen_kek, store_id, gen_id, blob_id, size),
                    Err(SessionKeyError::Length(length)) if length == bytes.len()
                ));
            });
        assert!(matches!(
            open(&wrapped, &gen_kek, store_id, 0, blob_id, size),
            Err(SessionKeyError::ZeroGeneration)
        ));
        assert!(matches!(
            wrap_session_dek(&gen_kek, store_id, 0, blob_id, size, &per_blob_dek),
            Err(SessionKeyError::ZeroGeneration)
        ));
        Ok(())
    }

    /// An upload can go on after an update of the server, so both values are read by newer versions.
    #[test]
    fn the_state_of_an_upload_keeps_its_bytes() -> Result<()> {
        let store_id = test_store_id()?;
        let blob_id = BlobId::parse("01950a1b-0000-7000-8000-00000000c5d6")?;
        let (gen_kek, file_key, size) = (fixed_generation_key()?, fixed_file_key()?, 5_242_980);
        let nonce = fixed_nonce(0);
        let wrapped =
            wrap_session_dek_with_nonce(&gen_kek, &nonce, store_id, 7, blob_id, size, &file_key)?;
        assert_eq!(
            hex::encode(wrapped),
            "51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2bb6cc4b65d730e5364a2f1edb6bf9953\
             70ad86a9998b3c833f598ffce9bcd804757aa78bb651c559bc4b91c09698b9c3"
        );
        let opened = unwrap_session_dek(&gen_kek, store_id, 7, blob_id, size, &wrapped)?;
        assert_eq!(opened.as_ref(), file_key.as_ref());

        // 100 bytes are one block of SHA-256 and a part of the next one.
        let contents: Vec<u8> = (0..100usize).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        let checkpoint = serialize_sha256_checkpoint(&Sha256::new_with_prefix(&contents));
        assert_eq!(
            hex::encode(checkpoint),
            "000186042f4981eaa7dce4605ede24b2f58369d962d395de5e4dd12654c9a34d4352010000000000\
             000024c7e60524436281a0bfdefd1c3b5a7998b7d6f51433527190afceed0c2b4a6988a7c6e50400\
             0000000000000000000000000000000000000000000000000000"
        );
        assert_eq!(
            deserialize_sha256_checkpoint(&checkpoint)?.finalize(),
            Sha256::digest(&contents)
        );
        Ok(())
    }

    /// Each of these numbers uses more bytes than the ones in the other saved value.
    #[test]
    fn large_numbers_keep_their_bytes() -> Result<()> {
        let store_id = test_store_id()?;
        let blob_id = BlobId::parse("01950a1b-0000-7000-8000-00000000a1b2")?;
        let (gen_id, size) = (0x0102_0304, 0x01_0203_0405);
        let (gen_kek, file_key) = (fixed_generation_key()?, fixed_file_key()?);
        let nonce = fixed_nonce(0);
        let wrapped = wrap_session_dek_with_nonce(
            &gen_kek, &nonce, store_id, gen_id, blob_id, size, &file_key,
        )?;
        assert_eq!(
            hex::encode(wrapped),
            "51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2bb6cc4b65d730e5364a2f1edb6bf9953\
             70ad86a9998b3c833f598ffce9bcd8040080449ad62a6b4dbc386bac01bf4daa"
        );
        Ok(())
    }

    #[rstest]
    #[case::zero(0)]
    #[case::block_55(55)]
    #[case::block_56(56)]
    #[case::block_63(63)]
    #[case::block_64(64)]
    #[case::one_mib_plus_55(1_048_576 + 55)]
    #[case::one_mib_plus_56(1_048_576 + 56)]
    #[case::one_mib_plus_63(1_048_576 + 63)]
    #[case::sixteen_mib(16 * 1_048_576)]
    #[case::sixteen_mib_plus_1(16 * 1_048_576 + 1)]
    #[case::thirty_two_mib(32 * 1_048_576)]
    fn sha256_checkpoint_matches_oneshot_across_boundaries(#[case] split_at: usize) -> Result<()> {
        let suffix_len = 137usize;
        let total_len = split_at + suffix_len;

        // Stream deterministically without allocating excessive extra copies
        let mut oneshot = Sha256::new();
        let mut first_part = Sha256::new();
        let mut buf = [0u8; 4096];

        (0..total_len).step_by(buf.len()).for_each(|offset| {
            let chunk_len = (total_len - offset).min(buf.len());
            (buf[..chunk_len].iter_mut().enumerate()).for_each(|(i, b)| {
                let pos = offset + i;
                *b = ((pos.wrapping_mul(131) ^ (pos >> 7) ^ 0x5A) & 0xFF) as u8;
            });
            oneshot.update(&buf[..chunk_len]);

            if offset < split_at {
                let first_take = (split_at - offset).min(chunk_len);
                first_part.update(&buf[..first_take]);
            }
        });

        let checkpoint = serialize_sha256_checkpoint(&first_part);
        assert_eq!(checkpoint.len(), 106);
        assert_eq!(&checkpoint[0..2], &1u16.to_be_bytes());

        let mut resumed = deserialize_sha256_checkpoint(&checkpoint)?;
        // Feed the remaining suffix bytes [split_at..total_len]
        let mut tail = vec![0u8; suffix_len];
        tail.iter_mut().enumerate().for_each(|(i, b)| {
            let pos = split_at + i;
            *b = ((pos.wrapping_mul(131) ^ (pos >> 7) ^ 0x5A) & 0xFF) as u8;
        });
        resumed.update(&tail);

        let expected: [u8; 32] = oneshot.finalize().into();
        let actual: [u8; 32] = resumed.finalize().into();
        assert_eq!(actual, expected);

        // Also verify finalizing directly at the boundary (0 suffix bytes) matches
        let exact_oneshot: [u8; 32] = first_part.finalize().into();
        let exact_resumed: [u8; 32] = deserialize_sha256_checkpoint(&checkpoint)?
            .finalize()
            .into();
        assert_eq!(exact_resumed, exact_oneshot);
        Ok(())
    }

    #[test]
    fn sha256_checkpoint_rejects_invalid_length_version_and_corrupt_state() {
        let hasher = Sha256::new();
        let valid = serialize_sha256_checkpoint(&hasher);

        // Wrong lengths
        assert!(matches!(
            deserialize_sha256_checkpoint(&[]),
            Err(CheckpointError::Length(0))
        ));
        assert!(matches!(
            deserialize_sha256_checkpoint(&valid[..105]),
            Err(CheckpointError::Length(105))
        ));
        let mut too_long = valid.to_vec();
        too_long.push(0);
        assert!(matches!(
            deserialize_sha256_checkpoint(&too_long),
            Err(CheckpointError::Length(107))
        ));

        // Wrong versions
        let mut v0 = valid;
        v0[0..2].copy_from_slice(&0u16.to_be_bytes());
        assert!(matches!(
            deserialize_sha256_checkpoint(&v0),
            Err(CheckpointError::Version(0))
        ));

        let mut v2 = valid;
        v2[0..2].copy_from_slice(&2u16.to_be_bytes());
        assert!(matches!(
            deserialize_sha256_checkpoint(&v2),
            Err(CheckpointError::Version(2))
        ));

        // Corrupt buffer position byte (last byte of 104-byte state >= 64)
        let mut corrupt = valid;
        corrupt[105] = 0xFF;
        assert!(matches!(
            deserialize_sha256_checkpoint(&corrupt),
            Err(CheckpointError::State(_))
        ));
    }
}
