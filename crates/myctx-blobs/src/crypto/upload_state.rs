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

/// 14-byte domain-separated prefix for wrapped file key AAD.
const WRAPPED_FILE_KEY_AAD_PREFIX: &[u8; 14] = b"LCB2-UPLOAD-V2";

/// Exact wrapped file key AAD length (`14 + 16 + 4 + 16 + 8 = 58` bytes).
const WRAPPED_FILE_KEY_AAD_BYTES: usize = 58;

/// Exact wrapped file key length (`24` B nonce + `32` B key + `16` B tag = `72` B).
const WRAPPED_FILE_KEY_BYTES: usize = 72;

/// Version tag (`u16` BE = `1`) prefixed to serialized `sha2::Sha256` checkpoints.
const SHA256_CHECKPOINT_VERSION: u16 = 1;

/// Raw `sha2::Sha256` `SerializableState` byte length (`32` state + `8` block_len + `64` buffer).
const SHA256_SERIALIZED_STATE_BYTES: usize = 104;

/// Exact versioned `Sha256` checkpoint byte length (`2` B version + `104` B state = `106` B).
pub const SHA256_CHECKPOINT_BYTES: usize = 106;

/// Why the wrapped key of an unfinished upload cannot be made or opened.
#[derive(Debug, thiserror::Error)]
pub enum WrappedFileKeyError {
    #[error("wrapped file key gen_id must be >= 1")]
    ZeroGeneration,
    #[error("the file size {0} exceeds LCB2_MAX_PLAINTEXT_BYTES")]
    TooLong(u64),
    #[error("failed to encrypt the file key with XChaCha20-Poly1305")]
    Encrypt(#[source] aead::Error),
    #[error("wrapped file key must be exactly {expected} bytes (got {0})", expected = WRAPPED_FILE_KEY_BYTES)]
    Length(usize),
    #[error("wrapped file key authentication failed")]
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

/// Construct the exact 58-byte domain-separated AAD for wrapping a file key:
/// `b"LCB2-UPLOAD-V2" || store_id[16] || gen_id_be32 || blob_id[16] || total_size_bytes_be64`.
fn file_key_aad(
    store_id: StoreId,
    gen_id: u32,
    blob_id: BlobId,
    total_size_bytes: u64,
) -> [u8; WRAPPED_FILE_KEY_AAD_BYTES] {
    let mut aad = [0u8; WRAPPED_FILE_KEY_AAD_BYTES];
    aad[0..14].copy_from_slice(WRAPPED_FILE_KEY_AAD_PREFIX);
    aad[14..30].copy_from_slice(store_id.as_bytes());
    aad[30..34].copy_from_slice(&gen_id.to_be_bytes());
    aad[34..50].copy_from_slice(blob_id.as_bytes());
    aad[50..58].copy_from_slice(&total_size_bytes.to_be_bytes());
    aad
}

/// Wrap a 32-byte `file_key` under `generation_key` with an explicit 24-byte nonce and
/// 58-byte `file_key_aad`, returning `nonce[24] || ciphertext[48]` (exact 72 bytes).
fn wrap_file_key_with_nonce(
    generation_key: &GenerationKey,
    nonce: &[u8; LCB2_NONCE_BYTES],
    store_id: StoreId,
    gen_id: u32,
    blob_id: BlobId,
    total_size_bytes: u64,
    file_key: &FileKey,
) -> Result<[u8; WRAPPED_FILE_KEY_BYTES], WrappedFileKeyError> {
    if gen_id == 0 {
        return Err(WrappedFileKeyError::ZeroGeneration);
    }
    if total_size_bytes > LCB2_MAX_PLAINTEXT_BYTES {
        return Err(WrappedFileKeyError::TooLong(total_size_bytes));
    }

    let aad = file_key_aad(store_id, gen_id, blob_id, total_size_bytes);
    let xnonce = XNonce::from(*nonce);
    let wrapped = generation_key
        .as_ref()
        .expose_to(|key| {
            XChaCha20Poly1305::new(key.into()).encrypt(
                &xnonce,
                Payload {
                    msg: file_key.as_ref().expose(),
                    aad: aad.as_slice(),
                },
            )
        })
        .map_err(WrappedFileKeyError::Encrypt)?;

    let mut out = [0u8; WRAPPED_FILE_KEY_BYTES];
    out[0..LCB2_NONCE_BYTES].copy_from_slice(nonce);
    out[LCB2_NONCE_BYTES..WRAPPED_FILE_KEY_BYTES].copy_from_slice(&wrapped);
    Ok(out)
}

/// Wrap a 32-byte `file_key` under `generation_key` with a fresh 24-byte OS CSPRNG nonce and
/// 58-byte `file_key_aad`, returning exact 72 bytes (`nonce[24] || ciphertext[48]`).
pub fn wrap_file_key(
    generation_key: &GenerationKey,
    store_id: StoreId,
    gen_id: u32,
    blob_id: BlobId,
    total_size_bytes: u64,
    file_key: &FileKey,
) -> Result<[u8; WRAPPED_FILE_KEY_BYTES], WrappedFileKeyError> {
    let mut nonce = [0u8; LCB2_NONCE_BYTES];
    rand::rng().fill_bytes(&mut nonce);
    wrap_file_key_with_nonce(
        generation_key,
        &nonce,
        store_id,
        gen_id,
        blob_id,
        total_size_bytes,
        file_key,
    )
}

/// Unwrap and authenticate a 72-byte `wrapped_key` (`nonce[24] || ciphertext[48]`)
/// using `generation_key` and the 58-byte `file_key_aad`.
pub fn unwrap_file_key(
    generation_key: &GenerationKey,
    store_id: StoreId,
    gen_id: u32,
    blob_id: BlobId,
    total_size_bytes: u64,
    wrapped_key: &[u8],
) -> Result<FileKey, WrappedFileKeyError> {
    if gen_id == 0 {
        return Err(WrappedFileKeyError::ZeroGeneration);
    }
    let (nonce, ciphertext) = wrapped_key
        .split_first_chunk::<LCB2_NONCE_BYTES>()
        .filter(|_| wrapped_key.len() == WRAPPED_FILE_KEY_BYTES)
        .ok_or(WrappedFileKeyError::Length(wrapped_key.len()))?;

    let aad = file_key_aad(store_id, gen_id, blob_id, total_size_bytes);
    generation_key.as_ref().expose_to(|key| {
        let file_key = XChaCha20Poly1305::new(key.into())
            .decrypt(
                &XNonce::from(*nonce),
                Payload {
                    msg: ciphertext,
                    aad: aad.as_slice(),
                },
            )
            .map_err(WrappedFileKeyError::CannotOpen)?;
        Ok(FileKey::new(file_key.try_into()?))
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
        fixed_file_key, fixed_generation_key, fixed_nonce, generation_key_from, test_blob_id,
        test_store_id,
    };

    #[test]
    fn a_wrapped_file_key_opens_only_for_its_own_upload() -> Result<()> {
        let store_id = test_store_id()?;
        let blob_id = test_blob_id()?;
        let gen_id = 3u32;
        let key_bytes = [0x3Cu8; 32];
        let generation_key = generation_key_from(key_bytes)?;
        let file_key = FileKey::generate();
        let total_size_bytes = 33_554_433u64;

        let aad = file_key_aad(store_id, gen_id, blob_id, total_size_bytes);
        assert_eq!(aad.len(), 58);
        assert_eq!(&aad[0..14], b"LCB2-UPLOAD-V2");
        assert_eq!(&aad[14..30], store_id.as_bytes());
        assert_eq!(&aad[30..34], &gen_id.to_be_bytes());
        assert_eq!(&aad[34..50], blob_id.as_bytes());
        assert_eq!(&aad[50..58], &total_size_bytes.to_be_bytes());

        let wrapped = wrap_file_key(
            &generation_key,
            store_id,
            gen_id,
            blob_id,
            total_size_bytes,
            &file_key,
        )?;
        assert_eq!(wrapped.len(), 72);

        let unwrapped = unwrap_file_key(
            &generation_key,
            store_id,
            gen_id,
            blob_id,
            total_size_bytes,
            &wrapped,
        )?;
        assert_eq!(unwrapped.as_ref(), file_key.as_ref());

        // Two random wraps use distinct nonces
        let wrapped2 = wrap_file_key(
            &generation_key,
            store_id,
            gen_id,
            blob_id,
            total_size_bytes,
            &file_key,
        )?;
        assert_ne!(wrapped[0..24], wrapped2[0..24]);

        // A changed nonce, ciphertext or tag, another key and each part of the AAD
        let open =
            |wrapped: &[u8], generation_key: &GenerationKey, store_id, gen_id, blob_id, size| {
                unwrap_file_key(generation_key, store_id, gen_id, blob_id, size, wrapped)
            };
        let size = total_size_bytes;
        [0usize, 23, 24, 55, 56, 71].into_iter().for_each(|idx| {
            let mut tampered = wrapped;
            tampered[idx] ^= 0x01;
            assert!(
                matches!(
                    open(&tampered, &generation_key, store_id, gen_id, blob_id, size),
                    Err(WrappedFileKeyError::CannotOpen(_))
                ),
                "tampered byte at index {idx} must fail"
            );
        });
        let mut wrong_key = key_bytes;
        wrong_key[0] ^= 0xFF;
        let wrong_key = generation_key_from(wrong_key)?;
        [
            open(&wrapped, &wrong_key, store_id, gen_id, blob_id, size),
            open(
                &wrapped,
                &generation_key,
                StoreId::now_v7(),
                gen_id,
                blob_id,
                size,
            ),
            open(
                &wrapped,
                &generation_key,
                store_id,
                gen_id + 1,
                blob_id,
                size,
            ),
            open(
                &wrapped,
                &generation_key,
                store_id,
                gen_id,
                BlobId::now_v7(),
                size,
            ),
            open(
                &wrapped,
                &generation_key,
                store_id,
                gen_id,
                blob_id,
                size + 1,
            ),
        ]
        .into_iter()
        .enumerate()
        .for_each(|(case, opened)| {
            assert!(
                matches!(opened, Err(WrappedFileKeyError::CannotOpen(_))),
                "case {case}"
            );
        });

        // Wrong lengths and gen_id = 0 rejected
        let longer = [&wrapped[..], &[0]].concat();
        [&[][..], &wrapped[..71], &longer]
            .into_iter()
            .for_each(|bytes| {
                assert!(matches!(
                    open(bytes, &generation_key, store_id, gen_id, blob_id, size),
                    Err(WrappedFileKeyError::Length(length)) if length == bytes.len()
                ));
            });
        assert!(matches!(
            open(&wrapped, &generation_key, store_id, 0, blob_id, size),
            Err(WrappedFileKeyError::ZeroGeneration)
        ));
        assert!(matches!(
            wrap_file_key(&generation_key, store_id, 0, blob_id, size, &file_key),
            Err(WrappedFileKeyError::ZeroGeneration)
        ));
        Ok(())
    }

    /// An upload can go on after an update of the server, so both values are read by newer versions.
    #[test]
    fn the_state_of_an_upload_keeps_its_bytes() -> Result<()> {
        let store_id = test_store_id()?;
        let blob_id = BlobId::parse("01950a1b-0000-7000-8000-00000000c5d6")?;
        let (generation_key, file_key, size) =
            (fixed_generation_key()?, fixed_file_key()?, 5_242_980);
        let nonce = fixed_nonce(0);
        let wrapped = wrap_file_key_with_nonce(
            &generation_key,
            &nonce,
            store_id,
            7,
            blob_id,
            size,
            &file_key,
        )?;
        assert_eq!(
            hex::encode(wrapped),
            "51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2bb6cc4b65d730e5364a2f1edb6bf9953\
             70ad86a9998b3c833f598ffce9bcd804757aa78bb651c559bc4b91c09698b9c3"
        );
        let opened = unwrap_file_key(&generation_key, store_id, 7, blob_id, size, &wrapped)?;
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
        let (generation_key, file_key) = (fixed_generation_key()?, fixed_file_key()?);
        let nonce = fixed_nonce(0);
        let wrapped = wrap_file_key_with_nonce(
            &generation_key,
            &nonce,
            store_id,
            gen_id,
            blob_id,
            size,
            &file_key,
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
