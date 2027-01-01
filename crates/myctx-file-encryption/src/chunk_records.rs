//! One chunk of the contents as one encrypted record, and the keys for that.

use chacha20poly1305::aead::{Aead, AeadInOut as _, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use myctx_secret::SecretKey;
use myctx_types::{BlobId, GenerationId, StoreId};
use nutype::nutype;
use rand::Rng as _;
use sha2::Sha256;

use crate::error::Lcb2Error;
use crate::sizes::{
    LCB2_CHUNK_BYTES, LCB2_FULL_RECORD_BYTES, LCB2_NONCE_BYTES, LCB2_RECORD_OVERHEAD_BYTES,
};

/// 4-byte `LCB2` leading magic bytes.
pub(crate) const LCB2_MAGIC: &[u8; 4] = b"LCB2";

/// HKDF-SHA256 `info` string for deriving `stream_key` from `file_key`.
const LCB2_STREAM_KEY_INFO: &[u8] = b"myctx-lcb2-stream-v1";

/// Exact per-record AAD length (`4 + 16 + 4 + 16 + 4 + 1 = 45` bytes).
const LCB2_RECORD_AAD_BYTES: usize = 45;

/// Each file has its own. The end of the file has it, encrypted with a key of the store.
#[nutype(constructor(visibility = pub(crate)), derive(Debug, AsRef))]
pub(crate) struct FileKey(SecretKey<32>);

impl FileKey {
    pub(crate) fn generate() -> Self {
        Self::new(SecretKey::generate())
    }
}

/// Encrypts the contents of one file. It is derived from the [`FileKey`] and never saved.
#[nutype(constructor(visibility = private), derive(Debug, AsRef))]
pub(crate) struct StreamKey(SecretKey<32>);

/// Derive the domain-separated 32-byte `LCB2` record stream key from `file_key` and `blob_id`:
/// `HKDF-SHA256(ikm = file_key, salt = blob_id[16], info = b"myctx-lcb2-stream-v1")`.
pub(crate) fn derive_lcb2_stream_key(
    file_key: &FileKey,
    blob_id: BlobId,
) -> Result<StreamKey, Lcb2Error> {
    file_key.as_ref().expose_to(|key| {
        let hk = Hkdf::<Sha256>::new(Some(blob_id.as_bytes()), key);
        let mut out = vec![0u8; 32];
        hk.expand(LCB2_STREAM_KEY_INFO, &mut out)?;
        Ok(StreamKey::new(out.try_into()?))
    })
}

/// Construct the exact 45-byte per-record Associated Data:
/// `b"LCB2" || store_id[16] || gen_id_be32 || blob_id[16] || chunk_idx_be32 || is_final[1]`.
pub(crate) fn build_record_aad(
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

/// Appends one record to `out` and encrypts it there, with a new random nonce.
pub(crate) fn append_lcb2_record(
    stream_key: &StreamKey,
    aad: &[u8; LCB2_RECORD_AAD_BYTES],
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), Lcb2Error> {
    let mut nonce = [0u8; LCB2_NONCE_BYTES];
    rand::rng().fill_bytes(&mut nonce);
    append_lcb2_record_with_nonce(stream_key, &nonce, aad, plaintext, out)
}

/// Only tests choose the nonce.
pub(crate) fn append_lcb2_record_with_nonce(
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
            // So that nobody sends or saves the contents unencrypted. The memory is not wiped.
            out.truncate(start);
            Lcb2Error::Encrypt(err)
        })?;
    out.extend_from_slice(&tag);
    Ok(())
}

/// Decrypt and authenticate a single `LCB2` record (`nonce[24] || ct || tag[16]`).
pub(crate) fn decrypt_lcb2_record(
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

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use rstest::rstest;

    use super::*;
    use crate::fixed_values::{fixed_file_key, test_blob_id, test_store_id};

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
}
