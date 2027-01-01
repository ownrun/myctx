//! The end of an encrypted file: which file it is, its size, its hash and its key.

use std::sync::Arc;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use myctx_types::{BlobId, GenerationId, Sha256Hex, StoreId};
use rand::Rng as _;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::byte_ranges::{Lcb2RangePlan, RangeError, plan_lcb2_range};
use crate::chunk_records::{FileKey, LCB2_MAGIC};
use crate::error::Lcb2Error;
use crate::sizes::{
    LCB2_FOOTER_BYTES, LCB2_MAX_PLAINTEXT_BYTES, LCB2_NONCE_BYTES, lcb2_ciphertext_len,
};
use crate::store_keys::{GenerationKey, StoreKeys, VerifiedKey};

/// 4-byte `LCB2` trailing EOF footer magic bytes.
const LCB2_FOOTER_MAGIC: &[u8; 4] = b"2BCL";

/// `LCB2` container wire format version. Version 3 uses the myctx stream key domain.
const LCB2_VERSION: u16 = 3;

/// Fixed `log2(chunk_size)` for `LCB2` (`2^20 = 1_048_576` B).
const LCB2_CHUNK_LOG2: u8 = 20;

/// Reserved `LCB2` flags byte (must be `0x00`).
const LCB2_FLAGS: u8 = 0x00;

/// Exact EOF footer AAD prefix length (`0..52`).
const LCB2_FOOTER_AAD_BYTES: usize = 52;

/// Which file this is, and its size: bytes `0..52` of the footer. They are checked if they come from
/// [`AuthenticatedLcb2Footer::header`], but not yet if they come from `parse_lcb2_footer_header`.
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
    pub(crate) header: Lcb2FooterHeader,
    pub(crate) file_key: FileKey,
    pub(crate) plaintext_sha256: [u8; 32],
}

/// What the checked end of a file says. It does not have the key of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedFileInfo {
    pub store_id: StoreId,
    pub gen_id: GenerationId,
    pub plaintext_len: u64,
    pub plaintext_sha256_hex: Sha256Hex,
}

impl AuthenticatedLcb2Footer {
    /// Which file this is, and its size. All of it was checked.
    pub fn header(&self) -> &Lcb2FooterHeader {
        &self.header
    }

    pub fn info(&self) -> Result<EncryptedFileInfo, Lcb2Error> {
        let Lcb2FooterHeader {
            store_id,
            gen_id,
            plaintext_len,
            ..
        } = self.header;
        Ok(EncryptedFileInfo {
            store_id,
            gen_id,
            plaintext_len,
            plaintext_sha256_hex: Sha256Hex::try_from_bytes(self.plaintext_sha256)?,
        })
    }

    /// Which records have the bytes from `start` to `end_inclusive`, or to the end of the file.
    pub fn plan_range(
        &self,
        start: u64,
        end_inclusive: Option<u64>,
    ) -> Result<Lcb2RangePlan, RangeError> {
        plan_lcb2_range(self.header.plaintext_len, start, end_inclusive)
    }

    /// Constant-time comparison with the recorded checksum.
    fn matches_sha256_hex(&self, expected_hex: &Sha256Hex) -> bool {
        let actual_hex = hex::encode(self.plaintext_sha256);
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
pub(crate) fn parse_lcb2_footer_header(footer_bytes: &[u8]) -> Result<Lcb2FooterHeader, Lcb2Error> {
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
pub(crate) fn seal_lcb2_footer_with_nonce(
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
pub(crate) fn seal_lcb2_footer(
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
pub(crate) fn open_lcb2_footer_with_lookup(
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
