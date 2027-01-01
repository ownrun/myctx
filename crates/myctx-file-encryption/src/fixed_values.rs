//! For tests: keys and nonces that never change, files made with them, and the bytes that these files must have.

use std::collections::HashSet;

use anyhow::{Context, Result};
use myctx_types::{BlobId, GenerationId, StoreId};
use sha2::{Digest as _, Sha256};

use crate::chunk_records::{
    FileKey, append_lcb2_record_with_nonce, build_record_aad, derive_lcb2_stream_key,
};
use crate::footer::{Lcb2FooterHeader, open_lcb2_footer, seal_lcb2_footer_with_nonce};
use crate::sizes::{LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES};
use crate::store_keys::tests::{store_keys, verified_key};
use crate::store_keys::{GenerationKey, StoreKeys, VerifiedKey};

pub(crate) fn test_store_id() -> Result<StoreId> {
    Ok(StoreId::parse("01950a1b-0000-7000-8000-000000000001")?)
}

pub(crate) fn test_blob_id() -> Result<BlobId> {
    Ok(BlobId::parse("01950a1b-0000-7000-8000-000000000099")?)
}

/// A key or nonce for the fixed values. No byte is in it twice, so bytes in another order give other values.
pub(crate) fn fixed<const N: usize>(first: usize, step: usize) -> [u8; N] {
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

pub(crate) fn fixed_footer_nonce() -> [u8; 24] {
    fixed(0x0B, 11)
}

pub(crate) fn generation_key_from(bytes: [u8; 32]) -> Result<GenerationKey> {
    Ok(GenerationKey::new(bytes.to_vec().try_into()?))
}

pub(crate) fn make_store_keys(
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
        append_lcb2_record_with_nonce(&stream_key, nonce, &aad, chunk, &mut file)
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

pub(crate) fn write_file(blob_id: BlobId, contents: &[u8]) -> Result<Vec<u8>> {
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

mod tests {
    use myctx_types::Sha256Hex;

    use super::*;
    use crate::decrypt_file::decrypt_lcb2_bytes;
    use crate::error::Lcb2Error;
    use crate::footer::parse_lcb2_footer_header;
    use crate::sizes::lcb2_ciphertext_len;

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
        append_lcb2_record_with_nonce(&stream_key, &rec_nonce, &aad, plaintext, &mut rec)?;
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
        let decrypted = decrypt_lcb2_bytes(
            &blob,
            &keys,
            blob_id,
            Some(plaintext.len() as u64),
            Some(&Sha256Hex::try_from_bytes(pt_sha)?),
        )?;
        assert_eq!(decrypted, plaintext);
        let opened = open_lcb2_footer(&footer, &keys, blob_id, blob.len() as u64, None, None)?;
        assert_eq!(opened.header, header);
        assert_eq!(opened.plaintext_sha256, pt_sha);
        Ok(())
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
        append_lcb2_record_with_nonce(&stream_key, &fixed_nonce(0), &aad, b"block", &mut record)?;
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
}
