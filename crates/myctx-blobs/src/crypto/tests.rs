use std::collections::HashMap;
use std::error::Error as _;
use std::io::Cursor;
use std::sync::Arc;

use anyhow::{Context, Result};
use myctx_age_keys::{AgeIdentities, AgeRecipient, ClassicalKeys};
use myctx_test_basics::{test_classical_age_recipient, test_encode_bech32};
use myctx_types::blob::{LCB2_FULL_RECORD_BYTES, MAX_STORE_RECIPIENTS, lcb2_ciphertext_len};
use myctx_types::{BlobId, StoreId};
use rstest::rstest;
use secrecy::ExposeSecret as _;
use sha2::{Digest, Sha256};

use super::*;
use crate::crypto::key_file::KeyFileError;
use crate::crypto::lcb2::{
    Lcb2Error, Lcb2FooterHeader, RangeError, encrypt_lcb2_record_with_nonce,
    parse_lcb2_footer_header, seal_lcb2_footer_with_nonce,
};
use crate::crypto::upload_state::{
    SessionKeyError, build_session_dek_aad, wrap_session_dek_with_nonce,
};
use crate::options::RecipientPolicy;

fn test_store_id() -> Result<StoreId> {
    Ok(StoreId::parse("01950a1b-0000-7000-8000-000000000001")?)
}

fn test_blob_id() -> Result<BlobId> {
    Ok(BlobId::parse("01950a1b-0000-7000-8000-000000000099")?)
}

/// A key or nonce for the fixed values. No byte is in it twice, so bytes in another order give other values.
fn fixed<const N: usize>(first: usize, step: usize) -> [u8; N] {
    std::array::from_fn(|i| (first + i * step) as u8)
}

fn fixed_generation_key() -> Result<GenerationKey> {
    generation_key(fixed(3, 17))
}

fn fixed_file_key() -> Result<FileKey> {
    Ok(FileKey::new(fixed::<32>(0xE1, 251).to_vec().try_into()?))
}

/// The nonce of a block. The first one is also the nonce of the saved uploads.
fn fixed_nonce(block: usize) -> [u8; 24] {
    fixed(0x51 + block, 7)
}

fn fixed_footer_nonce() -> [u8; 24] {
    fixed(0x0B, 11)
}

fn generation_key(bytes: [u8; 32]) -> Result<GenerationKey> {
    Ok(GenerationKey::new(bytes.to_vec().try_into()?))
}

fn make_runtime(store_id: StoreId, gen_id: u32, kek: GenerationKey) -> Result<StoreKeyRuntime> {
    let keys = HashMap::from([(gen_id, Arc::new(kek))]);
    Ok(StoreKeyRuntime::new(store_id, gen_id, keys)?)
}

#[test]
fn commitment_matches_domain_separated_preimage() -> Result<()> {
    let store_id = test_store_id()?;
    let gen_id = 1u32;
    let gen_kek = [0x42u8; 32];

    let mut manual_preimage = Vec::new();
    manual_preimage.extend_from_slice(b"myctx-gen-kek-v1");
    manual_preimage.extend_from_slice(store_id.as_bytes());
    manual_preimage.extend_from_slice(&gen_id.to_be_bytes());
    manual_preimage.extend_from_slice(&gen_kek);
    assert_eq!(manual_preimage.len(), 68);

    let expected_hex = hex::encode(Sha256::digest(&manual_preimage));
    let commitment = compute_gen_kek_commitment(store_id, gen_id, &generation_key(gen_kek)?)?;
    assert_eq!(commitment.as_hex(), expected_hex);
    assert_eq!(
        compute_gen_kek_commitment(store_id, 7, &fixed_generation_key()?)?.as_hex(),
        "abeee73af2e9a29be16b897758443d5409e664424bd9eed8b46280c7da5cca93"
    );
    assert!(verify_gen_kek_commitment(
        store_id,
        gen_id,
        &generation_key(gen_kek)?,
        &commitment
    )?);

    // Flipping 1 bit in KEK or changing gen_id fails verification
    let mut bad_kek = gen_kek;
    bad_kek[31] ^= 0x01;
    assert!(!verify_gen_kek_commitment(
        store_id,
        gen_id,
        &generation_key(bad_kek)?,
        &commitment
    )?);
    assert!(!verify_gen_kek_commitment(
        store_id,
        gen_id + 1,
        &generation_key(gen_kek)?,
        &commitment
    )?);
    Ok(())
}

/// Nothing checks the length when a key file is written, and a longer one cannot be read.
#[test]
fn a_key_file_for_all_allowed_recipients_can_be_read() -> Result<()> {
    let recipients = (0..MAX_STORE_RECIPIENTS)
        .map(|_| AgeRecipient::try_new(age::pq::Identity::generate().to_public().to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    let (envelope, _key, _commitment) = GenKekEnvelope::generate(test_store_id()?, u32::MAX)?;
    let file = encrypt_gen_kek_envelope(&envelope, &recipients, RecipientPolicy::PqRequired)?;
    assert!(file.len() <= MAX_GEN_ENVELOPE_BYTES, "{}", file.len());
    Ok(())
}

#[test]
fn pq_gen_kek_envelope_roundtrip_and_policy_enforcement() -> Result<()> {
    let id1 = age::pq::Identity::generate();
    let id2 = age::pq::Identity::generate();
    let r1 = AgeRecipient::try_new(id1.to_public().to_string())?;
    let r2 = AgeRecipient::try_new(id2.to_public().to_string())?;

    let store_id = test_store_id()?;
    let (env, kek, commitment) = GenKekEnvelope::generate(store_id, 1)?;
    let ct = encrypt_gen_kek_envelope(&env, &[r1.clone(), r2], RecipientPolicy::PqRequired)?;
    // Two PQ stanzas + GREASE + payload fits comfortably in 3-5 KiB
    assert!(ct.len() > 2500 && ct.len() < 8192);

    // Decrypt with id2 only (with comments & duplicate lines)
    let id_text = format!(
        "# comment line\n\n{}\n{}\n",
        id2.to_string().expose_secret(),
        id2.to_string().expose_secret()
    );
    let parsed = AgeIdentities::parse(&id_text.as_str().into(), ClassicalKeys::Refused)?;
    assert_eq!(parsed.count(), 1);

    let recovered = decrypt_gen_kek_envelope(&ct, &parsed, store_id, 1, &commitment)?;
    assert_eq!(recovered.as_ref(), kek.as_ref());

    // Wrong commitment rejected
    let wrong_commitment = compute_gen_kek_commitment(store_id, 1, &GenerationKey::generate())?;
    let open = |store_id, gen_id, commitment| {
        decrypt_gen_kek_envelope(&ct, &parsed, store_id, gen_id, commitment)
    };
    assert!(matches!(
        open(store_id, 1, &wrong_commitment),
        Err(KeyFileError::OtherKey { .. })
    ));

    // Wrong store_id or gen_id rejected
    assert!(matches!(
        open(StoreId::now_v7(), 1, &commitment),
        Err(KeyFileError::OtherStore { .. })
    ));
    assert!(matches!(
        open(store_id, 2, &commitment),
        Err(KeyFileError::OtherGeneration {
            expected: 2,
            found: 1
        })
    ));

    // LegacyReadOnly policy is strictly forbidden as writer
    let seal =
        |recipients: &[AgeRecipient], policy| encrypt_gen_kek_envelope(&env, recipients, policy);
    assert!(matches!(
        seal(std::slice::from_ref(&r1), RecipientPolicy::LegacyReadOnly),
        Err(KeyFileError::ReadOnlyStore)
    ));

    // Classical & mixed PQ+classical recipients rejected
    let classical_rec = AgeRecipient::try_new(test_classical_age_recipient(9)?)?;
    [vec![r1, classical_rec.clone()], vec![classical_rec]]
        .iter()
        .for_each(|recipients| {
            assert!(matches!(
                seal(recipients, RecipientPolicy::PqRequired),
                Err(KeyFileError::Recipient(_))
            ));
        });

    let classical_secret = test_encode_bech32("age-secret-key-", &[0x42; 32])?.to_ascii_uppercase();
    assert!(
        AgeIdentities::parse(&classical_secret.as_str().into(), ClassicalKeys::Refused).is_err()
    );
    let legacy_parsed =
        AgeIdentities::parse(&classical_secret.as_str().into(), ClassicalKeys::Allowed)?;
    assert_eq!(legacy_parsed.count(), 1);
    Ok(())
}

#[test]
fn deterministic_lcb2_vector_record_and_footer() -> Result<()> {
    let store_id = test_store_id()?;
    let blob_id = BlobId::parse("01950a1b-0000-7000-8000-00000000a1b2")?;
    let gen_id = 7u32;
    let gen_kek = fixed_generation_key()?;
    let per_blob_dek = fixed_file_key()?;
    let rec_nonce = fixed_nonce(0);
    let footer_nonce = fixed_footer_nonce();
    let plaintext = b"deterministic LCB2 vector payload";
    let pt_sha: [u8; 32] = Sha256::digest(plaintext).into();

    let stream_key = derive_lcb2_stream_key(&per_blob_dek, blob_id)?;
    // Re-deriving produces identical stream_key; different blob_id produces different stream_key
    assert_eq!(
        stream_key.as_ref(),
        derive_lcb2_stream_key(&per_blob_dek, blob_id)?.as_ref()
    );
    assert_ne!(
        stream_key.as_ref(),
        derive_lcb2_stream_key(&per_blob_dek, BlobId::now_v7())?.as_ref()
    );

    let aad = build_record_aad(store_id, gen_id, blob_id, 0, true);
    assert_eq!(aad.len(), 45);
    assert_eq!(&aad[0..4], b"LCB2");
    assert_eq!(&aad[20..24], &7u32.to_be_bytes());
    assert_eq!(aad[44], 1);

    let rec = encrypt_lcb2_record_with_nonce(&stream_key, &rec_nonce, &aad, plaintext)?;
    assert_eq!(rec.len(), 24 + plaintext.len() + 16);

    let header = Lcb2FooterHeader {
        store_id,
        gen_id,
        blob_id,
        plaintext_len: plaintext.len() as u64,
    };
    let footer =
        seal_lcb2_footer_with_nonce(&gen_kek, &footer_nonce, header, &per_blob_dek, &pt_sha)?;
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
    assert_eq!(blob, include_bytes!("../../tests/stores/saved/small.lcb2"));

    let runtime = make_runtime(store_id, gen_id, gen_kek)?;
    let (decrypted, auth_footer) = decrypt_lcb2_bytes(
        &blob,
        &runtime,
        blob_id,
        Some(plaintext.len() as u64),
        Some(&hex::encode(pt_sha)),
    )?;
    assert_eq!(decrypted, plaintext);
    assert_eq!(auth_footer.header.gen_id, gen_id);
    assert_eq!(auth_footer.plaintext_sha256, pt_sha);
    Ok(())
}

/// A file as the code writes it, only with the fixed keys and nonces.
fn write_file(blob_id: BlobId, contents: &[u8]) -> Result<Vec<u8>> {
    let (store_id, gen_id) = (test_store_id()?, 7);
    let stream_key = derive_lcb2_stream_key(&fixed_file_key()?, blob_id)?;
    let blocks = contents.len().div_ceil(1 << 20).max(1);
    let mut file = (0..blocks).try_fold(Vec::new(), |mut file, index| {
        let block = &contents[index << 20..contents.len().min((index + 1) << 20)];
        let aad = build_record_aad(store_id, gen_id, blob_id, index as u32, index + 1 == blocks);
        let nonce = fixed_nonce(index);
        file.extend(encrypt_lcb2_record_with_nonce(
            &stream_key,
            &nonce,
            &aad,
            block,
        )?);
        anyhow::Ok(file)
    })?;
    let header = Lcb2FooterHeader {
        store_id,
        gen_id,
        blob_id,
        plaintext_len: contents.len() as u64,
    };
    file.extend(seal_lcb2_footer_with_nonce(
        &fixed_generation_key()?,
        &fixed_footer_nonce(),
        header,
        &fixed_file_key()?,
        &Sha256::digest(contents).into(),
    )?);
    Ok(file)
}

/// `tests/stores/saved.rs` opens the same files.
#[test]
fn empty_and_large_files_keep_their_bytes() -> Result<()> {
    let empty = BlobId::parse("01950a1b-0000-7000-8000-00000000010a")?;
    assert_eq!(
        write_file(empty, b"")?,
        include_bytes!("../../tests/stores/saved/empty.lcb2")
    );

    let two_blocks = BlobId::parse("01950a1b-0000-7000-8000-00000000f7e8")?;
    let contents: Vec<u8> = (0..(1 << 20) + 17).map(|i| (i % 251) as u8).collect();
    assert_eq!(
        hex::encode(Sha256::digest(write_file(two_blocks, &contents)?)),
        "37dcbd33ba52c00fef77a33d85eb979addc58da0e09df1160f6bdf7c973ccf27"
    );
    Ok(())
}

/// Each of these numbers uses more bytes than the ones in the other saved values.
#[test]
fn large_numbers_keep_their_bytes() -> Result<()> {
    let store_id = test_store_id()?;
    let blob_id = BlobId::parse("01950a1b-0000-7000-8000-00000000a1b2")?;
    let (block, gen_id, size) = (0x0102, 0x0102_0304, 0x01_0203_0405);
    let (gen_kek, file_key) = (fixed_generation_key()?, fixed_file_key()?);

    let stream_key = derive_lcb2_stream_key(&file_key, blob_id)?;
    let aad = build_record_aad(store_id, gen_id, blob_id, block, false);
    assert_eq!(
        hex::encode(encrypt_lcb2_record_with_nonce(
            &stream_key,
            &fixed_nonce(0),
            &aad,
            b"block"
        )?),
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
    let footer =
        seal_lcb2_footer_with_nonce(&gen_kek, &fixed_footer_nonce(), header, &file_key, &hash)?;
    assert_eq!(
        hex::encode(footer),
        "4c4342320003140001950a1b0000700080000000000000010102030401950a1b0000700080000000\
         0000a1b200000001020304050b16212c37424d58636e79848f9aa5b0bbc6d1dce7f2fd08735173d1\
         736c66035b0d8572c6624a96c29213286fb52d55750055e08e6df887dbada8ea5810a0c3ab14d14b\
         6c2c0bdece4982970daac1e174d7a0274c7143018d6b7035b52ccd040c9ed699d1d732403242434c"
    );
    let runtime = make_runtime(store_id, gen_id, fixed_generation_key()?)?;
    assert_eq!(open_lcb2_footer(&footer, &runtime, blob_id)?.header, header);

    let nonce = fixed_nonce(0);
    let wrapped =
        wrap_session_dek_with_nonce(&gen_kek, &nonce, store_id, gen_id, blob_id, size, &file_key)?;
    assert_eq!(
        hex::encode(wrapped),
        "51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2bb6cc4b65d730e5364a2f1edb6bf9953\
         70ad86a9998b3c833f598ffce9bcd8040080449ad62a6b4dbc386bac01bf4daa"
    );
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
    let gen_id = 1u32;
    let gen_kek = [0xABu8; 32];
    let runtime = make_runtime(store_id, gen_id, generation_key(gen_kek)?)?;

    let plaintext: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
    let (ct, sha) = encrypt_lcb2_bytes(
        &plaintext,
        store_id,
        gen_id,
        &generation_key(gen_kek)?,
        blob_id,
    )?;
    let expected_ct_len =
        lcb2_ciphertext_len(size as u64).context("expected_ct_len must be Some")?;
    assert_eq!(ct.len() as u64, expected_ct_len);
    if size == 0 {
        assert_eq!(ct.len(), 200);
    }

    let sha_hex = hex::encode(sha);
    let (dec, footer) =
        decrypt_lcb2_bytes(&ct, &runtime, blob_id, Some(size as u64), Some(&sha_hex))?;
    assert_eq!(dec, plaintext);
    assert_eq!(footer.header.plaintext_len, size as u64);

    // Standalone offline recovery reader->writer
    let mut cursor = Cursor::new(ct);
    let mut recovered = Vec::new();
    let info =
        decrypt_lcb2_reader_to_writer(&mut cursor, &mut recovered, store_id, blob_id, |g| {
            if g == gen_id {
                Ok(Arc::new(generation_key(gen_kek)?))
            } else {
                anyhow::bail!("unexpected gen {g}")
            }
        })?;
    assert_eq!(recovered, plaintext);
    assert_eq!(info.plaintext_len, size as u64);
    assert_eq!(info.plaintext_sha256_hex, sha_hex);
    Ok(())
}

#[test]
fn lcb2_rejects_tampering_reorder_truncation_extension_and_cross_domain() -> Result<()> {
    let store_id = test_store_id()?;
    let blob_id = test_blob_id()?;
    let gen_id = 1u32;
    let gen_kek = [0x5Au8; 32];
    let runtime = make_runtime(store_id, gen_id, generation_key(gen_kek)?)?;

    // 2.2 MiB => 3 records (0, 1, 2)
    let plaintext: Vec<u8> = (0..2_300_000usize).map(|i| (i % 251) as u8).collect();
    let (ct, _sha) = encrypt_lcb2_bytes(
        &plaintext,
        store_id,
        gen_id,
        &generation_key(gen_kek)?,
        blob_id,
    )?;

    // 1. Bit-flip in record 0 ciphertext
    let mut flipped_rec = ct.clone();
    flipped_rec[40] ^= 0x80;
    assert!(matches!(
        decrypt_lcb2_bytes(&flipped_rec, &runtime, blob_id, None, None),
        Err(Lcb2Error::DamagedRecord(_))
    ));

    // 2. Bit-flip in footer
    let mut flipped_footer = ct.clone();
    let len = flipped_footer.len();
    flipped_footer[len - 10] ^= 0x01;
    assert!(matches!(
        decrypt_lcb2_bytes(&flipped_footer, &runtime, blob_id, None, None),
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
        decrypt_lcb2_bytes(&reordered, &runtime, blob_id, None, None),
        Err(Lcb2Error::DamagedRecord(_))
    ));

    // 4. Truncation (drop 1 byte)
    assert!(matches!(
        decrypt_lcb2_bytes(&ct[..ct.len() - 1], &runtime, blob_id, None, None),
        Err(Lcb2Error::Magic)
    ));

    // A block is missing, and the end of the file is whole
    let mut shortened = ct.clone();
    shortened.drain(..LCB2_FULL_RECORD_BYTES as usize);
    assert!(matches!(
        decrypt_lcb2_bytes(&shortened, &runtime, blob_id, None, None),
        Err(Lcb2Error::Length { .. })
    ));

    // 5. Extension (append 1 byte)
    let mut extended = ct.clone();
    extended.push(0x00);
    assert!(matches!(
        decrypt_lcb2_bytes(&extended, &runtime, blob_id, None, None),
        Err(Lcb2Error::Magic)
    ));

    // Each mark of the footer is checked
    [ct.len() - 160, ct.len() - 1].into_iter().for_each(|mark| {
        let mut damaged = ct.clone();
        damaged[mark] ^= 0x01;
        assert!(matches!(
            decrypt_lcb2_bytes(&damaged, &runtime, blob_id, None, None),
            Err(Lcb2Error::Magic)
        ));
    });

    // 6. Cross-blob swap
    assert!(matches!(
        decrypt_lcb2_bytes(&ct, &runtime, BlobId::now_v7(), None, None),
        Err(Lcb2Error::OtherBlob { .. })
    ));

    // 7. Cross-store swap
    let other_store_rt = make_runtime(StoreId::now_v7(), gen_id, generation_key(gen_kek)?)?;
    assert!(matches!(
        decrypt_lcb2_bytes(&ct, &other_store_rt, blob_id, None, None),
        Err(Lcb2Error::OtherStore { .. })
    ));

    // 8. Cross-gen (gen 1 revoked / only gen 2 loaded)
    let other_gen_rt = make_runtime(store_id, 2, generation_key(gen_kek)?)?;
    assert!(matches!(
        decrypt_lcb2_bytes(&ct, &other_gen_rt, blob_id, None, None),
        Err(Lcb2Error::NoKey { gen_id: 1, .. })
    ));

    // 9. Wrong expected checksum
    assert!(matches!(
        decrypt_lcb2_bytes(&ct, &runtime, blob_id, None, Some(&"0".repeat(64))),
        Err(Lcb2Error::OtherHash)
    ));
    Ok(())
}

#[test]
fn offline_recovery_names_the_damaged_block() -> Result<()> {
    let mut file = write_file(test_blob_id()?, &vec![7; (2 << 20) + 1])?;
    file[LCB2_FULL_RECORD_BYTES as usize + 40] ^= 0x01;
    let key = Arc::new(fixed_generation_key()?);
    let recovered = decrypt_lcb2_reader_to_writer(
        &mut Cursor::new(file),
        &mut Vec::new(),
        test_store_id()?,
        test_blob_id()?,
        |_| Ok(key),
    );
    assert!(matches!(recovered, Err(Lcb2Error::Record { index: 1, .. })));
    Ok(())
}

#[rstest]
#[case::nothing(0)]
#[case::one_byte_less(199)]
fn a_file_too_short_for_a_block_and_a_footer_is_refused(#[case] length: usize) -> Result<()> {
    let file = vec![0; length];
    let runtime = make_runtime(test_store_id()?, 7, fixed_generation_key()?)?;
    assert!(matches!(
        decrypt_lcb2_bytes(&file, &runtime, test_blob_id()?, None, None),
        Err(Lcb2Error::TooShort(found)) if found == length as u64
    ));

    let key = Arc::new(fixed_generation_key()?);
    let recovered = decrypt_lcb2_reader_to_writer(
        &mut Cursor::new(file),
        &mut Vec::new(),
        test_store_id()?,
        test_blob_id()?,
        |_| Ok(key),
    );
    assert!(matches!(recovered, Err(Lcb2Error::TooShort(found)) if found == length as u64));
    Ok(())
}

#[rstest]
#[case::too_short(39)]
#[case::too_long(1_048_617)]
fn a_record_of_a_wrong_length_is_refused(#[case] length: usize) -> Result<()> {
    let stream_key = derive_lcb2_stream_key(&fixed_file_key()?, test_blob_id()?)?;
    let aad = build_record_aad(test_store_id()?, 1, test_blob_id()?, 0, true);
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

/// Its key has each kind of character that Base64 has.
#[test]
fn the_envelope_of_a_generation_key_keeps_its_text() -> Result<()> {
    let text = r#"{"version":3,"store_id":"01950a1b-0000-7000-8000-000000000001","gen_id":7,"algorithm":"lcb2-xchacha20poly1305-v1","created_at":"2026-12-10T09:00:00.123456789Z","kek_b64":"AxQlNkdYaXqLnK2+z+DxAhMkNUZXaHmKm6y9zt/wARI="}"#;
    let gen_kek = fixed_generation_key()?;
    let mut written = GenKekEnvelope::new(test_store_id()?, 7, &gen_kek)?;
    written.created_at = "2026-12-10T09:00:00.123456789Z".parse()?;
    assert_eq!(serde_json::to_string(&written)?, text);
    let read: GenKekEnvelope = serde_json::from_str(text)?;
    assert_eq!(read.decode_kek()?.as_ref(), gen_kek.as_ref());
    assert_eq!(format!("{gen_kek:?}"), "GenerationKey([REDACTED])");
    let shown = format!("{read:?}");
    assert!(
        shown.contains("kek_b64: GenerationKeyText([REDACTED])"),
        "{shown}"
    );
    assert_eq!(serde_json::to_string(&read)?, text);
    Ok(())
}

/// The libraries for JSON and Base64 repeat their input in an error.
#[test]
fn an_error_about_a_damaged_key_does_not_show_it() -> Result<()> {
    let identity = age::pq::Identity::generate();
    let identities = AgeIdentities::parse(
        &identity.to_string().expose_secret().into(),
        ClassicalKeys::Refused,
    )?;
    let store_id = test_store_id()?;
    let key = "AxQlNkdYaXqLnK2+z+DxAhMkNUZXaHmKm6y9zt/wARI=";
    let algorithm = "lcb2-xchacha20poly1305-v1";
    let contents = |version: &str, algorithm: &str, key: &str| {
        format!(
            r#"{{"version":{version},"store_id":"{store_id}","gen_id":1,"algorithm":"{algorithm}","created_at":"2026-12-10T09:00:00Z","kek_b64":"{key}"}}"#
        )
    };
    let open = |contents: String| -> Result<_> {
        let file = age::encrypt(&identity.to_public(), contents.as_bytes())?;
        Ok(decrypt_gen_kek_envelope_bootstrap(&file, &identities, None))
    };
    assert!(open(contents("3", algorithm, key))?.is_ok());
    let in_wrong_place = open(contents(&format!("\"{key}\""), algorithm, key))?;
    assert!(matches!(in_wrong_place, Err(KeyFileError::Json)));
    let as_algorithm = open(contents("3", key, key))?;
    assert!(matches!(as_algorithm, Err(KeyFileError::Algorithm)));
    let not_base64 = open(contents("3", algorithm, &key.replace('+', "!")))?;
    assert!(matches!(not_base64, Err(KeyFileError::Key)));
    let too_short = open(contents("3", algorithm, &key[4..]))?;
    assert!(matches!(too_short, Err(KeyFileError::KeyLength(_))));
    [in_wrong_place, as_algorithm, not_base64, too_short]
        .into_iter()
        .filter_map(Result::err)
        .for_each(|err| {
            // The causes from JSON and Base64 can show single characters of the key.
            assert!(err.source().is_none(), "{err:?}");
            let shown = format!("{err:?}") + &format!("{:#}", anyhow::Error::from(err));
            assert!(!shown.contains(&key[4..12]), "{shown}");
        });
    Ok(())
}
