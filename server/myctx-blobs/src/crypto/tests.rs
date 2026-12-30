use std::collections::HashMap;
use std::io::Cursor;

use anyhow::{Context, Result};
use myctx_age_keys::{AgeIdentities, AgeRecipient, ClassicalKeys};
use myctx_test_basics::{test_classical_age_recipient, test_encode_bech32};
use myctx_types::blob::{LCB2_FULL_RECORD_BYTES, lcb2_ciphertext_len};
use myctx_types::{BlobId, StoreId};
use rstest::rstest;
use secrecy::ExposeSecret as _;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::lcb2::{encrypt_lcb2_record_with_nonce, seal_lcb2_footer_with_nonce};
use super::session::{build_session_dek_aad, wrap_session_dek_with_nonce};
use super::*;
use crate::blob_store::encode_hex_lower;
use crate::options::RecipientPolicy;

fn test_store_id() -> StoreId {
    StoreId::parse("01950a1b-0000-7000-8000-000000000001")
        .ok()
        .unwrap_or_else(StoreId::now_v7)
}

fn test_blob_id() -> BlobId {
    BlobId::parse("01950a1b-0000-7000-8000-000000000099")
        .ok()
        .unwrap_or_else(BlobId::now_v7)
}

fn make_runtime(store_id: StoreId, gen_id: u32, kek: [u8; 32]) -> Result<StoreKeyRuntime> {
    let mut map = HashMap::new();
    map.insert(gen_id, Zeroizing::new(kek));
    StoreKeyRuntime::new(store_id, gen_id, map)
}

#[test]
fn commitment_matches_domain_separated_preimage() -> Result<()> {
    let store_id = StoreId::parse("01950a1b-0000-7000-8000-000000000001")?;
    let gen_id = 1u32;
    let gen_kek = [0x42u8; 32];

    let mut manual_preimage = Vec::new();
    manual_preimage.extend_from_slice(b"myctx-gen-kek-v1");
    manual_preimage.extend_from_slice(store_id.as_bytes());
    manual_preimage.extend_from_slice(&gen_id.to_be_bytes());
    manual_preimage.extend_from_slice(&gen_kek);
    assert_eq!(manual_preimage.len(), 68);

    let expected_hex = encode_hex_lower(&Sha256::digest(&manual_preimage));
    let commitment = compute_gen_kek_commitment(store_id, gen_id, &gen_kek)?;
    assert_eq!(commitment.as_hex(), expected_hex);
    assert_eq!(
        compute_gen_kek_commitment(store_id, 7, &[0x11; 32])?.as_hex(),
        "7a28428a1835b63cfb9d8691bdfb23a6fb371f7fe84ad868a19f15335a0367ff"
    );
    assert!(verify_gen_kek_commitment(
        store_id,
        gen_id,
        &gen_kek,
        &commitment
    )?);

    // Flipping 1 bit in KEK or changing gen_id fails verification
    let mut bad_kek = gen_kek;
    bad_kek[31] ^= 0x01;
    assert!(!verify_gen_kek_commitment(
        store_id,
        gen_id,
        &bad_kek,
        &commitment
    )?);
    assert!(!verify_gen_kek_commitment(
        store_id,
        gen_id + 1,
        &gen_kek,
        &commitment
    )?);
    Ok(())
}

#[test]
fn pq_gen_kek_envelope_roundtrip_and_policy_enforcement() -> Result<()> {
    let id1 = age::pq::Identity::generate();
    let id2 = age::pq::Identity::generate();
    let r1 = AgeRecipient::try_new(id1.to_public().to_string())?;
    let r2 = AgeRecipient::try_new(id2.to_public().to_string())?;

    let store_id = test_store_id();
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
    let parsed = AgeIdentities::parse(&id_text, ClassicalKeys::Refused)?;
    assert_eq!(parsed.count(), 1);

    let recovered = decrypt_gen_kek_envelope(&ct, &parsed, store_id, 1, &commitment)?;
    assert_eq!(&*recovered, &*kek);

    // Wrong commitment rejected
    let wrong_commitment = compute_gen_kek_commitment(store_id, 1, &[0x99u8; 32])?;
    assert!(decrypt_gen_kek_envelope(&ct, &parsed, store_id, 1, &wrong_commitment).is_err());

    // Wrong store_id or gen_id rejected
    assert!(decrypt_gen_kek_envelope(&ct, &parsed, StoreId::now_v7(), 1, &commitment).is_err());
    assert!(decrypt_gen_kek_envelope(&ct, &parsed, store_id, 2, &commitment).is_err());

    // LegacyReadOnly policy is strictly forbidden as writer
    assert!(
        encrypt_gen_kek_envelope(
            &env,
            std::slice::from_ref(&r1),
            RecipientPolicy::LegacyReadOnly
        )
        .is_err()
    );

    // Classical & mixed PQ+classical recipients rejected
    let classical_rec = AgeRecipient::try_new(test_classical_age_recipient(9)?)?;
    assert!(
        encrypt_gen_kek_envelope(
            &env,
            &[r1, classical_rec.clone()],
            RecipientPolicy::PqRequired
        )
        .is_err()
    );
    assert!(encrypt_gen_kek_envelope(&env, &[classical_rec], RecipientPolicy::PqRequired).is_err());

    let classical_secret = test_encode_bech32("age-secret-key-", &[0x42; 32])?.to_ascii_uppercase();
    assert!(AgeIdentities::parse(&classical_secret, ClassicalKeys::Refused).is_err());
    let legacy_parsed = AgeIdentities::parse(&classical_secret, ClassicalKeys::Allowed)?;
    assert_eq!(legacy_parsed.count(), 1);
    Ok(())
}

#[test]
fn deterministic_lcb2_vector_record_and_footer() -> Result<()> {
    let store_id = StoreId::parse("01950a1b-0000-7000-8000-000000000001")?;
    let blob_id = BlobId::parse("01950a1b-0000-7000-8000-00000000a1b2")?;
    let gen_id = 7u32;
    let gen_kek = [0x11u8; 32];
    let per_blob_dek = [0x22u8; 32];
    let rec_nonce = [0x33u8; 24];
    let footer_nonce = [0x44u8; 24];
    let plaintext = b"deterministic LCB2 vector payload";
    let pt_sha: [u8; 32] = Sha256::digest(plaintext).into();

    let stream_key = derive_lcb2_stream_key(&per_blob_dek, blob_id)?;
    // Re-deriving produces identical stream_key; different blob_id produces different stream_key
    assert_eq!(
        &*stream_key,
        &*derive_lcb2_stream_key(&per_blob_dek, blob_id)?
    );
    assert_ne!(
        &*stream_key,
        &*derive_lcb2_stream_key(&per_blob_dek, BlobId::now_v7())?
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
    assert!(parse_lcb2_footer_header(&rc1_footer).is_err());
    assert_eq!(footer[6], 20);
    assert_eq!(footer[7], 0);
    assert_eq!(&footer[156..160], b"2BCL");

    let mut blob = Vec::with_capacity(rec.len() + footer.len());
    blob.extend_from_slice(&rec);
    blob.extend_from_slice(&footer);

    assert_eq!(
        hex::encode(*stream_key),
        "a8832f5e3a18de0d283ebcef1d6d0ddae76c2e34b23858dc090980bfdaecb326"
    );
    assert_eq!(blob, include_bytes!("../../tests/stores/saved/small.lcb2"));

    let runtime = make_runtime(store_id, gen_id, gen_kek)?;
    let (decrypted, auth_footer) = decrypt_lcb2_bytes(
        &blob,
        &runtime,
        blob_id,
        Some(plaintext.len() as u64),
        Some(&encode_hex_lower(&pt_sha)),
    )?;
    assert_eq!(decrypted, plaintext);
    assert_eq!(auth_footer.header.gen_id, gen_id);
    assert_eq!(auth_footer.plaintext_sha256, pt_sha);
    Ok(())
}

/// The blocks of a file also have to keep their order numbers and the mark of the last one.
#[test]
fn a_file_of_two_blocks_keeps_its_bytes() -> Result<()> {
    let store_id = test_store_id();
    let blob_id = BlobId::parse("01950a1b-0000-7000-8000-00000000a1b2")?;
    let (gen_id, gen_kek, per_blob_dek) = (7, [0x11; 32], [0x22; 32]);
    let plaintext: Vec<u8> = (0..(1 << 20) + 17).map(|i| (i % 251) as u8).collect();
    let (first, last) = plaintext.split_at(1 << 20);
    let stream_key = derive_lcb2_stream_key(&per_blob_dek, blob_id)?;
    let record = |index, nonce, is_final, block| {
        let aad = build_record_aad(store_id, gen_id, blob_id, index, is_final);
        encrypt_lcb2_record_with_nonce(&stream_key, &[nonce; 24], &aad, block)
    };
    let header = Lcb2FooterHeader {
        store_id,
        gen_id,
        blob_id,
        plaintext_len: 1_048_593,
    };
    let hash = Sha256::digest(&plaintext).into();
    let footer = seal_lcb2_footer_with_nonce(&gen_kek, &[0x44; 24], header, &per_blob_dek, &hash)?;
    let file = [
        record(0, 0x33, false, first)?,
        record(1, 0x34, true, last)?,
        footer.to_vec(),
    ]
    .concat();
    assert_eq!(
        hex::encode(Sha256::digest(&file)),
        "c14963077b5ab3734d5c9fc90278cd2cc6f01d333c78781bf975d86af55a2077"
    );

    let runtime = make_runtime(store_id, gen_id, gen_kek)?;
    let (opened, _) = decrypt_lcb2_bytes(&file, &runtime, blob_id, None, None)?;
    assert!(opened == plaintext);
    Ok(())
}

#[rstest]
#[case::empty(0)]
#[case::one_byte(1)]
#[case::exact_1mib(1_048_576)]
#[case::one_mib_plus_one(1_048_577)]
#[case::two_point_five_mib(2_621_440)]
fn lcb2_roundtrip_and_offline_recover_sizes(#[case] size: usize) -> Result<()> {
    let store_id = test_store_id();
    let blob_id = test_blob_id();
    let gen_id = 1u32;
    let gen_kek = [0xABu8; 32];
    let runtime = make_runtime(store_id, gen_id, gen_kek)?;

    let plaintext: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
    let (ct, sha) = encrypt_lcb2_bytes(&plaintext, store_id, gen_id, &gen_kek, blob_id)?;
    let expected_ct_len =
        lcb2_ciphertext_len(size as u64).context("expected_ct_len must be Some")?;
    assert_eq!(ct.len() as u64, expected_ct_len);
    if size == 0 {
        assert_eq!(ct.len(), 200);
    }

    let sha_hex = encode_hex_lower(&sha);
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
                Ok(Zeroizing::new(gen_kek))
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
    let store_id = test_store_id();
    let blob_id = test_blob_id();
    let gen_id = 1u32;
    let gen_kek = [0x5Au8; 32];
    let runtime = make_runtime(store_id, gen_id, gen_kek)?;

    // 2.2 MiB => 3 records (0, 1, 2)
    let plaintext: Vec<u8> = (0..2_300_000usize).map(|i| (i % 251) as u8).collect();
    let (ct, _sha) = encrypt_lcb2_bytes(&plaintext, store_id, gen_id, &gen_kek, blob_id)?;

    // 1. Bit-flip in record 0 ciphertext
    let mut flipped_rec = ct.clone();
    flipped_rec[40] ^= 0x80;
    assert!(decrypt_lcb2_bytes(&flipped_rec, &runtime, blob_id, None, None).is_err());

    // 2. Bit-flip in footer
    let mut flipped_footer = ct.clone();
    let len = flipped_footer.len();
    flipped_footer[len - 10] ^= 0x01;
    assert!(decrypt_lcb2_bytes(&flipped_footer, &runtime, blob_id, None, None).is_err());

    // 3. Reorder record 0 and record 1 (identical length R = 1_048_616)
    let r = LCB2_FULL_RECORD_BYTES as usize;
    let mut reordered = ct.clone();
    let rec0 = reordered[0..r].to_vec();
    let rec1 = reordered[r..2 * r].to_vec();
    reordered[0..r].copy_from_slice(&rec1);
    reordered[r..2 * r].copy_from_slice(&rec0);
    assert!(decrypt_lcb2_bytes(&reordered, &runtime, blob_id, None, None).is_err());

    // 4. Truncation (drop 1 byte)
    assert!(decrypt_lcb2_bytes(&ct[..ct.len() - 1], &runtime, blob_id, None, None).is_err());

    // 5. Extension (append 1 byte)
    let mut extended = ct.clone();
    extended.push(0x00);
    assert!(decrypt_lcb2_bytes(&extended, &runtime, blob_id, None, None).is_err());

    // 6. Cross-blob swap
    assert!(decrypt_lcb2_bytes(&ct, &runtime, BlobId::now_v7(), None, None).is_err());

    // 7. Cross-store swap
    let other_store_rt = make_runtime(StoreId::now_v7(), gen_id, gen_kek)?;
    assert!(decrypt_lcb2_bytes(&ct, &other_store_rt, blob_id, None, None).is_err());

    // 8. Cross-gen (gen 1 revoked / only gen 2 loaded)
    let other_gen_rt = make_runtime(store_id, 2, gen_kek)?;
    assert!(decrypt_lcb2_bytes(&ct, &other_gen_rt, blob_id, None, None).is_err());

    // 9. Wrong expected checksum
    assert!(decrypt_lcb2_bytes(&ct, &runtime, blob_id, None, Some(&"0".repeat(64))).is_err());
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

    // Past EOF rejected
    assert!(plan_lcb2_range(2_500_000, 2_500_000, Some(2_500_099)).is_err());
    Ok(())
}

#[test]
fn session_dek_wrap_unwrap_and_tamper_aad_rejection() -> Result<()> {
    let store_id = test_store_id();
    let blob_id = test_blob_id();
    let gen_id = 3u32;
    let gen_kek = [0x3Cu8; 32];
    let per_blob_dek = [0x9Du8; 32];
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
    assert_eq!(&*unwrapped, &per_blob_dek);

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

    // Tamper in nonce, ciphertext, and tag all rejected
    [0usize, 23, 24, 55, 56, 71].into_iter().for_each(|idx| {
        let mut tampered = wrapped;
        tampered[idx] ^= 0x01;
        assert!(
            unwrap_session_dek(
                &gen_kek,
                store_id,
                gen_id,
                blob_id,
                total_size_bytes,
                &tampered
            )
            .is_err(),
            "tampered byte at index {idx} must fail"
        );
    });

    // Wrong gen_kek or any AAD component rejected
    let mut wrong_kek = gen_kek;
    wrong_kek[0] ^= 0xFF;
    assert!(
        unwrap_session_dek(
            &wrong_kek,
            store_id,
            gen_id,
            blob_id,
            total_size_bytes,
            &wrapped
        )
        .is_err()
    );
    assert!(
        unwrap_session_dek(
            &gen_kek,
            StoreId::now_v7(),
            gen_id,
            blob_id,
            total_size_bytes,
            &wrapped
        )
        .is_err()
    );
    assert!(
        unwrap_session_dek(
            &gen_kek,
            store_id,
            gen_id + 1,
            blob_id,
            total_size_bytes,
            &wrapped
        )
        .is_err()
    );
    assert!(
        unwrap_session_dek(
            &gen_kek,
            store_id,
            gen_id,
            BlobId::now_v7(),
            total_size_bytes,
            &wrapped
        )
        .is_err()
    );
    assert!(
        unwrap_session_dek(
            &gen_kek,
            store_id,
            gen_id,
            blob_id,
            total_size_bytes + 1,
            &wrapped
        )
        .is_err()
    );

    // Wrong lengths and gen_id = 0 rejected
    assert!(
        unwrap_session_dek(
            &gen_kek,
            store_id,
            gen_id,
            blob_id,
            total_size_bytes,
            &wrapped[..71]
        )
        .is_err()
    );
    assert!(
        unwrap_session_dek(&gen_kek, store_id, 0, blob_id, total_size_bytes, &wrapped).is_err()
    );
    assert!(
        wrap_session_dek(
            &gen_kek,
            store_id,
            0,
            blob_id,
            total_size_bytes,
            &per_blob_dek
        )
        .is_err()
    );
    Ok(())
}

/// An upload can go on after an update of the server, so both values are read by newer versions.
#[test]
fn the_state_of_an_upload_keeps_its_bytes() -> Result<()> {
    let store_id = test_store_id();
    let blob_id = BlobId::parse("01950a1b-0000-7000-8000-00000000a1b2")?;
    let (gen_kek, file_key, size) = ([0x11; 32], [0x22; 32], 5_242_980);
    let wrapped =
        wrap_session_dek_with_nonce(&gen_kek, &[0x33; 24], store_id, 7, blob_id, size, &file_key)?;
    assert_eq!(
        hex::encode(wrapped),
        "333333333333333333333333333333333333333333333333988655ab5a492115a0b60a86eccfdcf4\
         a9655edc6e9156aec946b458b235dd633ad1f577530935ecc4f11f6a4cc0e841"
    );
    let opened = unwrap_session_dek(&gen_kek, store_id, 7, blob_id, size, &wrapped)?;
    assert_eq!(*opened, file_key);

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
    assert!(deserialize_sha256_checkpoint(&[]).is_err());
    assert!(deserialize_sha256_checkpoint(&valid[..105]).is_err());
    let mut too_long = valid.to_vec();
    too_long.push(0);
    assert!(deserialize_sha256_checkpoint(&too_long).is_err());

    // Wrong versions
    let mut v0 = valid;
    v0[0..2].copy_from_slice(&0u16.to_be_bytes());
    assert!(deserialize_sha256_checkpoint(&v0).is_err());

    let mut v2 = valid;
    v2[0..2].copy_from_slice(&2u16.to_be_bytes());
    assert!(deserialize_sha256_checkpoint(&v2).is_err());

    // Corrupt buffer position byte (last byte of 104-byte state >= 64)
    let mut corrupt = valid;
    corrupt[105] = 0xFF;
    assert!(deserialize_sha256_checkpoint(&corrupt).is_err());
}

#[test]
fn reads_envelopes_written_with_chrono() -> Result<()> {
    let raw = r#"{"version":3,"store_id":"01950a1b-0000-7000-8000-000000000001","gen_id":1,"algorithm":"lcb2-xchacha20poly1305-v1","created_at":"2026-12-10T09:00:00.123456789Z","kek_b64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#;
    let envelope: GenKekEnvelope = serde_json::from_str(raw)?;
    assert_eq!(*envelope.decode_kek()?, [0u8; 32]);
    assert_eq!(serde_json::to_string(&envelope)?, raw);
    Ok(())
}
