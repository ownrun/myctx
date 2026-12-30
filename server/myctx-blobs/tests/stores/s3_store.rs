use std::io::Cursor;

use anyhow::{Context as _, Result};
use myctx_age_keys::{AgeRecipient, ClassicalKeys, ParsedIdentities};
use myctx_blobs::{
    BlobError, BlobStore as _, BlobStoreGc as _, EnvelopeVersion, GenKekEnvelope,
    KeyEnvelopeBackend as _, RecipientPolicy, S3Client, S3EncryptedBlobStore, S3KeyEnvelopeBackend,
    encrypt_gen_kek_envelope,
};
use myctx_test_stores::{
    MockS3Server, TestS3Fixture, test_encryption_options, test_s3_connection, test_s3_credentials,
    test_s3_store_options,
};
use myctx_types::blob::lcb2_ciphertext_len;
use myctx_types::{BlobRef, StoreId, StoreName};
use secrecy::ExposeSecret as _;
use tokio::io::AsyncReadExt as _;

async fn setup_s3_store(
    upload_cutoff_bytes: u64,
    chunks_per_part: u32,
    min_mock_part_bytes: usize,
) -> Result<(MockS3Server, S3EncryptedBlobStore)> {
    let fx = TestS3Fixture::open_new(
        "myctx-blobs",
        "myb2",
        "prod",
        upload_cutoff_bytes,
        chunks_per_part,
        min_mock_part_bytes,
    )
    .await?;
    Ok((fx.mock, fx.store))
}

#[tokio::test]
async fn s3_blob_store_small_single_shot_fast_path_range_stat_and_gc() -> Result<()> {
    let (mock, store) = setup_s3_store(8 * 1024 * 1024, 5, 5 * 1024 * 1024).await?;

    let payload = b"%PDF-1.7 encrypted S3 single-shot test payload 0123456789".to_vec();
    let put = store
        .put(Box::pin(Cursor::new(payload.clone())), 1024 * 1024)
        .await?;
    assert_eq!(put.size_bytes, payload.len() as u64);
    assert_eq!(
        put.stored_size_bytes,
        lcb2_ciphertext_len(payload.len() as u64)
    );
    let BlobRef::StoreV1 { blob_id, .. } = &put.blob_ref else {
        anyhow::bail!("expected StoreV1 BlobRef");
    };

    // Single-trip fast path: exactly 1 S3 GET when expected_external_size <= cutoff
    mock.reset_request_count();
    let mut full = store
        .open_range(
            &put.blob_ref,
            0,
            None,
            Some(put.size_bytes),
            Some(&put.sha256_hex),
        )
        .await?;
    assert_eq!(mock.request_count(), 1);
    let mut got = Vec::new();
    full.reader.read_to_end(&mut got).await?;
    assert_eq!(got, payload);

    // Interior range read (bytes 5..=14)
    let mut range = store
        .open_range(
            &put.blob_ref,
            5,
            Some(14),
            Some(put.size_bytes),
            Some(&put.sha256_hex),
        )
        .await?;
    assert_eq!(range.content_length, 10);
    let mut slice = Vec::new();
    range.reader.read_to_end(&mut slice).await?;
    assert_eq!(&slice, &payload[5..=14]);

    // Stat returns plaintext size
    let meta = store
        .stat(&put.blob_ref)
        .await?
        .context("blob stat must be Some")?;
    assert_eq!(meta.size_bytes, payload.len() as u64);

    // verify_blob headers-only (1 request) and full (exactly 2 requests: 1 footer + 1 payload, no redundant 2nd footer fetch)
    mock.reset_request_count();
    let hdr_rep = store
        .verify_blob(*blob_id, Some(put.size_bytes), Some(&put.sha256_hex), true)
        .await?;
    assert!(!hdr_rep.full_payload_verified);
    assert_eq!(hdr_rep.gen_id, 1);
    assert_eq!(mock.request_count(), 1);

    mock.reset_request_count();
    let full_rep = store
        .verify_blob(*blob_id, Some(put.size_bytes), Some(&put.sha256_hex), false)
        .await?;
    assert!(full_rep.full_payload_verified);
    assert_eq!(
        mock.request_count(),
        2,
        "verify_blob full must make exactly 2 GETs (footer + payload), never a redundant second footer fetch"
    );

    // list_page strictly scoped to blobs/ (never includes keys/gen-1.age!)
    let page = store.list_page(None, 100).await?;
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].blob_ref, put.blob_ref);
    assert!(page.next_cursor.is_none());

    // delete_batch deletes blob and never touches keys/gen-1.age
    let del = store.delete_batch(&page.entries).await?;
    assert_eq!(del.deleted, vec![put.blob_ref.clone()]);
    assert!(del.failed.is_empty());
    assert!(store.stat(&put.blob_ref).await?.is_none());
    assert!(
        mock.get_raw_object(&store.options().connection.gen_key_object_key(1))
            .is_some(),
        "keys/gen-1.age MUST remain untouched"
    );
    Ok(())
}

#[tokio::test]
async fn s3_blob_store_multipart_streaming_r2_compliance_and_tamper_detection() -> Result<()> {
    // Cutoff = 1 MiB, K = 5 chunks/part (5 * 1_048_616 = 5_243_080 B >= 5 MiB R2 floor!)
    let (mock, store) = setup_s3_store(1024 * 1024, 5, 5 * 1024 * 1024).await?;

    // 11 MiB + 37 B => Part 1 (5 MiB), Part 2 (5 MiB), Part 3 final (1 MiB + 37 B + 160 B footer)
    let size = 11 * 1024 * 1024 + 37;
    let payload: Vec<u8> = (0..size).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
    let put = store
        .put(Box::pin(Cursor::new(payload.clone())), 64 * 1024 * 1024)
        .await?;
    assert_eq!(put.size_bytes, size as u64);
    assert_eq!(put.stored_size_bytes, lcb2_ciphertext_len(size as u64));
    assert_eq!(mock.active_multipart_uploads(), 0);

    // Full streaming read (above cutoff -> 2 S3 calls: footer + payload)
    let mut full = store
        .open_range(
            &put.blob_ref,
            0,
            None,
            Some(put.size_bytes),
            Some(&put.sha256_hex),
        )
        .await?;
    let mut out = Vec::new();
    full.reader.read_to_end(&mut out).await?;
    assert_eq!(out, payload);

    // Cross-chunk interior Range read across chunk 4 -> 5 boundary
    let boundary = 5 * 1_048_576u64;
    let mut cross = store
        .open_range(
            &put.blob_ref,
            boundary - 16,
            Some(boundary + 15),
            Some(put.size_bytes),
            Some(&put.sha256_hex),
        )
        .await?;
    let mut cross_bytes = Vec::new();
    cross.reader.read_to_end(&mut cross_bytes).await?;
    assert_eq!(
        &cross_bytes,
        &payload[(boundary - 16) as usize..=(boundary + 15) as usize]
    );

    // Tamper bit-flip in middle record -> full-span streaming read MUST error short of Content-Length
    let BlobRef::StoreV1 { blob_id, .. } = &put.blob_ref else {
        anyhow::bail!("expected StoreV1");
    };
    let key = store.options().connection.blob_object_key(*blob_id);
    mock.mutate_object_bytes(&key, false, |bytes| {
        bytes[2_000_000] ^= 0x40;
    });

    let mut tampered_stream = store
        .open_range(
            &put.blob_ref,
            0,
            None,
            Some(put.size_bytes),
            Some(&put.sha256_hex),
        )
        .await?;
    let mut buf = Vec::new();
    let read_err = tampered_stream.reader.read_to_end(&mut buf).await;
    assert!(
        read_err.is_err(),
        "tampered record must fail streaming read"
    );
    assert!(
        (buf.len() as u64) < put.size_bytes,
        "must abort strictly short of Content-Length"
    );
    Ok(())
}

#[tokio::test]
async fn s3_blob_store_aborts_multipart_on_oversized_stream_and_rejects_bad_commitment()
-> Result<()> {
    let (mock, store) = setup_s3_store(1024 * 1024, 5, 5 * 1024 * 1024).await?;

    // Stream exceeds max_bytes AFTER crossing cutoff -> multipart created and MUST be aborted cleanly
    let big = vec![0x55u8; 3 * 1024 * 1024];
    let err = store
        .put(Box::pin(Cursor::new(big)), 2 * 1024 * 1024)
        .await
        .err()
        .context("oversized upload must fail")?;
    assert!(matches!(err, BlobError::PayloadTooLarge(_)));
    assert_eq!(mock.active_multipart_uploads(), 0);
    assert!(store.list_page(None, 100).await?.entries.is_empty());

    // Corrupt gen-1.age on S3 -> reopening fails closed on commitment verification
    let gen_key = store.options().connection.gen_key_object_key(1);
    mock.mutate_object_bytes(&gen_key, true, |bytes| {
        if let Some(last) = bytes.last_mut() {
            *last ^= 0xFF;
        }
    });
    let pq_id = age::pq::Identity::generate();
    let creds = test_s3_credentials("AKIA_TEST", "SECRET_TEST");
    let reopen = S3EncryptedBlobStore::open(
        store.store_name().clone(),
        store.options().clone(),
        &creds,
        &ParsedIdentities::parse(pq_id.to_string().expose_secret(), ClassicalKeys::Refused)?,
    )
    .await;
    assert!(reopen.is_err());
    Ok(())
}

#[tokio::test]
async fn s3_blob_store_maps_footer_416_and_range_200_and_full_span_206_tamper_to_500() -> Result<()>
{
    let (mock, store) = setup_s3_store(1024 * 1024, 5, 5 * 1024 * 1024).await?;

    // 2.2 MiB blob (above 1 MiB cutoff -> streaming footer + payload path)
    let size = 2 * 1024 * 1024 + 200_000;
    let payload: Vec<u8> = (0..size).map(|i| ((i * 13 + 5) & 0xFF) as u8).collect();
    let put = store
        .put(Box::pin(Cursor::new(payload.clone())), 16 * 1024 * 1024)
        .await?;
    let BlobRef::StoreV1 { blob_id, .. } = &put.blob_ref else {
        anyhow::bail!("expected StoreV1");
    };
    let key = store.options().connection.blob_object_key(*blob_id);

    // 1. S3 returning 200 OK on Range GET -> 500 Internal integrity error
    mock.set_ignore_range_return_200(true);
    let err_200 = store
        .open_range(
            &put.blob_ref,
            0,
            Some(1023),
            Some(put.size_bytes),
            Some(&put.sha256_hex),
        )
        .await
        .err()
        .context("200 OK on Range GET must fail")?;
    assert!(matches!(err_200, BlobError::Internal(_)));
    mock.set_ignore_range_return_200(false);

    // 2. Full-span 206 Range (`0..=size-1`) verifies whole-object SHA-256 and aborts short
    //    of Content-Length if final record is corrupted!
    let saved_bytes = mock.get_raw_object(&key).context("stored blob missing")?;
    mock.mutate_object_bytes(&key, true, |bytes| {
        let idx = bytes.len() - 160 - 10;
        bytes[idx] ^= 0x01;
    });
    let mut full_206 = store
        .open_range(
            &put.blob_ref,
            0,
            Some(put.size_bytes - 1),
            Some(put.size_bytes),
            Some(&put.sha256_hex),
        )
        .await?;
    let mut partial = Vec::new();
    assert!(full_206.reader.read_to_end(&mut partial).await.is_err());
    assert!((partial.len() as u64) < put.size_bytes);

    // 3. Truncated S3 object causing 416 on footer fetch -> mapped to 500 Internal (never 416!)
    mock.put_raw_object(&key, saved_bytes[..100].to_vec());
    let err_trunc = store
        .open_range(
            &put.blob_ref,
            0,
            None,
            Some(put.size_bytes),
            Some(&put.sha256_hex),
        )
        .await
        .err()
        .context("truncated S3 object must fail")?;
    assert!(matches!(err_trunc, BlobError::Internal(_)));
    Ok(())
}

#[tokio::test]
async fn s3_blob_store_put_with_gen_targets_explicit_generation_and_rejects_invalid() -> Result<()>
{
    let mock = MockS3Server::start("put-with-gen-bucket").await?;
    let pq_id = age::pq::Identity::generate();
    let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
    let store_id = StoreId::now_v7();
    let (env1, _kek1, commit1) = GenKekEnvelope::generate(store_id, 1)?;
    let (env2, _kek2, commit2) = GenKekEnvelope::generate(store_id, 2)?;
    mock.put_raw_object(
        "prod/keys/gen-1.age",
        encrypt_gen_kek_envelope(
            &env1,
            std::slice::from_ref(&recipient),
            RecipientPolicy::PqRequired,
        )?,
    );
    mock.put_raw_object(
        "prod/keys/gen-2.age",
        encrypt_gen_kek_envelope(
            &env2,
            std::slice::from_ref(&recipient),
            RecipientPolicy::PqRequired,
        )?,
    );

    let store_name = StoreName::try_new("myb2")?;
    let options = test_s3_store_options(
        test_s3_connection(&mock.endpoint(), mock.bucket(), "prod")?,
        test_encryption_options(store_id, &[&commit1, &commit2], &[&recipient]),
    );
    let creds = test_s3_credentials("AKIA_TEST", "SECRET_TEST");
    let identities =
        ParsedIdentities::parse(pq_id.to_string().expose_secret(), ClassicalKeys::Refused)?;
    let store =
        S3EncryptedBlobStore::open(store_name.clone(), options.clone(), &creds, &identities)
            .await?;

    // Even though active_gen == 1, put_with_gen(..., 2) encrypts under gen 2 with fresh BlobId.
    let payload = b"explicit generation 2 payload".to_vec();
    let put2 = store
        .put_with_gen(Box::pin(Cursor::new(payload.clone())), 1024 * 1024, 2)
        .await?;
    let BlobRef::StoreV1 {
        blob_id: blob_id_2, ..
    } = put2.blob_ref
    else {
        anyhow::bail!("expected StoreV1");
    };
    let rep = store
        .verify_blob(
            blob_id_2,
            Some(put2.size_bytes),
            Some(&put2.sha256_hex),
            false,
        )
        .await?;
    assert_eq!(rep.gen_id, 2);
    assert!(rep.full_payload_verified);

    // Missing generation fails closed.
    let missing_err = store
        .put_with_gen(Box::pin(Cursor::new(payload.clone())), 1024 * 1024, 99)
        .await
        .err()
        .context("unloaded target_gen_id must fail")?;
    assert!(matches!(missing_err, BlobError::BadRequest(_)));

    // LegacyReadOnly store rejects put_with_gen.
    let mut ro_cfg = options;
    ro_cfg.encryption.recipient_policy = RecipientPolicy::LegacyReadOnly;
    let ro_store = S3EncryptedBlobStore::open(store_name, ro_cfg, &creds, &identities).await?;
    let ro_err = ro_store
        .put_with_gen(Box::pin(Cursor::new(payload)), 1024 * 1024, 2)
        .await
        .err()
        .context("LegacyReadOnly store must reject put_with_gen")?;
    assert!(matches!(ro_err, BlobError::Forbidden(_)));
    Ok(())
}

#[tokio::test]
async fn s3_runtime_open_succeeds_without_envelope_etag_while_cas_replace_requires_etag()
-> Result<()> {
    let pq_id = age::pq::Identity::generate();
    let recipient = AgeRecipient::try_new(pq_id.to_public().to_string())?;
    let store_id = StoreId::now_v7();
    let (env, _kek, commitment) = GenKekEnvelope::generate(store_id, 1)?;
    let env_ct = encrypt_gen_kek_envelope(
        &env,
        std::slice::from_ref(&recipient),
        RecipientPolicy::PqRequired,
    )?;
    let mock = MockS3Server::start("noetag-bucket").await?;
    mock.put_raw_object("prod/keys/gen-1.age", env_ct.clone());
    mock.set_omit_etags(true);

    let store_name = StoreName::try_new("noetag")?;
    let options = test_s3_store_options(
        test_s3_connection(&mock.endpoint(), mock.bucket(), "prod")?,
        test_encryption_options(store_id, &[&commitment], &[&recipient]),
    );
    let creds = test_s3_credentials("AKIA_NOETAG", "SECRET_NOETAG");
    let identities =
        ParsedIdentities::parse(pq_id.to_string().expose_secret(), ClassicalKeys::Refused)?;

    // Runtime open MUST succeed even when GetObject omits ETag.
    let store = S3EncryptedBlobStore::open(store_name, options, &creds, &identities).await?;

    let backend = store.key_envelope_backend();
    let loaded = backend.read_envelope(1).await?;
    assert_eq!(loaded.version, EnvelopeVersion::S3Etag(None));
    assert_eq!(loaded.version.as_str(), "");

    // Conditional CAS replacement MUST fail closed when ETag is missing.
    let cas_err = backend
        .replace_envelope_cas(1, &loaded.version, &env_ct)
        .await
        .err()
        .context("replace_envelope_cas must reject EnvelopeVersion::S3Etag(None)")?;
    assert!(
        cas_err.to_string().contains("S3Etag(Some(etag))"),
        "unexpected CAS error: {cas_err:#}"
    );

    Ok(())
}

#[tokio::test]
async fn single_shot_put_falls_back_on_501_and_caches_for_subsequent_puts() -> Result<()> {
    let (mock, store) = setup_s3_store(1024 * 1024, 5, 5 * 1024 * 1024).await?;
    mock.set_reject_conditional_put(true);

    // First small put hits 501 once, caches the fallback, and succeeds on immediate retry.
    let p1 = b"small B2 blob payload 1".to_vec();
    let before1 = mock.request_count();
    let res1 = store
        .put(Box::pin(Cursor::new(p1.clone())), 1024 * 1024)
        .await?;
    let reqs1 = mock.request_count() - before1;
    assert_eq!(
        reqs1, 2,
        "first put should try conditional once then retry unconditional"
    );

    // Second small put skips conditional PutObject completely (1 HTTP request, zero 501s).
    let p2 = b"small B2 blob payload 2".to_vec();
    let before2 = mock.request_count();
    let res2 = store
        .put(Box::pin(Cursor::new(p2.clone())), 1024 * 1024)
        .await?;
    let reqs2 = mock.request_count() - before2;
    assert_eq!(
        reqs2, 1,
        "subsequent puts should skip conditional PutObject"
    );

    // Both blobs decrypt and verify cleanly (GetObject Range + If-Match still enforced).
    for (res, expected) in [(&res1, &p1), (&res2, &p2)] {
        let BlobRef::StoreV1 { blob_id, .. } = res.blob_ref else {
            anyhow::bail!("expected StoreV1");
        };
        let report = store
            .verify_blob(blob_id, Some(res.size_bytes), Some(&res.sha256_hex), false)
            .await?;
        assert!(report.full_payload_verified);
        assert_eq!(report.plaintext_len, expected.len() as u64);
    }
    Ok(())
}

#[tokio::test]
async fn s3_list_generations_separates_canonical_and_non_canonical() -> Result<()> {
    let fx = TestS3Fixture::open_default("list-gens", "myb2").await?;
    fx.mock.put_raw_object("keys/gen-2.age", b"dummy".to_vec());
    fx.mock.put_raw_object("keys/gen-07.age", b"bad".to_vec());
    fx.mock.put_raw_object("keys/gen-0.age", b"bad".to_vec());
    fx.mock
        .put_raw_object("keys/other.txt", b"ignored".to_vec());

    let client = S3Client::new(&fx.options.connection, &fx.credentials)?;
    let backend = S3KeyEnvelopeBackend::new(client, fx.options.connection);
    let listed = backend.list_generations().await?;
    assert_eq!(listed.canonical, vec![1, 2]);
    assert_eq!(
        listed.non_canonical,
        vec!["gen-0.age".to_string(), "gen-07.age".to_string()]
    );
    Ok(())
}
