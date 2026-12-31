use std::io::Cursor;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use http::StatusCode;
use myctx_blobs::maintenance::add_generation;
use myctx_blobs::options::{
    EncryptedStoreOptions, MaintenanceOptions, PinnedGeneration, RecipientPolicy,
};
use myctx_blobs::{
    BlobStore as _, BlobStoreGc as _, EncryptedStore, OpenStoreError, S3EncryptedBlobStore,
    S3EncryptedGcStore, lcb2_ciphertext_len,
};
use myctx_test_stores::{MockS3Server, TestS3Fixture, test_s3_credentials, test_s3_location};
use myctx_types::blob::BlobError;
use myctx_types::{BlobRef, GenerationId, StoreName};
use rstest::rstest;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const MIB: u64 = 1024 * 1024;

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

    // Single-trip fast path: exactly 1 S3 GET when expected_size <= cutoff
    mock.reset_request_count();
    let mut full = store
        .open_range(
            &put.blob_ref,
            0,
            None,
            Some(put.size_bytes),
            &put.sha256_hex,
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
            &put.sha256_hex,
        )
        .await?;
    assert_eq!(range.content_length, 10);
    let mut slice = Vec::new();
    range.reader.read_to_end(&mut slice).await?;
    assert_eq!(&slice, &payload[5..=14]);

    assert_eq!(store.size(&put.blob_ref).await?, Some(payload.len() as u64));

    // verify_blob headers-only (1 request) and full (exactly 2 requests: 1 footer + 1 payload, no redundant 2nd footer fetch)
    mock.reset_request_count();
    let hdr_rep = store
        .verify_blob(*blob_id, Some(put.size_bytes), Some(&put.sha256_hex), true)
        .await?;
    assert!(!hdr_rep.full_payload_verified);
    assert_eq!(hdr_rep.gen_id.get(), 1);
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
    let page = store.gc_store().list_page(None, 100).await?;
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].blob_ref, put.blob_ref);
    assert!(page.next_cursor.is_none());

    // delete_batch deletes blob and never touches keys/gen-1.age
    let del = store.gc_store().delete_batch(&page.entries).await?;
    assert_eq!(del.deleted, vec![put.blob_ref.clone()]);
    assert!(del.failed.is_empty());
    assert!(store.size(&put.blob_ref).await?.is_none());
    assert!(
        mock.get_raw_object(
            &store
                .options()
                .location
                .gen_key_object_key(GenerationId::FIRST)
        )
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
            &put.sha256_hex,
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
            &put.sha256_hex,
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
    let key = store.options().location.blob_object_key(*blob_id);
    mock.mutate_object_bytes(&key, false, |bytes| {
        bytes[2_000_000] ^= 0x40;
    });

    let mut tampered_stream = store
        .open_range(
            &put.blob_ref,
            0,
            None,
            Some(put.size_bytes),
            &put.sha256_hex,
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
    let mib = 1024 * 1024;
    let fx =
        TestS3Fixture::open_new("myctx-blobs", "myb2", "prod", mib, 5, 5 * 1024 * 1024).await?;
    let (mock, store) = (&fx.mock, &fx.store);

    // Stream exceeds max_bytes AFTER crossing cutoff -> multipart created and MUST be aborted cleanly
    let big = vec![0x55u8; 3 * 1024 * 1024];
    let err = store
        .put(Box::pin(Cursor::new(big)), 2 * 1024 * 1024)
        .await
        .err()
        .context("oversized upload must fail")?;
    assert!(matches!(err, BlobError::PayloadTooLarge(_)));
    assert_eq!(mock.active_multipart_uploads(), 0);
    assert!(
        store
            .gc_store()
            .list_page(None, 100)
            .await?
            .entries
            .is_empty()
    );

    // The same login no longer opens the store with other settings or a damaged key file.
    let open = async |options| {
        let name = fx.store_name.clone();
        S3EncryptedBlobStore::open(name, options, &fx.credentials, &fx.identities).await
    };
    let reopen = async || open(fx.options.clone()).await;
    reopen().await?;
    let mut no_generation = fx.options.clone();
    no_generation.encryption.generations.clear();
    assert!(matches!(
        open(no_generation).await,
        Err(OpenStoreError::Generations(_))
    ));
    let mut other_prefix = fx.options.clone();
    other_prefix.location.prefix = "other".parse()?;
    let missing = open(other_prefix)
        .await
        .err()
        .context("opened without a key")?;
    assert!(matches!(missing, OpenStoreError::ReadKey(_)));
    assert_eq!(
        missing.to_string(),
        "key s3://myctx-blobs/other/keys/gen-1.age not found"
    );
    let gen_key = store
        .options()
        .location
        .gen_key_object_key(GenerationId::FIRST);
    assert!(mock.mutate_object_bytes(&gen_key, true, |bytes| {
        if let Some(last) = bytes.last_mut() {
            *last ^= 0xFF;
        }
    }));
    assert!(matches!(
        reopen().await,
        Err(OpenStoreError::KeyFile { location, .. })
            if location == format!("s3://myctx-blobs/{gen_key}")
    ));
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
    let key = store.options().location.blob_object_key(*blob_id);

    // 1. S3 returning 200 OK on Range GET -> 500 Internal integrity error
    mock.set_ignore_range_return_200(true);
    let err_200 = store
        .open_range(
            &put.blob_ref,
            0,
            Some(1023),
            Some(put.size_bytes),
            &put.sha256_hex,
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
            &put.sha256_hex,
        )
        .await?;
    let mut partial = Vec::new();
    let damaged = full_206.reader.read_to_end(&mut partial).await;
    let damaged = anyhow::Error::from(damaged.err().context("damaged record must fail")?);
    let shown = format!("{damaged:#}");
    assert!(
        shown.contains(&blob_id.to_string()) && shown.contains("authentication failed"),
        "{shown}"
    );
    assert!((partial.len() as u64) < put.size_bytes);

    // 3. Truncated S3 object causing 416 on footer fetch -> mapped to 500 Internal (never 416!)
    mock.put_raw_object(&key, saved_bytes[..100].to_vec());
    let err_trunc = store
        .open_range(
            &put.blob_ref,
            0,
            None,
            Some(put.size_bytes),
            &put.sha256_hex,
        )
        .await
        .err()
        .context("truncated S3 object must fail")?;
    assert!(matches!(err_trunc, BlobError::Internal(_)));
    Ok(())
}

#[tokio::test]
async fn a_new_file_gets_the_active_key() -> Result<()> {
    let fx = TestS3Fixture::open_default("active-key", "myb2").await?;
    let with_first = MaintenanceOptions {
        store_name: fx.store_name.clone(),
        store: EncryptedStoreOptions::S3 {
            store: Box::new(fx.options.clone()),
            credentials: fx.credentials.clone(),
        },
    };
    let second = add_generation(&with_first, None).await?;
    let mut options = fx.options;
    options.encryption.min_next_gen = second.min_next_gen;
    options.encryption.generations.push(PinnedGeneration {
        id: second.gen_id,
        commitment: second.commitment,
    });
    let open = async |options| {
        let name = fx.store_name.clone();
        S3EncryptedBlobStore::open(name, options, &fx.credentials, &fx.identities).await
    };
    let put_and_verify = async |store: S3EncryptedBlobStore| {
        let put = store.put(Box::pin(&b"a new file"[..]), 1024).await?;
        let BlobRef::StoreV1 { blob_id, .. } = put.blob_ref else {
            anyhow::bail!("expected StoreV1");
        };
        let size = Some(put.size_bytes);
        let report = store
            .verify_blob(blob_id, size, Some(&put.sha256_hex), false)
            .await?;
        assert!(report.full_payload_verified);
        anyhow::Ok(report.gen_id)
    };
    assert_eq!(
        put_and_verify(open(options.clone()).await?).await?,
        GenerationId::FIRST
    );
    options.encryption.active_gen = second.gen_id;
    assert_eq!(
        put_and_verify(open(options.clone()).await?).await?,
        second.gen_id
    );

    options.encryption.recipient_policy = RecipientPolicy::LegacyReadOnly;
    let refused = open(options)
        .await?
        .put(Box::pin(&b"a new file"[..]), 1024)
        .await;
    assert!(matches!(refused, Err(BlobError::Forbidden(_))));
    Ok(())
}

#[tokio::test]
async fn an_error_says_why_s3_cannot_be_reached() -> Result<()> {
    // No other test can get this port, only root may use it.
    let store = S3EncryptedGcStore::open(
        StoreName::try_new("myb2")?,
        test_s3_location("http://127.0.0.1:1", "bucket", "prod")?,
        &test_s3_credentials("key", "secret"),
    )?;
    let refused = store.list_page(None, 10).await;
    let error = anyhow::Error::from(refused.err().context("nothing listens there")?);
    assert!(
        error
            .chain()
            .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
            .any(|cause| cause.kind() == std::io::ErrorKind::ConnectionRefused),
        "{error:#}"
    );
    Ok(())
}

#[tokio::test]
async fn a_store_opens_without_the_etags_of_its_keys() -> Result<()> {
    let fx = TestS3Fixture::open_default("noetag-bucket", "noetag").await?;
    fx.mock.set_omit_etags(true);
    S3EncryptedBlobStore::open(fx.store_name, fx.options, &fx.credentials, &fx.identities).await?;
    Ok(())
}

#[tokio::test]
async fn a_small_file_is_sent_again_after_a_passing_error() -> Result<()> {
    let (mock, store) = setup_s3_store(1024 * 1024, 5, 5 * 1024 * 1024).await?;
    // Some providers refuse every condition. New contents have none.
    mock.set_reject_conditional_put(true);
    mock.inject_next_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "InternalError",
        "try again",
    );
    let before = mock.request_count();
    let put = store
        .put(Box::pin(Cursor::new(b"small file".to_vec())), 1024 * 1024)
        .await?;
    assert_eq!(mock.request_count() - before, 2);

    let BlobRef::StoreV1 { blob_id, .. } = put.blob_ref else {
        anyhow::bail!("expected StoreV1");
    };
    let report = store
        .verify_blob(blob_id, Some(10), Some(&put.sha256_hex), false)
        .await?;
    assert!(report.full_payload_verified);
    Ok(())
}

#[tokio::test]
async fn warnings_name_unexpected_keys_in_s3() -> Result<()> {
    let fx = TestS3Fixture::open_default("list-gens", "myb2").await?;
    fx.mock.put_raw_object("keys/gen-2.age", b"dummy".to_vec());
    fx.mock.put_raw_object("keys/gen-07.age", b"bad".to_vec());
    fx.mock.put_raw_object("keys/gen-0.age", b"bad".to_vec());
    fx.mock
        .put_raw_object("keys/other.txt", b"ignored".to_vec());

    assert_eq!(
        EncryptedStore::S3(Arc::new(fx.store)).warnings().await?,
        [
            r#"non-canonical key filename "gen-0.age" in S3"#,
            r#"non-canonical key filename "gen-07.age" in S3"#,
            "unlisted/retired gen-2.age present in S3",
            "gen-2.age in S3 has id >= min_next_gen (2)",
        ]
    );
    Ok(())
}

#[rstest]
#[case::last_in_one_request(MIB, 1)]
#[case::first_in_parts(MIB + 1, 3)]
#[case::one_full_part(5 * MIB, 3)]
#[case::one_byte_in_the_second_part(5 * MIB + 1, 4)]
#[case::two_full_parts(10 * MIB, 4)]
#[tokio::test]
async fn files_at_the_borders_can_be_read(
    #[case] size: u64,
    #[case] requests: usize,
) -> Result<()> {
    let (mock, store) = setup_s3_store(MIB, 5, 5 * 1024 * 1024).await?;
    let contents = vec![7; usize::try_from(size)?];

    let refused = store
        .put(Box::pin(Cursor::new(contents.clone())), size - 1)
        .await;
    assert!(matches!(refused, Err(BlobError::PayloadTooLarge(_))));

    mock.reset_request_count();
    let put = store.put(Box::pin(Cursor::new(contents)), size).await?;
    assert_eq!(mock.request_count(), requests);
    assert_eq!(mock.active_multipart_uploads(), 0);
    assert_eq!(put.stored_size_bytes, lcb2_ciphertext_len(size));
    let BlobRef::StoreV1 { blob_id, .. } = put.blob_ref else {
        anyhow::bail!("expected StoreV1");
    };
    let report = store
        .verify_blob(blob_id, Some(size), Some(&put.sha256_hex), false)
        .await?;
    assert!(report.full_payload_verified);
    Ok(())
}

async fn wait_until(done: impl Fn() -> bool) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn a_cancelled_put_to_s3_leaves_no_parts() -> Result<()> {
    let (mock, store) = setup_s3_store(MIB, 5, 5 * 1024 * 1024).await?;
    let contents = vec![7; 2 * 1024 * 1024];
    let (mut sender, reader) = tokio::io::duplex(64 * 1024);
    // The store reads the second MiB only after S3 has answered with the ID of the upload.
    tokio::select! {
        _ = store.put(Box::pin(reader), 16 * MIB) => anyhow::bail!("ended without all contents"),
        sent = sender.write_all(&contents) => sent?,
    }
    assert_eq!(mock.active_multipart_uploads(), 1);
    wait_until(|| mock.active_multipart_uploads() == 0)
        .await
        .context("the upload stays open")
}

#[tokio::test]
async fn a_put_to_s3_that_is_cancelled_while_it_cleans_up_leaves_no_parts() -> Result<()> {
    let (mock, store) = setup_s3_store(MIB, 5, 5 * 1024 * 1024).await?;
    let contents = vec![7; 2 * 1024 * 1024];
    let (mut sender, reader) = tokio::io::duplex(64 * 1024);
    let part_and_first_abort_fail = async {
        // The store reads the second MiB only after it has started the upload.
        sender.write_all(&contents).await?;
        mock.inject_next_error(StatusCode::FORBIDDEN, "AccessDenied", "no part");
        mock.inject_next_error(StatusCode::SERVICE_UNAVAILABLE, "SlowDown", "no abort yet");
        mock.reset_request_count();
        sender.shutdown().await?;
        wait_until(|| mock.request_count() == 2).await
    };
    tokio::select! {
        _ = store.put(Box::pin(reader), 16 * MIB) => anyhow::bail!("ended before it was cancelled"),
        failed = part_and_first_abort_fail => failed?,
    }
    assert_eq!(mock.active_multipart_uploads(), 1);
    wait_until(|| mock.active_multipart_uploads() == 0)
        .await
        .context("the upload stays open")
}

#[tokio::test]
async fn a_refused_part_leaves_no_parts() -> Result<()> {
    let (mock, store) = setup_s3_store(MIB, 5, 5 * 1024 * 1024).await?;
    let contents = vec![7; 2 * 1024 * 1024];
    let (mut sender, reader) = tokio::io::duplex(64 * 1024);
    let send = async {
        // The store reads the second MiB only after it has started the upload.
        sender.write_all(&contents).await?;
        mock.inject_next_error(StatusCode::FORBIDDEN, "AccessDenied", "not now");
        sender.shutdown().await
    };
    let (put, sent) = tokio::join!(store.put(Box::pin(reader), 16 * MIB), send);
    sent?;
    assert_eq!(mock.active_multipart_uploads(), 0);
    let Err(BlobError::Internal(cause)) = put else {
        anyhow::bail!("expected an internal error");
    };
    let shown = format!("{cause:#}");
    assert!(shown.contains("UploadPart 1 failed"), "{shown}");
    Ok(())
}

#[tokio::test]
async fn a_large_file_with_another_length_or_without_an_etag_is_not_read() -> Result<()> {
    let (mock, store) = setup_s3_store(MIB, 5, 5 * 1024 * 1024).await?;
    let contents = vec![7; 2 * 1024 * 1024];
    let put = store.put(Box::pin(Cursor::new(contents)), 16 * MIB).await?;
    let why_refused = async || {
        let read = store
            .open_range(
                &put.blob_ref,
                0,
                None,
                Some(put.size_bytes),
                &put.sha256_hex,
            )
            .await;
        let Err(BlobError::Internal(cause)) = read else {
            anyhow::bail!("expected an internal error");
        };
        Ok(format!("{cause:#}"))
    };

    mock.set_omit_etags(true);
    let shown = why_refused().await?;
    assert!(shown.contains("missing ETag"), "{shown}");
    mock.set_omit_etags(false);

    let BlobRef::StoreV1 { blob_id, .. } = &put.blob_ref else {
        anyhow::bail!("expected StoreV1");
    };
    let key = store.options().location.blob_object_key(*blob_id);
    assert!(mock.mutate_object_bytes(&key, true, |bytes| bytes.push(0)));
    let shown = why_refused().await?;
    assert!(shown.contains("Content-Range mismatch"), "{shown}");
    Ok(())
}

#[tokio::test]
async fn deleting_says_whether_the_file_was_there() -> Result<()> {
    let (_mock, store) = setup_s3_store(MIB, 5, 5 * 1024 * 1024).await?;
    let put = store.put(Box::pin(Cursor::new(b"file")), 100).await?;
    assert!(store.delete(&put.blob_ref).await?);
    assert_eq!(store.size(&put.blob_ref).await?, None);
    assert!(!store.delete(&put.blob_ref).await?);
    Ok(())
}

#[tokio::test]
async fn cleanup_lists_only_files_in_their_own_folder() -> Result<()> {
    let (mock, store) = setup_s3_store(MIB, 5, 5 * 1024 * 1024).await?;
    let put = store.put(Box::pin(Cursor::new(b"file")), 100).await?;
    let BlobRef::StoreV1 { blob_id, .. } = &put.blob_ref else {
        anyhow::bail!("expected StoreV1");
    };
    let (outer, inner) = blob_id.shard_components();
    let others = [
        format!("prod/blobs/xx/{inner}/{blob_id}"),
        format!("prod/blobs/{outer}/xx/{blob_id}"),
        format!("prod/blobs/{outer}/{blob_id}"),
        format!("prod/blobs/{outer}/{inner}/{blob_id}/{blob_id}"),
        format!(
            "prod/blobs/{outer}/{inner}/{}",
            blob_id.to_string().to_uppercase()
        ),
        format!("prod/blobs/{outer}/{inner}/notes.txt"),
    ];
    others.iter().for_each(|key| {
        mock.put_raw_object(key, b"other".to_vec());
    });

    let cleanup = store.gc_store();
    let mut listed = Vec::new();
    let mut cursor = None;
    for _one_file in 0..=others.len() {
        let page = cleanup.list_page(cursor.as_deref(), 1).await?;
        listed.extend(page.entries.into_iter().map(|file| file.blob_ref));
        cursor = page.next_cursor;
    }
    assert_eq!(listed, [put.blob_ref]);
    assert_eq!(cursor, None);
    Ok(())
}

#[tokio::test]
async fn cleanup_asks_for_no_more_deletions_than_the_provider_takes() -> Result<()> {
    let fx = TestS3Fixture::open_default("myctx-blobs", "myb2").await?;
    for contents in [b"one", b"two"] {
        fx.store.put(Box::pin(Cursor::new(contents)), 100).await?;
    }
    let mut location = fx.options.location.clone();
    location.connection.limits.max_deletions = NonZeroUsize::MIN;
    let cleanup = S3EncryptedGcStore::open(fx.store_name.clone(), location, &fx.credentials)?;
    let listed = cleanup.list_page(None, 10).await?.entries;

    fx.mock.reset_request_count();
    let done = cleanup.delete_batch(&listed).await?;
    assert_eq!((done.deleted.len(), done.failed.len()), (2, 0));
    assert_eq!(fx.mock.request_count(), 2);
    Ok(())
}

#[tokio::test]
async fn cleanup_names_the_files_that_s3_did_not_delete() -> Result<()> {
    let (mock, store) = setup_s3_store(MIB, 5, 5 * 1024 * 1024).await?;
    for contents in [b"one", b"two"] {
        store.put(Box::pin(Cursor::new(contents)), 100).await?;
    }
    let cleanup = store.gc_store();
    let listed = cleanup.list_page(None, 10).await?.entries;
    let [gone, kept] = listed.as_slice() else {
        anyhow::bail!("expected two files");
    };
    mock.set_delete_error_keys([kept.key.clone()]);

    let done = cleanup.delete_batch(&listed).await?;
    assert_eq!(done.deleted, vec![gone.blob_ref.clone()]);
    let [(failed, why)] = done.failed.as_slice() else {
        anyhow::bail!("expected one failure");
    };
    assert_eq!(*failed, kept.blob_ref);
    assert!(why.contains("AccessDenied"), "{why}");
    assert_eq!(store.size(&kept.blob_ref).await?, Some(3));
    Ok(())
}
