//! Copies between all kinds of stores.

use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;

use anyhow::{Context as _, Result};
use myctx_blobs::options::{RecipientPolicy, StoreOptions};
use myctx_blobs::{
    BlobRangeStream, BlobStore as _, CopyError, LocalPlaintextBlobStore, StoreRegistry, copy_file,
    read_back, save_copy,
};
use myctx_test_stores::{DEFAULT_MOCK_MIN_PART_BYTES, TestS3Fixture};
use myctx_types::{BlobError, BlobPutResult, BlobRef, Sha256Hex, StoreName};
use rstest::rstest;
use sha2::{Digest as _, Sha256};

use crate::assert_refused;

/// Copy a file to this store, and read the whole copy.
async fn copy(
    registry: &StoreRegistry,
    file: &BlobPutResult,
    to: &StoreName,
) -> Result<BlobPutResult> {
    let to = registry.store(to).context("no store")?;
    let size = Some(file.size_bytes);
    let copy = copy_file(
        registry,
        &file.blob_ref,
        to.as_ref(),
        size,
        &file.sha256_hex,
    )
    .await?;
    read_back(to.as_ref(), &copy).await?;
    Ok(copy)
}

#[rstest]
#[case::the_same(None, 4, "data", None)]
#[case::the_same_with_its_size(Some(4), 4, "data", None)]
#[case::another_size_was_recorded(Some(5), 4, "data", Some("the copy has 4 bytes instead of 5"))]
#[case::it_ends_too_early(None, 5, "data", Some("the copy has 4 bytes instead of 5"))]
#[case::it_is_too_long(None, 3, "data", Some("failed writing the copy"))]
#[case::other_contents(Some(4), 4, "date", Some("the copy has the SHA-256"))]
#[tokio::test]
async fn a_copy_with_other_contents_is_refused(
    #[case] recorded_size: Option<u64>,
    #[case] total_size: u64,
    #[case] recorded: &str,
    #[case] refused: Option<&str>,
) -> Result<()> {
    let root = myctx_test_basics::TestTempDir::uncreated("copy-refused");
    let store = LocalPlaintextBlobStore::open(root.path().to_path_buf())?;
    let contents = BlobRangeStream {
        reader: Box::pin(Cursor::new(b"data")),
        total_size,
    };
    let sha256 = Sha256Hex::try_new(hex::encode(Sha256::digest(recorded)))?;
    let saved: Result<BlobPutResult, CopyError> =
        save_copy(&store, contents, recorded_size, &sha256).await;
    match refused {
        Some(reason) => assert_refused(saved, reason),
        None => assert_eq!(saved?.sha256_hex, sha256),
    }
    Ok(())
}

async fn make_s3_store(
    store_name: &str,
    bucket: &str,
    prefix: &str,
    policy: RecipientPolicy,
) -> Result<TestS3Fixture> {
    TestS3Fixture::open_with_policy(
        bucket,
        store_name,
        prefix,
        policy,
        8 * 1024 * 1024,
        5,
        DEFAULT_MOCK_MIN_PART_BYTES,
    )
    .await
}

#[tokio::test]
async fn a_file_goes_from_the_disk_to_s3_to_another_bucket_and_back() -> Result<()> {
    let local_root = myctx_test_basics::TestTempDir::uncreated("migrate-local");
    let s3_a = make_s3_store("s3_a", "mig-bucket-a", "a", RecipientPolicy::PqRequired).await?;
    // Each file here is too large for one request, so opening it reads only the footer.
    let s3_b = TestS3Fixture::open_new(
        "mig-bucket-b",
        "s3_b",
        "b",
        16,
        5,
        DEFAULT_MOCK_MIN_PART_BYTES,
    )
    .await?;
    let policy = RecipientPolicy::LegacyReadOnly;
    let s3_ro = make_s3_store("s3_ro", "mig-bucket-ro", "ro", policy).await?;
    let local_name = StoreName::try_new("local")?;
    let name_a = s3_a.store_name.clone();
    let name_b = s3_b.store_name.clone();
    let name_ro = s3_ro.store_name.clone();

    let blob_dir = local_root.path().to_path_buf();
    let stores = BTreeMap::from([
        (
            local_name.clone(),
            StoreOptions::LocalPlaintext { blob_dir },
        ),
        (name_a.clone(), s3_a.store_options()),
        (name_b.clone(), s3_b.store_options()),
        (name_ro.clone(), s3_ro.store_options()),
    ]);
    let registry = StoreRegistry::open(local_name.clone(), stores).await?;
    let local = registry.store(&local_name).context("no local store")?;

    // Seed identical plaintext in local store
    let payload = b"%PDF-1.7 identical family tax document bytes".to_vec();
    let local_put = registry
        .put_to_store(&local_name, Box::pin(Cursor::new(payload.clone())), 4096)
        .await?;

    // 1. local -> s3_a twice: each copy has its own BlobId and its own key.
    let s3_a_row1 = copy(&registry, &local_put, &name_a).await?;
    let s3_a_row2 = copy(&registry, &local_put, &name_a).await?;
    assert_ne!(
        s3_a_row1.blob_ref, s3_a_row2.blob_ref,
        "S3 migration MUST allocate a fresh BlobId per copy"
    );
    assert_eq!(s3_a_row1.sha256_hex, local_put.sha256_hex);
    assert_eq!(s3_a_row2.sha256_hex, local_put.sha256_hex);

    let BlobRef::StoreV1 { blob_id: id1, .. } = s3_a_row1.blob_ref else {
        anyhow::bail!("expected StoreV1");
    };
    let BlobRef::StoreV1 { blob_id: id2, .. } = s3_a_row2.blob_ref else {
        anyhow::bail!("expected StoreV1");
    };
    let ct1 = s3_a
        .mock
        .get_raw_object(&s3_a.options.location.blob_object_key(id1))
        .context("row1 ciphertext missing")?;
    let ct2 = s3_a
        .mock
        .get_raw_object(&s3_a.options.location.blob_object_key(id2))
        .context("row2 ciphertext missing")?;
    assert_ne!(
        ct1, ct2,
        "each migrated S3 row MUST use a fresh per_blob_dek and fresh nonces"
    );
    // Source local blob MUST NOT be deleted during migration.
    assert!(local.size(&local_put.blob_ref).await?.is_some());

    // 2. s3_a -> s3_b (cross-S3 migration with full readback verify)
    let s3_b_put = copy(&registry, &s3_a_row1, &name_b).await?;
    assert_eq!(s3_b_put.blob_ref.store_name(), Some(&name_b));
    assert_eq!(s3_b_put.sha256_hex, local_put.sha256_hex);
    let BlobRef::StoreV1 { blob_id: id_b, .. } = s3_b_put.blob_ref else {
        anyhow::bail!("expected StoreV1");
    };
    assert!(
        s3_b.mock
            .get_raw_object(&s3_b.options.location.blob_object_key(id_b))
            .is_some()
    );
    // A copy that is damaged where only the contents are, and not the footer, is noticed.
    let key_b = s3_b.options.location.blob_object_key(id_b);
    let saved = s3_b.mock.get_raw_object(&key_b).context("no copy")?;
    let mut damaged = saved.clone();
    damaged[0] ^= 1;
    s3_b.mock.put_raw_object(&key_b, damaged);
    assert_refused(
        read_back(&registry, &s3_b_put).await,
        "record authentication failed",
    );
    s3_b.mock.put_raw_object(&key_b, saved);
    // Three requests save the copy. Two more read its footer and its contents.
    s3_b.mock.reset_request_count();
    let to = registry.store(&name_b).context("no store")?;
    let size = Some(s3_a_row1.size_bytes);
    let again = copy_file(
        &registry,
        &s3_a_row1.blob_ref,
        to.as_ref(),
        size,
        &s3_a_row1.sha256_hex,
    )
    .await?;
    assert_eq!(s3_b.mock.request_count(), 3);
    read_back(to.as_ref(), &again).await?;
    assert_eq!(s3_b.mock.request_count(), 5);
    // Source s3_a blob MUST NOT be deleted during migration.
    assert!(s3_a.store.size(&s3_a_row1.blob_ref).await?.is_some());

    // 3. s3_b -> local (remove local copy first to prove s3_b -> local restores it + verifies readback)
    assert!(local.delete(&local_put.blob_ref).await?);
    assert!(local.size(&local_put.blob_ref).await?.is_none());

    let restored_local = copy(&registry, &s3_b_put, &local_name).await?;
    assert_eq!(restored_local.blob_ref, local_put.blob_ref);
    assert_eq!(restored_local.size_bytes, payload.len() as u64);
    assert!(local.size(&local_put.blob_ref).await?.is_some());
    // A local copy opens although it is damaged. Only reading it shows that.
    let sha256 = restored_local.sha256_hex.as_str();
    let file = [&sha256[..2], &sha256[2..4], sha256]
        .iter()
        .fold(local_root.path().join("sha256"), |path, part| {
            path.join(part)
        });
    assert_eq!(fs::read(&file)?, payload);
    fs::write(&file, vec![0; payload.len()])?;
    let refused = read_back(&registry, &restored_local).await;
    assert!(refused.is_err());

    // 4. Writing to a LegacyReadOnly S3 store MUST be rejected!
    let ro_err = registry
        .put_to_store(&name_ro, Box::pin(Cursor::new(payload)), 4096)
        .await
        .err()
        .context("put_to_store on LegacyReadOnly must fail")?;
    assert!(matches!(ro_err, BlobError::Forbidden(_)));

    Ok(())
}

#[tokio::test]
async fn a_file_goes_through_every_kind_of_store_and_back() -> Result<()> {
    let local_root = myctx_test_basics::TestTempDir::uncreated("mig-all-cas");
    let s3 = make_s3_store("my_s3", "mig-all-s3", "prod", RecipientPolicy::PqRequired).await?;

    let enc_a_fx = myctx_test_stores::TestLocalEncFixture::open_new(
        "mig-all-enca",
        "local_enc_a",
        RecipientPolicy::PqRequired,
    )
    .await?;
    let enc_b_fx = myctx_test_stores::TestLocalEncFixture::open_new(
        "mig-all-encb",
        "local_enc_b",
        RecipientPolicy::PqRequired,
    )
    .await?;

    let local_name = StoreName::try_new("local")?;
    let enc_a_name = enc_a_fx.store_name.clone();
    let enc_b_name = enc_b_fx.store_name.clone();
    let s3_name = s3.store_name.clone();

    let blob_dir = local_root.path().to_path_buf();
    let stores = BTreeMap::from([
        (
            local_name.clone(),
            StoreOptions::LocalPlaintext { blob_dir },
        ),
        (enc_a_name.clone(), enc_a_fx.store_options()),
        (enc_b_name.clone(), enc_b_fx.store_options()),
        (s3_name.clone(), s3.store_options()),
    ]);
    let registry = StoreRegistry::open(enc_a_name.clone(), stores).await?;
    let local = registry.store(&local_name).context("no local store")?;

    let payload = b"%PDF-1.7 full 3x3 migration matrix verification payload!".to_vec();
    let cas_put = registry
        .put_to_store(&local_name, Box::pin(Cursor::new(payload.clone())), 4096)
        .await?;

    // 1. local_plaintext -> local_enc_a TWICE (distinct BlobIds)
    let enc_a_1 = copy(&registry, &cas_put, &enc_a_name).await?;
    let enc_a_2 = copy(&registry, &cas_put, &enc_a_name).await?;
    assert_ne!(enc_a_1.blob_ref, enc_a_2.blob_ref);
    assert_eq!(enc_a_1.sha256_hex, cas_put.sha256_hex);

    // 2. local_enc_a -> local_enc_b
    let enc_b_put = copy(&registry, &enc_a_1, &enc_b_name).await?;
    assert_eq!(enc_b_put.blob_ref.store_name(), Some(&enc_b_name));

    // 3. local_enc_b -> s3
    let s3_put = copy(&registry, &enc_b_put, &s3_name).await?;
    assert_eq!(s3_put.blob_ref.store_name(), Some(&s3_name));

    // 4. s3 -> local_enc_a
    let back_enc = copy(&registry, &s3_put, &enc_a_name).await?;
    assert_eq!(back_enc.blob_ref.store_name(), Some(&enc_a_name));
    assert_ne!(back_enc.blob_ref, enc_a_1.blob_ref);

    // 5. local_enc_a -> local_plaintext (clean rollback)
    assert!(local.delete(&cas_put.blob_ref).await?);
    let back_cas = copy(&registry, &back_enc, &local_name).await?;
    assert_eq!(back_cas.blob_ref, cas_put.blob_ref);

    // 6. Reverse migration local_enc_a -> local_plaintext repairs a damaged existing file.
    let cas_file_path = local_root
        .join("sha256")
        .join(&cas_put.sha256_hex[0..2])
        .join(&cas_put.sha256_hex[2..4])
        .join(cas_put.sha256_hex.as_str());
    let mut damaged = payload.clone();
    damaged[0] ^= 0xFF;
    fs::write(&cas_file_path, &damaged)?;

    copy(&registry, &back_enc, &local_name).await?;
    assert_eq!(fs::read(&cas_file_path)?, payload);

    Ok(())
}
