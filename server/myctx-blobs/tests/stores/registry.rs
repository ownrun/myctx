use std::collections::BTreeMap;
use std::io::Cursor;

use anyhow::{Context as _, Result};
use myctx_blobs::{BlobStore as _, StoreOptions, StoreRegistry};
use myctx_blobs_test_support::TestS3Fixture;
use myctx_test_basics::TestTempDir;
use myctx_types::{BlobRef, StoreName};
use tokio::io::AsyncReadExt as _;

#[tokio::test]
async fn registry_routes_writes_to_default_s3_and_reads_coexisting_local_and_s3() -> Result<()> {
    let s3_fx = TestS3Fixture::open_new(
        "reg-bucket",
        "my_r2",
        "vault",
        8 * 1024 * 1024,
        5,
        5 * 1024 * 1024,
    )
    .await?;
    let local_dir = TestTempDir::uncreated("registry-local");

    let stores = BTreeMap::from([
        (
            StoreName::try_new("local")?,
            StoreOptions::LocalPlaintext {
                blob_dir: local_dir.path().to_path_buf(),
            },
        ),
        (s3_fx.store_name.clone(), s3_fx.store_options()),
    ]);
    let registry = StoreRegistry::open(s3_fx.store_name.clone(), stores).await?;
    assert_eq!(registry.default_store_name(), &s3_fx.store_name);
    assert!(registry.s3_store(&s3_fx.store_name).is_some());

    // New write via registry goes to default_store ("my_r2")
    let s3_put = registry
        .put(Box::pin(Cursor::new(b"hello-s3-registry".to_vec())), 1024)
        .await?;
    assert_eq!(s3_put.blob_ref.store_name(), Some(&s3_fx.store_name));

    // Pre-existing local blob written directly to LocalPlaintextBlobStore is readable via registry!
    let (_, local_store) = registry
        .local_store()
        .context("local store must be registered")?;
    let local_put = local_store
        .put(Box::pin(Cursor::new(b"hello-local-legacy".to_vec())), 1024)
        .await?;
    assert!(matches!(local_put.blob_ref, BlobRef::LocalSha256(_)));

    // Read BOTH back through StoreRegistry
    let mut s3_stream = registry
        .open_range(
            &s3_put.blob_ref,
            0,
            None,
            Some(s3_put.size_bytes),
            Some(&s3_put.sha256_hex),
        )
        .await?;
    let mut s3_out = Vec::new();
    s3_stream.reader.read_to_end(&mut s3_out).await?;
    assert_eq!(s3_out, b"hello-s3-registry");

    let mut local_stream = registry
        .open_range(
            &local_put.blob_ref,
            0,
            None,
            Some(local_put.size_bytes),
            None,
        )
        .await?;
    let mut local_out = Vec::new();
    local_stream.reader.read_to_end(&mut local_out).await?;
    assert_eq!(local_out, b"hello-local-legacy");

    Ok(())
}

#[tokio::test]
async fn registry_remote_only_never_opens_or_creates_local_blob_dir() -> Result<()> {
    let s3_fx = TestS3Fixture::open_default("remote-only", "myb2").await?;
    let stores = BTreeMap::from([(s3_fx.store_name.clone(), s3_fx.store_options())]);
    let registry = StoreRegistry::open(s3_fx.store_name.clone(), stores).await?;
    assert!(registry.local_store().is_none());
    assert!(registry.s3_store(&s3_fx.store_name).is_some());
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn registry_three_store_coexistence_and_mount_health() -> Result<()> {
    use myctx_blobs::RecipientPolicy;
    use myctx_blobs_test_support::TestLocalEncFixture;

    let s3_fx = TestS3Fixture::open_default("reg-3store", "my_s3").await?;
    let enc_fx =
        TestLocalEncFixture::open_new("reg3-enc", "local_enc", RecipientPolicy::PqRequired).await?;
    let local_plaintext_dir = TestTempDir::uncreated("reg3-cas");
    let local_plaintext_name = StoreName::try_new("local")?;

    let stores = BTreeMap::from([
        (
            local_plaintext_name.clone(),
            StoreOptions::LocalPlaintext {
                blob_dir: local_plaintext_dir.path().to_path_buf(),
            },
        ),
        (enc_fx.store_name.clone(), enc_fx.store_options()),
        (s3_fx.store_name.clone(), s3_fx.store_options()),
    ]);
    let registry = StoreRegistry::open(enc_fx.store_name.clone(), stores).await?;

    assert_eq!(registry.default_store_name(), &enc_fx.store_name);
    assert!(registry.uses_legacy_cas(&local_plaintext_name));
    assert!(!registry.uses_legacy_cas(&enc_fx.store_name));
    assert!(registry.is_local_encrypted(&enc_fx.store_name));
    assert!(registry.is_encrypted(&enc_fx.store_name));
    assert!(registry.is_encrypted(&s3_fx.store_name));
    assert!(registry.encrypted_store(&enc_fx.store_name).is_some());
    assert!(registry.encrypted_store(&s3_fx.store_name).is_some());

    // Default write goes to LocalEncrypted
    let enc_put = registry
        .put(Box::pin(Cursor::new(b"hello-local-enc".to_vec())), 1024)
        .await?;
    assert_eq!(enc_put.blob_ref.store_name(), Some(&enc_fx.store_name));

    // Explicit puts to LocalPlaintext and S3 also work and read back seamlessly
    let cas_put = registry
        .put_to_store(
            &local_plaintext_name,
            Box::pin(Cursor::new(b"hello-cas".to_vec())),
            1024,
        )
        .await?;
    let s3_put = registry
        .put_to_store(
            &s3_fx.store_name,
            Box::pin(Cursor::new(b"hello-s3".to_vec())),
            1024,
        )
        .await?;

    for (bref, expected) in [
        (&enc_put.blob_ref, b"hello-local-enc".as_slice()),
        (&cas_put.blob_ref, b"hello-cas".as_slice()),
        (&s3_put.blob_ref, b"hello-s3".as_slice()),
    ] {
        let mut s = registry.open_range(bref, 0, None, None, None).await?;
        let mut out = Vec::new();
        s.reader.read_to_end(&mut out).await?;
        assert_eq!(out, expected);
    }

    // Mount-aware readiness check passes for all local stores
    registry.verify_local_stores_health()?;

    Ok(())
}
