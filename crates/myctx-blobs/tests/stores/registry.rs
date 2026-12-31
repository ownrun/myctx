use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;

use anyhow::Result;
use myctx_blobs::options::{RecipientPolicy, StoreOptions};
use myctx_blobs::{
    BlobStore, EncryptedStore, LocalStoreError, OpenRegistryError, OpenStoreError, StoreRegistry,
};
use myctx_test_basics::TestTempDir;
use myctx_test_stores::{TestLocalEncFixture, TestS3Fixture};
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

    let local_put = registry
        .put_to_store(
            &StoreName::try_new("local")?,
            Box::pin(Cursor::new(b"hello-local-legacy".to_vec())),
            1024,
        )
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
async fn registry_three_store_coexistence_and_mount_health() -> Result<()> {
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
    assert!(matches!(
        registry.encrypted_store(&enc_fx.store_name),
        Some(EncryptedStore::Local(_))
    ));
    assert!(matches!(
        registry.encrypted_store(&s3_fx.store_name),
        Some(EncryptedStore::S3(_))
    ));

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

#[tokio::test]
async fn stores_that_do_not_fit_together_are_not_opened() -> Result<()> {
    let base = TestTempDir::new("registry-refused")?;
    let [first, second] = ["first", "second"].map(StoreName::try_new);
    let (first, second) = (first?, second?);
    let plaintext = |folder| StoreOptions::LocalPlaintext { blob_dir: folder };

    let two = BTreeMap::from([
        (first.clone(), plaintext(base.join("first"))),
        (second.clone(), plaintext(base.join("second"))),
    ]);
    assert!(matches!(
        StoreRegistry::open(first.clone(), two).await,
        Err(OpenRegistryError::TwoPlaintextStores)
    ));

    let one = BTreeMap::from([(first.clone(), plaintext(base.join("first")))]);
    assert!(matches!(
        StoreRegistry::open(second.clone(), one).await,
        Err(OpenRegistryError::NoDefaultStore(name)) if name == second
    ));

    let encrypted =
        TestLocalEncFixture::open_new("registry-refused-enc", "enc", RecipientPolicy::PqRequired)
            .await?;
    let same_folder = BTreeMap::from([(first.clone(), plaintext(encrypted.root.clone()))]);
    let Err(OpenRegistryError::Store { name, source }) =
        StoreRegistry::open(first.clone(), same_folder).await
    else {
        anyhow::bail!("opened an encrypted store as one without encryption");
    };
    assert_eq!(name, first);
    assert!(matches!(
        *source,
        OpenStoreError::Local(LocalStoreError::EncryptedEntry { .. })
    ));

    let inside = encrypted.root.join("inside");
    fs::create_dir(&inside)?;
    let nested = || {
        BTreeMap::from([
            (first.clone(), plaintext(inside.clone())),
            (encrypted.store_name.clone(), encrypted.store_options()),
        ])
    };
    assert!(matches!(
        StoreRegistry::open(first.clone(), nested()).await,
        Err(OpenRegistryError::Overlap(_))
    ));
    assert!(matches!(
        StoreRegistry::open_encrypted_stores(nested()).await,
        Err(OpenRegistryError::Overlap(_))
    ));
    Ok(())
}

#[tokio::test]
async fn a_damaged_file_of_an_unencrypted_store_is_never_read_in_full() -> Result<()> {
    let dir = TestTempDir::uncreated("registry-damaged");
    let name = StoreName::try_new("local")?;
    let options = StoreOptions::LocalPlaintext {
        blob_dir: dir.path().to_path_buf(),
    };
    let registry = StoreRegistry::open(name.clone(), BTreeMap::from([(name, options)])).await?;
    let contents = b"original contents";
    let put = registry
        .put(Box::pin(Cursor::new(contents.to_vec())), 1024)
        .await?;
    let sha256 = put.sha256_hex.as_str();
    let path = dir
        .path()
        .join("sha256")
        .join(&sha256[..2])
        .join(&sha256[2..4])
        .join(sha256);
    let read = async |start, end| -> Result<Vec<u8>> {
        let mut stream = registry
            .open_range(&put.blob_ref, start, end, None, Some(sha256))
            .await?;
        let mut out = Vec::new();
        stream.reader.read_to_end(&mut out).await?;
        Ok(out)
    };
    assert_eq!(read(0, None).await?, contents);
    assert_eq!(read(0, Some(16)).await?, contents);

    fs::write(&path, b"0riginal contents")?;
    assert!(read(0, None).await.is_err());
    assert!(read(0, Some(16)).await.is_err());
    // A part has no checksum of its own.
    assert_eq!(read(0, Some(3)).await?, b"0rig");
    assert_eq!(read(9, None).await?, b"contents");
    Ok(())
}

#[tokio::test]
async fn a_part_of_a_file_with_another_checksum_is_refused() -> Result<()> {
    let folder =
        TestLocalEncFixture::open_new("other-hash", "folder", RecipientPolicy::PqRequired).await?;
    let s3 = TestS3Fixture::open_default("other-hash", "s3").await?;
    let stores: [&dyn BlobStore; 2] = [&folder.store, &s3.store];
    for store in stores {
        let put = store
            .put(Box::pin(Cursor::new(b"original contents")), 1024)
            .await?;
        let other = "0".repeat(64);
        for (sha256, opens) in [(put.sha256_hex.as_str(), true), (&other, false)] {
            let part = store
                .open_range(
                    &put.blob_ref,
                    0,
                    Some(3),
                    Some(put.size_bytes),
                    Some(sha256),
                )
                .await;
            assert_eq!(part.is_ok(), opens, "{}", put.blob_ref);
        }
    }
    Ok(())
}
