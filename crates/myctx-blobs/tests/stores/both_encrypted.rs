//! What both encrypted stores promise, on a disk and in S3. What only one of them promises is in its own file.

use std::collections::BTreeSet;
use std::fs;
use std::io::Cursor;

use anyhow::{Context as _, Result};
use myctx_blobs::options::{RecipientPolicy, StoreOptions};
use myctx_blobs::{
    BlobStore as _, BlobStoreGc, EncryptedStore, LocalEncryptedGcStore, S3EncryptedGcStore,
    lcb2_ciphertext_len,
};
use myctx_test_stores::{TestLocalEncFixture, TestS3Fixture};
use myctx_types::{BlobError, BlobId, BlobRef, Sha256Hex};
use rstest::rstest;
use tokio::io::AsyncReadExt as _;

use crate::assert_refused;

const CHUNK: usize = 1024 * 1024;

#[derive(Clone, Copy)]
enum Place {
    Disk,
    S3,
}

enum Fixture {
    Disk(Box<TestLocalEncFixture>),
    S3(Box<TestS3Fixture>),
}

impl Fixture {
    async fn new(place: Place) -> Result<Self> {
        Ok(match place {
            Place::Disk => {
                let policy = RecipientPolicy::PqRequired;
                let disk = TestLocalEncFixture::open_new("both-enc", "photos", policy).await?;
                Self::Disk(Box::new(disk))
            }
            // Files over 1 MiB go up in parts.
            Place::S3 => {
                let (cutoff, part) = (CHUNK as u64, 5 * CHUNK);
                let s3 =
                    TestS3Fixture::open_new("both-enc", "photos", "prod", cutoff, 5, part).await?;
                Self::S3(Box::new(s3))
            }
        })
    }

    async fn store(&self) -> Result<EncryptedStore> {
        let (name, options) = match self {
            Self::Disk(disk) => (&disk.store_name, disk.store_options()),
            Self::S3(s3) => (&s3.store_name, s3.store_options()),
        };
        let StoreOptions::Encrypted { store, identities } = options else {
            anyhow::bail!("expected an encrypted store");
        };
        Ok(EncryptedStore::open(name.clone(), store, &identities).await?)
    }

    fn cleanup(&self) -> Result<Box<dyn BlobStoreGc>> {
        Ok(match self {
            Self::Disk(disk) => Box::new(LocalEncryptedGcStore::open(
                disk.store_name.clone(),
                &disk.root,
                disk.store_id,
            )?),
            Self::S3(s3) => Box::new(S3EncryptedGcStore::open(
                s3.store_name.clone(),
                s3.options.location.clone(),
                &s3.credentials,
            )?),
        })
    }

    /// What is stored at `path`, still encrypted.
    fn read_raw(&self, path: &str) -> Result<Vec<u8>> {
        match self {
            Self::Disk(disk) => Ok(fs::read(disk.root.join(path))?),
            Self::S3(s3) => s3
                .mock
                .get_raw_object(&format!("prod/{path}"))
                .context("no such object"),
        }
    }

    fn write_raw(&self, path: &str, contents: &[u8]) -> Result<()> {
        match self {
            Self::Disk(disk) => {
                let path = disk.root.join(path);
                fs::create_dir_all(path.parent().context("folder")?)?;
                fs::write(path, contents)?;
            }
            Self::S3(s3) => {
                s3.mock
                    .put_raw_object(&format!("prod/{path}"), contents.to_vec());
            }
        }
        Ok(())
    }
}

fn id_of(blob: &BlobRef) -> Result<BlobId> {
    let BlobRef::StoreV1 { blob_id, .. } = blob else {
        anyhow::bail!("expected StoreV1");
    };
    Ok(*blob_id)
}

fn path_of(blob: &BlobRef) -> Result<String> {
    let id = id_of(blob)?;
    let (outer, inner) = id.shard_components();
    Ok(format!("blobs/{outer}/{inner}/{id}"))
}

#[rstest]
#[tokio::test]
async fn a_stored_file_can_be_read_and_verified(
    #[values(Place::Disk, Place::S3)] place: Place,
    #[values(0, 37, 2 * CHUNK + 321)] size: usize,
) -> Result<()> {
    let fixture = Fixture::new(place).await?;
    let store = fixture.store().await?;
    let contents: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    let size = size as u64;
    let put = store
        .put(Box::pin(Cursor::new(contents.clone())), 1 << 30)
        .await?;
    assert_eq!(put.size_bytes, size);
    assert_eq!(put.blob_ref.store_name(), Some(store.store_name()));
    assert_eq!(store.size(&put.blob_ref).await?, Some(size));
    let listed = fixture.cleanup()?.list_page(None, 2).await?.entries;
    assert!(
        matches!(&listed[..], [file] if file.blob_ref == put.blob_ref
            && Some(file.stored_size_bytes) == lcb2_ciphertext_len(size)),
        "{listed:?}"
    );

    let read = async |start: usize, end: Option<usize>| {
        let end = end.map(|end| end as u64);
        let mut opened = store
            .open_range(
                &put.blob_ref,
                start as u64,
                end,
                Some(size),
                &put.sha256_hex,
            )
            .await?;
        assert_eq!(opened.total_size, size);
        let mut found = Vec::new();
        opened.reader.read_to_end(&mut found).await?;
        anyhow::Ok(found)
    };
    assert!(read(0, None).await? == contents);
    if contents.len() > CHUNK {
        // Across the border of two chunks.
        let (start, end) = (CHUNK - 17, CHUNK + 31);
        assert!(read(start, Some(end)).await? == contents[start..=end]);
    } else if !contents.is_empty() {
        assert!(read(5, Some(14)).await? == contents[5..=14]);
    }

    for footer_only in [true, false] {
        let found = store
            .verify_blob(
                id_of(&put.blob_ref)?,
                Some(size),
                Some(&put.sha256_hex),
                footer_only,
            )
            .await?;
        assert_eq!(found.store_id, store.store_id());
        assert_eq!(found.gen_id.get(), 1);
        assert_eq!(found.plaintext_sha256_hex, put.sha256_hex);
    }
    Ok(())
}

#[rstest]
#[tokio::test]
async fn a_range_must_start_in_the_file_and_may_end_after_it(
    #[values(Place::Disk, Place::S3)] place: Place,
) -> Result<()> {
    let store = Fixture::new(place).await?;
    let store = store.store().await?;
    let put = store.put(Box::pin(&b"0123456789"[..]), 1024).await?;
    for (start, end, expected) in [
        (10, None, None),
        (5, Some(4), None),
        (9, None, Some("9")),
        (0, Some(99), Some("0123456789")),
    ] {
        let opened = store
            .open_range(&put.blob_ref, start, end, None, &put.sha256_hex)
            .await;
        let Some(expected) = expected else {
            assert!(
                matches!(opened, Err(BlobError::BadRequest(_))),
                "{start} to {end:?}"
            );
            continue;
        };
        let mut contents = String::new();
        opened?.reader.read_to_string(&mut contents).await?;
        assert_eq!(contents, expected);
    }
    Ok(())
}

#[rstest]
#[tokio::test]
async fn a_file_may_be_as_large_as_allowed_and_not_larger(
    #[values(Place::Disk, Place::S3)] place: Place,
) -> Result<()> {
    let fixture = Fixture::new(place).await?;
    let store = fixture.store().await?;
    let refused = store.put(Box::pin(&[7; 101][..]), 100).await;
    assert!(matches!(refused, Err(BlobError::PayloadTooLarge(_))));
    let listed = fixture.cleanup()?.list_page(None, 2).await?;
    assert!(listed.entries.is_empty());
    let put = store.put(Box::pin(&[7; 100][..]), 100).await?;
    assert_eq!(put.size_bytes, 100);
    Ok(())
}

#[rstest]
#[tokio::test]
async fn a_file_that_is_not_the_recorded_one_is_refused(
    #[values(Place::Disk, Place::S3)] place: Place,
) -> Result<()> {
    let fixture = Fixture::new(place).await?;
    let store = fixture.store().await?;
    let put = store.put(Box::pin(&[7; 50][..]), 1024).await?;
    let id = id_of(&put.blob_ref)?;
    let other_sha256 = Sha256Hex::try_new("0".repeat(64))?;
    for (size, sha256, reason) in [
        (51, &put.sha256_hex, "footer has 50, expected 51"),
        (50, &other_sha256, "does not match the expected checksum"),
    ] {
        let opened = store
            .open_range(&put.blob_ref, 0, None, Some(size), sha256)
            .await;
        assert_refused(opened, reason);
    }

    let path = path_of(&put.blob_ref)?;
    let stored = fixture.read_raw(&path)?;
    // The footer ends with its tag and then 4 bytes of magic.
    for (damaged, footer_only, reason) in [
        (0, false, "LCB2 record authentication failed"),
        (
            stored.len() - 5,
            true,
            "LCB2 EOF footer authentication failed",
        ),
        (stored.len() - 1, true, "invalid LCB2 footer magic"),
    ] {
        let mut contents = stored.clone();
        contents[damaged] ^= 0xFF;
        fixture.write_raw(&path, &contents)?;
        let verified = store
            .verify_blob(id, Some(50), Some(&put.sha256_hex), footer_only)
            .await;
        assert_refused(verified, reason);
    }
    let longer = [&stored[..], &[0x42]].concat();
    for contents in [&stored[..stored.len() - 10], &longer] {
        fixture.write_raw(&path, contents)?;
        let size = store.size(&put.blob_ref).await;
        assert_refused(size, "invalid LCB2 footer magic");
    }
    fixture.write_raw(&path, &stored)?;
    store.verify_blob(id, None, None, false).await?;
    Ok(())
}

#[rstest]
#[tokio::test]
async fn deleting_says_whether_the_file_was_there(
    #[values(Place::Disk, Place::S3)] place: Place,
) -> Result<()> {
    let store = Fixture::new(place).await?;
    let store = store.store().await?;
    let put = store.put(Box::pin(&b"scan"[..]), 1024).await?;
    assert!(store.delete(&put.blob_ref).await?);
    assert_eq!(store.size(&put.blob_ref).await?, None);
    assert!(!store.delete(&put.blob_ref).await?);
    Ok(())
}

#[rstest]
#[tokio::test]
async fn cleanup_lists_each_file_once_and_only_in_its_own_folder(
    #[values(Place::Disk, Place::S3)] place: Place,
) -> Result<()> {
    let fixture = Fixture::new(place).await?;
    let store = fixture.store().await?;
    let mut stored = BTreeSet::new();
    for contents in 0..5 {
        let put = store.put(Box::pin(Cursor::new([contents])), 1024).await?;
        stored.insert(path_of(&put.blob_ref)?);
    }
    // The right folder of this ID is `aa/bb`.
    let id = "01890000-0000-7000-8000-00000000aabb";
    BlobId::parse_canonical(id)?;
    [
        format!("aa/cc/{id}"),
        format!("cc/bb/{id}"),
        format!("xx/bb/{id}"),
        format!("aa/{id}"),
        id.to_owned(),
        format!("aa/bb/{}", id.to_uppercase()),
        format!("aa/bb/folder/{id}"),
        "aa/bb/notes.txt".to_owned(),
    ]
    .into_iter()
    .try_for_each(|path| fixture.write_raw(&format!("blobs/{path}"), b"other"))?;

    let cleanup = fixture.cleanup()?;
    let mut listed = Vec::new();
    let mut cursor = None;
    loop {
        let page = cleanup.list_page(cursor.as_deref(), 2).await?;
        listed.extend(page.entries);
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    let paths = listed
        .iter()
        .map(|file| path_of(&file.blob_ref))
        .collect::<Result<Vec<_>>>()?;
    assert!(paths.iter().eq(&stored), "{paths:?} instead of {stored:?}");

    let done = cleanup.delete_batch(&listed).await?;
    assert_eq!((done.deleted.len(), done.failed.len()), (5, 0));
    assert!(cleanup.list_page(None, 2).await?.entries.is_empty());
    // The keys are still there.
    fixture.store().await?;
    Ok(())
}
