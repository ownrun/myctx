//! Do files, keys and uploads that an older version saved still open?
//!
//! The folder `saved` has them as they were written before. Never make them again to repair a test: then people
//! cannot read their files.

use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use bytes::Bytes;
use futures_util::stream;
use myctx_age_keys::{AgeIdentities, ClassicalKeys};
use myctx_blobs::options::{EncryptionOptions, PinnedGeneration};
use myctx_blobs::uploads::{PartHash, SavedUpload};
use myctx_blobs::{BlobStore, LocalPlaintextBlobStore, S3EncryptedBlobStore};
use myctx_test_basics::TestTempDir;
use myctx_test_stores::{
    DEFAULT_MOCK_MIN_PART_BYTES, MockS3Server, test_encryption_options, test_s3_connection,
    test_s3_credentials, test_s3_store_options,
};
use myctx_types::{BlobId, BlobRef, GenerationCommitment, StoreId, StoreName};
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncReadExt as _;

const GENERATION_KEY: &[u8] = include_bytes!("saved/gen-7.age");
const COMMITMENT: &str = "7a28428a1835b63cfb9d8691bdfb23a6fb371f7fe84ad868a19f15335a0367ff";
const STORE_ID: &str = "01950a1b-0000-7000-8000-000000000001";

/// An encrypted file, where it is in a store, and what is in it.
struct SavedFile {
    id: &'static str,
    path: &'static str,
    encrypted: &'static [u8],
    contents: &'static [u8],
}

const FILES: [SavedFile; 2] = [
    SavedFile {
        id: "01950a1b-0000-7000-8000-00000000a1b2",
        path: "blobs/a1/b2/01950a1b-0000-7000-8000-00000000a1b2",
        encrypted: include_bytes!("saved/small.lcb2"),
        contents: b"deterministic LCB2 vector payload",
    },
    SavedFile {
        id: "01950a1b-0000-7000-8000-00000000c3d4",
        path: "blobs/c3/d4/01950a1b-0000-7000-8000-00000000c3d4",
        encrypted: include_bytes!("saved/empty.lcb2"),
        contents: b"",
    },
];

fn identities() -> Result<AgeIdentities> {
    let key = include_str!("saved/key.txt");
    Ok(AgeIdentities::parse(key, ClassicalKeys::Refused)?)
}

fn encryption() -> Result<EncryptionOptions> {
    Ok(EncryptionOptions {
        active_gen: 7,
        min_next_gen: 8,
        generations: vec![PinnedGeneration {
            id: 7,
            commitment: GenerationCommitment::try_new(COMMITMENT)?,
        }],
        ..test_encryption_options(StoreId::parse(STORE_ID)?, &[], &[])
    })
}

async fn open_s3_store(prefix: &str) -> Result<(MockS3Server, S3EncryptedBlobStore)> {
    let mock =
        MockS3Server::start_with_min_part_bytes("saved", DEFAULT_MOCK_MIN_PART_BYTES).await?;
    let folder = if prefix.is_empty() {
        String::new()
    } else {
        format!("{prefix}/")
    };
    mock.put_raw_object(&format!("{folder}keys/gen-7.age"), GENERATION_KEY.to_vec());
    FILES.iter().for_each(|file| {
        mock.put_raw_object(&format!("{folder}{}", file.path), file.encrypted.to_vec());
    });
    let connection = test_s3_connection(&mock.endpoint(), mock.bucket(), prefix)?;
    let store = S3EncryptedBlobStore::open(
        StoreName::try_new("photos")?,
        test_s3_store_options(connection, encryption()?),
        &test_s3_credentials("AKIA_TEST", "SECRET_TEST"),
        &identities()?,
    )
    .await?;
    Ok((mock, store))
}

async fn read(
    store: &dyn BlobStore,
    file: &BlobRef,
    start: u64,
    size: Option<u64>,
) -> Result<Vec<u8>> {
    let mut opened = store.open_range(file, start, None, size, None).await?;
    let mut contents = Vec::new();
    opened.reader.read_to_end(&mut contents).await?;
    Ok(contents)
}

/// Reads the files in each way that a store has: in one request, by the size in the file, and from the middle.
async fn check_files(store: &dyn BlobStore) -> Result<()> {
    for file in FILES {
        let blob_ref = BlobRef::StoreV1 {
            store: StoreName::try_new("photos")?,
            blob_id: BlobId::parse(file.id)?,
        };
        let size = file.contents.len() as u64;
        assert_eq!(read(store, &blob_ref, 0, Some(size)).await?, file.contents);
        assert_eq!(read(store, &blob_ref, 0, None).await?, file.contents);
        if size > 5 {
            let end = read(store, &blob_ref, 5, Some(size)).await?;
            assert_eq!(end, file.contents[5..]);
        }
    }
    Ok(())
}

/// Where a store must put a new encrypted file.
fn path_of(blob_ref: &BlobRef) -> Result<String> {
    let uri = blob_ref.to_uri();
    let id = uri.strip_prefix("store:photos/v1/").context("other URI")?;
    Ok(format!("blobs/{}/{}/{id}", &id[32..34], &id[34..]))
}

#[tokio::test]
async fn an_s3_store_opens_saved_files() -> Result<()> {
    for prefix in ["", "home/files"] {
        let (mock, store) = open_s3_store(prefix).await?;
        check_files(&store).await?;
        let new = store.put(Box::pin(Cursor::new(b"abc")), 1024).await?;
        let key = [prefix, &path_of(&new.blob_ref)?].join("/");
        assert!(
            mock.get_raw_object(key.trim_start_matches('/')).is_some(),
            "{key} is missing in {:?}",
            mock.list_keys()
        );
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn a_local_store_opens_saved_files() -> Result<()> {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use myctx_blobs::LocalEncryptedBlobStore;
    use myctx_blobs::options::LocalEncryptedOptions;

    let dir = TestTempDir::new("saved-store")?;
    let set_mode = |path: &Path, mode| fs::set_permissions(path, fs::Permissions::from_mode(mode));
    let save = |path: &str, contents: &[u8]| {
        fs::write(dir.join(path), contents)?;
        set_mode(&dir.join(path), 0o600)
    };
    set_mode(dir.path(), 0o700)?;
    [
        "keys",
        ".tmp",
        "blobs",
        "blobs/a1",
        "blobs/a1/b2",
        "blobs/c3",
        "blobs/c3/d4",
    ]
    .iter()
    .try_for_each(|folder| {
        fs::create_dir(dir.join(folder))?;
        set_mode(&dir.join(folder), 0o700)
    })?;
    save(".myctx-store", include_bytes!("saved/marker.json"))?;
    save("keys/gen-7.age", GENERATION_KEY)?;
    FILES
        .iter()
        .try_for_each(|file| save(file.path, file.encrypted))?;

    let options = LocalEncryptedOptions {
        blob_dir: dir.path().to_path_buf(),
        encryption: encryption()?,
        upload_cutoff_bytes: 1024 * 1024,
    };
    let name = StoreName::try_new("photos")?;
    let store = LocalEncryptedBlobStore::open(name, options, &identities()?).await?;
    check_files(&store).await?;
    let new = store.put(Box::pin(Cursor::new(b"abc")), 1024).await?;
    assert!(dir.join(path_of(&new.blob_ref)?).is_file());
    Ok(())
}

#[tokio::test]
async fn a_store_without_encryption_names_files_by_their_hash() -> Result<()> {
    let dir = TestTempDir::new("saved-plain")?;
    let store = LocalPlaintextBlobStore::open(dir.path().to_path_buf())?;
    store.put(Box::pin(Cursor::new(b"abc")), 1024).await?;
    let path = "sha256/ba/78/ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert_eq!(std::fs::read(dir.join(path))?, b"abc");
    Ok(())
}

/// The first part, 5 MiB, was stored by an older version.
#[tokio::test]
async fn a_saved_upload_goes_on() -> Result<()> {
    let (_mock, store) = open_s3_store("").await?;
    let store = Arc::new(store);
    let contents: Vec<u8> = (0..5_242_980usize)
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    let mut saved = SavedUpload {
        store_id: StoreId::parse(STORE_ID)?,
        blob_id: BlobId::parse("01950a1b-0000-7000-8000-00000000a1b2")?,
        s3_key: "blobs/a1/b2/01950a1b-0000-7000-8000-00000000a1b2".to_owned(),
        s3_upload_id: None,
        chunks_per_part: 5,
        gen_id: 7,
        gen_commitment: COMMITMENT.to_owned(),
        encrypted_dek: Some(hex::decode(
            "333333333333333333333333333333333333333333333333988655ab5a492115a0b60a86eccfdcf4\
             a9655edc6e9156aec946b458b235dd633ad1f577530935ecc4f11f6a4cc0e841",
        )?),
        total_size_bytes: 5_242_980,
        part_size_bytes: 5_242_880,
        total_parts: 2,
        sha256_checkpoint: Some(hex::decode(
            "00016e5ccbcfdb71ef6fef16c4c9824d5e083d2a448311a13b3df89f7dafc2a9350c004001000000\
             00000000000000000000000000000000000000000000000000000000000000000000000000000000\
             0000000000000000000000000000000000000000000000000000",
        )?),
        computed_sha256: None,
    };
    saved.s3_upload_id = Some(store.start_upload(&saved).await?);

    let last = contents[5_242_880..].to_vec();
    let stored = store
        .resume_upload(&saved)?
        .part(2)?
        .store(
            last,
            None::<stream::Empty<Result<Bytes, std::io::Error>>>,
            |_| async { Ok(()) },
        )
        .await?;
    let hash = hex::encode(Sha256::digest(&contents));
    assert_eq!(stored.hash, PartHash::Final(hash));
    Ok(())
}
