//! Do files, keys and uploads that an older version saved still open?
//!
//! The folders `saved` here and in `myctx-file-encryption` have them as they were written before. Never make them again to repair a test: then people
//! cannot read their files.

use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use futures_util::stream;
use hkdf::Hkdf;
use myctx_age_keys::{AgeIdentities, ClassicalKeys};
use myctx_blobs::multipart_uploads::{
    CompletedPart, FinishUploadOutcome, MultipartUploadStore, RunningHash, SavedUpload,
};
use myctx_blobs::options::{EncryptionOptions, PinnedGeneration};
use myctx_blobs::{BlobStore, LocalPlaintextBlobStore, S3EncryptedBlobStore};
use myctx_test_basics::TestTempDir;
use myctx_test_stores::{
    DEFAULT_MOCK_MIN_PART_BYTES, MockS3Server, test_encryption_options, test_s3_credentials,
    test_s3_location, test_s3_store_options,
};
use myctx_types::{
    BlobId, BlobRef, GenerationCommitment, GenerationId, Sha256Hex, StoreId, StoreName,
};
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncReadExt as _;

const COMMITMENT: &str = "abeee73af2e9a29be16b897758443d5409e664424bd9eed8b46280c7da5cca93";
const STORE_ID: &str = "01950a1b-0000-7000-8000-000000000001";
const CHUNK: usize = 1024 * 1024;

/// An encrypted file, where it is in a store, and what is in it.
struct SavedFile {
    id: &'static str,
    path: &'static str,
    encrypted: Vec<u8>,
    contents: Vec<u8>,
}

fn saved_files() -> Result<[SavedFile; 3]> {
    let small = SavedFile {
        id: "01950a1b-0000-7000-8000-00000000a1b2",
        path: "blobs/a1/b2/01950a1b-0000-7000-8000-00000000a1b2",
        encrypted: include_bytes!("../../../myctx-file-encryption/tests/saved/small.lcb2").to_vec(),
        contents: b"deterministic LCB2 vector payload".to_vec(),
    };
    let empty = SavedFile {
        id: "01950a1b-0000-7000-8000-00000000010a",
        path: "blobs/01/0a/01950a1b-0000-7000-8000-00000000010a",
        encrypted: include_bytes!("../../../myctx-file-encryption/tests/saved/empty.lcb2").to_vec(),
        contents: Vec::new(),
    };
    let id = "01950a1b-0000-7000-8000-00000000f7e8";
    let contents: Vec<u8> = (0..CHUNK + 17).map(|i| (i % 251) as u8).collect();
    let mut encrypted = encrypt_chunks(id, &contents, true)?;
    encrypted.extend(include_bytes!("saved/two-blocks.footer"));
    assert_eq!(
        hex::encode(Sha256::digest(&encrypted)),
        "37dcbd33ba52c00fef77a33d85eb979addc58da0e09df1160f6bdf7c973ccf27"
    );
    let two_chunks = SavedFile {
        id,
        path: "blobs/f7/e8/01950a1b-0000-7000-8000-00000000f7e8",
        encrypted,
        contents,
    };
    Ok([small, empty, two_chunks])
}

fn fixed<const N: usize>(first: usize, step: usize) -> [u8; N] {
    std::array::from_fn(|i| (first + i * step) as u8)
}

/// Encrypts without the code of the crate, so that no large file has to be saved here. The callers compare the
/// result with the hash of what the crate wrote.
fn encrypt_chunks(id: &str, contents: &[u8], has_last: bool) -> Result<Vec<u8>> {
    let blob_id = BlobId::parse(id)?;
    let file_key: [u8; 32] = fixed(0xE1, 251);
    let mut stream_key = [0; 32];
    Hkdf::<Sha256>::new(Some(blob_id.as_bytes()), &file_key)
        .expand(b"myctx-lcb2-stream-v1", &mut stream_key)?;
    let cipher = XChaCha20Poly1305::new(&stream_key.into());
    let count = contents.len().div_ceil(CHUNK);
    contents
        .chunks(CHUNK)
        .enumerate()
        .try_fold(Vec::new(), |mut file, (index, chunk)| {
            let aad = [
                b"LCB2",
                StoreId::parse(STORE_ID)?.as_bytes().as_slice(),
                &7u32.to_be_bytes(),
                blob_id.as_bytes(),
                &u32::try_from(index)?.to_be_bytes(),
                &[u8::from(has_last && index + 1 == count)],
            ]
            .concat();
            let nonce: [u8; 24] = fixed(0x51 + index, 7);
            let payload = Payload {
                msg: chunk,
                aad: &aad,
            };
            file.extend(nonce);
            file.extend(cipher.encrypt(&nonce.into(), payload)?);
            Ok(file)
        })
}

/// The file `gen-7.age`, saved as text.
fn generation_key() -> Result<Vec<u8>> {
    let text = include_str!("saved/gen-7.age.base64");
    Ok(BASE64_STANDARD.decode(text.trim())?)
}

fn identities() -> Result<AgeIdentities> {
    let key = include_str!("saved/key.txt");
    Ok(AgeIdentities::parse(&key.into(), ClassicalKeys::Refused)?)
}

fn encryption() -> Result<EncryptionOptions> {
    Ok(EncryptionOptions {
        active_gen: GenerationId::try_from(7)?,
        min_next_gen: 8,
        generations: vec![PinnedGeneration {
            id: GenerationId::try_from(7)?,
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
    mock.put_raw_object(&format!("{folder}keys/gen-7.age"), generation_key()?);
    saved_files()?.into_iter().for_each(|file| {
        mock.put_raw_object(&format!("{folder}{}", file.path), file.encrypted);
    });
    let location = test_s3_location(&mock.endpoint(), mock.bucket(), prefix)?;
    let store = S3EncryptedBlobStore::open(
        StoreName::try_new("photos")?,
        test_s3_store_options(location, encryption()?),
        &test_s3_credentials("AKIA_TEST", "SECRET_TEST"),
        &identities()?,
    )
    .await?;
    Ok((mock, store))
}

async fn read(
    store: &dyn BlobStore,
    file: &BlobRef,
    start: usize,
    end: Option<usize>,
    size: Option<usize>,
    contents: &[u8],
) -> Result<Vec<u8>> {
    let end = end.map(|end| end as u64);
    let size = size.map(|size| size as u64);
    let sha256 = Sha256Hex::try_new(hex::encode(Sha256::digest(contents)))?;
    let mut opened = store
        .open_range(file, start as u64, end, size, &sha256)
        .await?;
    let mut read = Vec::new();
    opened.reader.read_to_end(&mut read).await?;
    Ok(read)
}

/// Reads a file in each way that a store has: in one request, by the size in the file, and in parts. The parts are
/// from the first chunk, across the border and from the second chunk, if the file is so long.
async fn check_file(store: &dyn BlobStore, id: &str, contents: &[u8]) -> Result<()> {
    let file = BlobRef::StoreV1 {
        store: StoreName::try_new("photos")?,
        blob_id: BlobId::parse(id)?,
    };
    let size = contents.len();
    assert!(read(store, &file, 0, None, Some(size), contents).await? == contents);
    assert!(read(store, &file, 0, None, None, contents).await? == contents);
    let starts = [5, CHUNK - 3, CHUNK + 5];
    for start in starts.into_iter().filter(|start| start + 7 < size) {
        let to_the_end = read(store, &file, start, None, Some(size), contents).await?;
        assert!(to_the_end == contents[start..], "from {start} of {id}");
        let end = start + 7;
        let part = read(store, &file, start, Some(end), Some(size), contents).await?;
        assert_eq!(part, contents[start..=end], "from {start} of {id}");
    }
    Ok(())
}

async fn check_files(store: &dyn BlobStore) -> Result<()> {
    for file in saved_files()? {
        check_file(store, file.id, &file.contents).await?;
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

#[tokio::test]
async fn a_local_store_opens_saved_files() -> Result<()> {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use myctx_blobs::LocalEncryptedBlobStore;
    use myctx_blobs::maintenance::local_store_backup_paths;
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
        "blobs/01",
        "blobs/01/0a",
        "blobs/f7",
        "blobs/f7/e8",
    ]
    .iter()
    .try_for_each(|folder| {
        fs::create_dir(dir.join(folder))?;
        set_mode(&dir.join(folder), 0o700)
    })?;
    save(".myctx-store", include_bytes!("saved/marker.json"))?;
    save("keys/gen-7.age", &generation_key()?)?;
    saved_files()?
        .iter()
        .try_for_each(|file| save(file.path, &file.encrypted))?;

    let options = LocalEncryptedOptions {
        blob_dir: dir.path().to_path_buf(),
        encryption: encryption()?,
        max_bytes_in_memory: 1024 * 1024,
    };
    let name = StoreName::try_new("photos")?;
    assert_eq!(
        local_store_backup_paths(&name, dir.path(), Some(&options.encryption))?,
        [".myctx-store", "keys", "blobs"].map(|path| dir.join(path))
    );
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
    let new = store.put(Box::pin(Cursor::new(b"abc")), 1024).await?;
    let hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert_eq!(new.blob_ref.to_uri(), format!("blob:sha256/{hash}"));
    assert_eq!(
        std::fs::read(dir.join(format!("sha256/ba/78/{hash}")))?,
        b"abc"
    );

    // SHA-256 of "saved before".
    let uri = "blob:sha256/aa11908bdc5a1f6b9994e5dd0d768b49773822fcccb2de5d0c11cd5b65fdf4b2";
    std::fs::create_dir_all(dir.join("sha256/aa/11"))?;
    std::fs::write(
        dir.join("sha256/aa/11/aa11908bdc5a1f6b9994e5dd0d768b49773822fcccb2de5d0c11cd5b65fdf4b2"),
        b"saved before",
    )?;
    let old = BlobRef::parse(uri).context("other URI")?;
    assert_eq!(
        read(&store, &old, 0, None, None, b"saved before").await?,
        b"saved before"
    );
    Ok(())
}

/// An older version stored the first part of 5 MiB. Its hash state and its key are saved, and this version stores the
/// rest.
#[tokio::test]
async fn a_saved_upload_becomes_a_readable_file() -> Result<()> {
    let (mock, store) = open_s3_store("").await?;
    let store = Arc::new(store);
    let uploads = MultipartUploadStore::new(Arc::clone(&store));
    let id = "01950a1b-0000-7000-8000-00000000c5d6";
    let contents: Vec<u8> = (0..5 * CHUNK + 100)
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    let mut saved = SavedUpload {
        store_id: StoreId::parse(STORE_ID)?,
        blob_id: BlobId::parse(id)?,
        s3_key: format!("blobs/c5/d6/{id}"),
        s3_upload_id: None,
        chunks_per_part: 5,
        gen_id: GenerationId::try_from(7)?,
        gen_commitment: GenerationCommitment::try_new(COMMITMENT)?,
        encrypted_dek: Some(hex::decode(
            "51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2bb6cc4b65d730e5364a2f1edb6bf9953\
             70ad86a9998b3c833f598ffce9bcd804757aa78bb651c559bc4b91c09698b9c3",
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
    let upload_id = uploads.start_upload(&saved).await?;
    saved.s3_upload_id = Some(upload_id.clone());

    let (first, last) = contents.split_at(5 * CHUNK);
    let first = encrypt_chunks(id, first, false)?;
    assert_eq!(
        hex::encode(Sha256::digest(&first)),
        "aa13fb6cd73c20b8632656e77ee420a8803cc8f6782ac8a89c690c1d222d8d9b"
    );
    let first = CompletedPart {
        part_number: 1,
        etag: mock
            .put_raw_part(&upload_id, 1, first)
            .context("no such upload")?
            .parse()?,
    };

    let upload = uploads.resume_upload(&saved)?;
    let last = upload
        .part(2)?
        .store(
            last.to_vec(),
            None::<stream::Empty<Result<Bytes, std::io::Error>>>,
            |_| async { Ok(()) },
        )
        .await?;
    let hash = Sha256Hex::try_new(hex::encode(Sha256::digest(&contents)))?;
    assert_eq!(last.hash, RunningHash::Final(hash));
    let finished = upload.finish(&[first, last.completed]).await;
    assert!(matches!(finished, FinishUploadOutcome::Stored { .. }));
    check_file(store.as_ref(), id, &contents).await
}
