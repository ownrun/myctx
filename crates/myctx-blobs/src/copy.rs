//! Copies a file into another store, or into the same one with another key. Nothing here deletes the original.

use myctx_types::Sha256Hex;
use myctx_types::blob::{BlobError, BlobPutResult, BlobRef};

use crate::blob_store::{BlobRangeStream, BlobStore};

#[derive(Debug, thiserror::Error)]
pub enum CopyError {
    #[error("failed opening the original")]
    Open(#[source] BlobError),
    #[error("failed writing the copy")]
    Write(#[source] BlobError),
    #[error("the copy has {copied} bytes instead of {expected}")]
    Size { copied: u64, expected: u64 },
    #[error("the copy has the SHA-256 {copied} instead of {expected}")]
    Checksum {
        copied: Sha256Hex,
        expected: Sha256Hex,
    },
    #[error("cannot read back the new copy {copy}")]
    ReadBack {
        copy: BlobRef,
        #[source]
        source: BlobError,
    },
}

/// Copy a file whose SHA-256 was recorded, and its size if it is known.
pub async fn copy_file(
    from: &dyn BlobStore,
    file: &BlobRef,
    to: &dyn BlobStore,
    expected_size: Option<u64>,
    expected_sha256: &Sha256Hex,
) -> Result<BlobPutResult, CopyError> {
    let contents = from
        .open_range(file, 0, None, expected_size, expected_sha256)
        .await
        .map_err(CopyError::Open)?;
    save_copy(to, contents, expected_size, expected_sha256).await
}

/// Like [`copy_file`], for contents that are in no store. If they are not the expected ones, what was written stays
/// until garbage collection.
pub async fn save_copy(
    to: &dyn BlobStore,
    contents: BlobRangeStream,
    expected_size: Option<u64>,
    expected_sha256: &Sha256Hex,
) -> Result<BlobPutResult, CopyError> {
    let size = contents.total_size;
    let copy = to
        .put(contents.reader, size)
        .await
        .map_err(CopyError::Write)?;
    if let Some(expected) = [Some(size), expected_size]
        .into_iter()
        .flatten()
        .find(|expected| *expected != copy.size_bytes)
    {
        return Err(CopyError::Size {
            copied: copy.size_bytes,
            expected,
        });
    }
    if copy.sha256_hex != *expected_sha256 {
        return Err(CopyError::Checksum {
            copied: copy.sha256_hex,
            expected: expected_sha256.clone(),
        });
    }
    Ok(copy)
}

/// Read the whole copy, which checks its size and SHA-256.
pub async fn read_back(store: &dyn BlobStore, copy: &BlobPutResult) -> Result<(), CopyError> {
    let read = async {
        let mut contents = store
            .open_range(
                &copy.blob_ref,
                0,
                None,
                Some(copy.size_bytes),
                &copy.sha256_hex,
            )
            .await?;
        tokio::io::copy(&mut contents.reader, &mut tokio::io::sink()).await?;
        Ok(())
    };
    read.await.map_err(|source| CopyError::ReadBack {
        copy: copy.blob_ref.clone(),
        source,
    })
}
