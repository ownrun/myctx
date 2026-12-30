use std::pin::Pin;
use std::sync::Arc;

use myctx_blobs::BlobStore;
use myctx_caller::ServiceError;
use myctx_types::{BlobPutResult, BlobRef, Sha256Hex};
use tokio::io::AsyncRead;

/// The stores for the contents of files.
///
/// Outside this crate it can only save new contents and throw them away again. To read a file, ask
/// [`find_contents`](crate::FileTransfers::find_contents), which checks who asks.
#[derive(Clone)]
pub struct FileStore(Arc<dyn BlobStore>);

/// New contents that no file has yet. Only this crate makes one, so routes and tools cannot save or delete the contents
/// of another file by naming them. There is no copy, so what is saved cannot be thrown away later.
#[derive(Debug)]
pub struct Staged(pub(crate) BlobPutResult);

impl Staged {
    pub fn blob_ref(&self) -> &BlobRef {
        &self.0.blob_ref
    }

    pub fn sha256_hex(&self) -> &Sha256Hex {
        &self.0.sha256_hex
    }

    pub fn size_bytes(&self) -> u64 {
        self.0.size_bytes
    }
}

impl FileStore {
    pub fn new(blobs: Arc<dyn BlobStore>) -> Self {
        Self(blobs)
    }

    pub(crate) fn blobs(&self) -> &Arc<dyn BlobStore> {
        &self.0
    }

    /// Save contents before the file exists. It refuses more than `max_bytes`.
    pub async fn stage(
        &self,
        reader: Pin<Box<dyn AsyncRead + Send>>,
        max_bytes: u64,
    ) -> Result<Staged, ServiceError> {
        Ok(Staged(self.0.put(reader, max_bytes).await?))
    }

    /// Delete contents that no file got. Only for an upload that never tried to save the file: after a lost answer of
    /// the database, a file can have them.
    pub async fn discard(&self, staged: Staged) {
        // Other stores name it by its contents, so it can belong to another upload.
        if let BlobRef::StoreV1 { .. } = staged.blob_ref()
            && let Err(err) = self.0.delete(staged.blob_ref()).await
        {
            tracing::warn!(error = %format!("{:#}", anyhow::Error::from(err)), "failed to delete staged blob");
        }
    }
}

#[cfg(test)]
mod tests {
    use myctx_blobs::LocalPlaintextBlobStore;
    use myctx_test_basics::TestTempDir;

    use super::*;

    /// Two uploads of the same contents share one file on the disk.
    #[tokio::test]
    async fn contents_that_others_can_have_are_not_deleted() -> anyhow::Result<()> {
        let root = TestTempDir::uncreated("discard-shared");
        let blobs = Arc::new(LocalPlaintextBlobStore::open(root.path().to_path_buf())?);
        let store = FileStore::new(blobs.clone());
        let staged = store.stage(Box::pin(&b"Boiler"[..]), 6).await?;
        let blob = staged.blob_ref().clone();
        store.discard(staged).await;
        assert!(blobs.stat(&blob).await?.is_some());
        Ok(())
    }
}
