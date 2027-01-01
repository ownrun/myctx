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
    /// What the database notes about it.
    pub fn stored(&self) -> &BlobPutResult {
        &self.0
    }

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
        let blob = staged.blob_ref();
        if !matches!(blob, BlobRef::StoreV1 { .. }) {
            return;
        }
        match self.0.delete(blob).await {
            Ok(true) => {}
            // It was stored a moment ago, so somebody else deleted it or the store lost it.
            Ok(false) => {
                tracing::warn!(%blob, size_bytes = staged.size_bytes(), "a new file was missing before the server deleted it");
            }
            Err(err) => {
                tracing::warn!(%blob, error = %format!("{:#}", anyhow::Error::from(err)), "failed to delete staged blob");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use myctx_blobs::LocalPlaintextBlobStore;
    use myctx_blobs::options::RecipientPolicy;
    use myctx_test_basics::TestTempDir;
    use myctx_test_stores::TestLocalEncFixture;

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
        assert!(blobs.size(&blob).await?.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn a_new_file_that_is_missing_is_logged() -> anyhow::Result<()> {
        // With a single subscriber, a parallel test that logs first can disable the log line.
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
        let files =
            TestLocalEncFixture::open_new("discard-missing", "photos", RecipientPolicy::PqRequired)
                .await?;
        let blobs = Arc::new(files.store.clone());
        let store = FileStore::new(blobs.clone());
        for missing in [false, true] {
            let staged = store.stage(Box::pin(&b"Boiler"[..]), 6).await?;
            let uri = staged.blob_ref().to_uri();
            if missing {
                assert!(blobs.delete(staged.blob_ref()).await?);
            }
            let (mut logs, writer) = std::io::pipe()?;
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(Arc::new(writer))
                .finish();
            let logging = tracing::subscriber::set_default(subscriber);
            store.discard(staged).await;
            drop(logging);
            let mut logged = String::new();
            logs.read_to_string(&mut logged)?;
            let named = logged.contains("a new file was missing") && logged.contains(&uri);
            assert_eq!(named, missing, "{logged}");
        }
        Ok(())
    }
}
