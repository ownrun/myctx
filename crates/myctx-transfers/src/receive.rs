//! A file that comes in one request: what it may be, how large, and how its bytes get into the store.

use std::pin::pin;

use bytes::Bytes;
use futures_util::{Stream, StreamExt as _};
use myctx_database::records::files::contents::{NewContents, UploadedFileResult};
use myctx_database::records::files::place::UploadPlace;
use myctx_database::records::quotas::{QuotaResource, UploadBudget, upload_budget};
use myctx_database::{Caller, ServiceError};
use myctx_types::{BlobError, RecordText, UploadFilename, format_bytes};
use tokio::sync::mpsc;
use tokio_util::io::StreamReader;

use crate::file_type::enforce_upload_mime_policy;
use crate::upload::publish_staged;
use crate::{FileTransfers, Staged, TransferError, TransferSlot};

/// As many as the longest signature of a file type has.
const SIGNATURE_BYTES: usize = 12;

/// The name in a form is checked after the first bytes. A raw upload checks it before reserving the link.
pub enum UploadName<'a> {
    Path(&'a str),
    Checked(UploadFilename),
}

/// Which files an upload takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowedTypes {
    Any,
    /// Pictures and PDF, if their first bytes say the same.
    OnlyKnown,
}

/// Permission to receive one file, with a slot.
pub struct IncomingFile<'a> {
    transfers: &'a FileTransfers,
    budget: UploadBudget,
    slot: TransferSlot,
}

/// A file in the store that nobody can see yet. Give it to [`FileTransfers::publish`],
/// [`ReservedUpload::publish`](crate::ReservedUpload::publish) or [`FileTransfers::discard`]. It keeps its slot until then.
pub struct ReceivedFile {
    filename: String,
    mime_type: String,
    staged: Staged,
    slot: TransferSlot,
}

impl ReceivedFile {
    /// Both publish paths keep the slot until their database call returns.
    pub(super) fn into_upload(
        self,
        place: UploadPlace,
        description: RecordText,
    ) -> (NewContents, Staged, TransferSlot) {
        let new = NewContents {
            place,
            filename: self.filename,
            description,
            mime_type: self.mime_type,
        };
        (new, self.staged, self.slot)
    }

    pub fn filename(&self) -> &str {
        &self.filename
    }

    pub fn mime_type(&self) -> &str {
        &self.mime_type
    }

    pub fn staged(&self) -> &Staged {
        &self.staged
    }
}

impl FileTransfers {
    /// Ask for the quota and wait for a slot, before any byte is read.
    pub async fn begin_upload(
        &self,
        caller: &Caller,
        place: &UploadPlace,
    ) -> Result<IncomingFile<'_>, TransferError> {
        let budget = upload_budget(&self.database, caller, place.into()).await?;
        self.begin_upload_within(budget).await
    }

    async fn begin_upload_within(
        &self,
        budget: UploadBudget,
    ) -> Result<IncomingFile<'_>, TransferError> {
        Ok(IncomingFile {
            transfers: self,
            budget,
            slot: self.acquire().await?,
        })
    }

    /// Save a received file where it belongs.
    ///
    /// An error does not delete the contents: if the answer of PostgreSQL to the commit got lost, a file has them. The
    /// garbage collection knows which contents no file has.
    pub async fn publish(
        &self,
        caller: &Caller,
        place: UploadPlace,
        description: RecordText,
        file: ReceivedFile,
    ) -> Result<UploadedFileResult, ServiceError> {
        let (new, staged, _slot) = file.into_upload(place, description);
        publish_staged(self, caller, new, staged).await
    }

    /// Throw a received file away, because the rest of its request is wrong. Not after an error of `publish`.
    pub async fn discard(&self, file: ReceivedFile) {
        self.store.discard(file.staged).await;
    }
}

impl IncomingFile<'_> {
    /// Read and store the file. It stops at the limit, at the first error of `bytes`, and when the store fails.
    pub async fn receive(
        self,
        name: UploadName<'_>,
        declared_type: Option<&str>,
        allowed: AllowedTypes,
        bytes: impl Stream<Item = Result<Bytes, TransferError>> + Send,
    ) -> Result<ReceivedFile, TransferError> {
        let maximum = self.transfers.options.max_blob_bytes;
        let limit = self.budget.file_limit(maximum);
        let received = async {
            let mut bytes = pin!(bytes.fuse());
            let start = read_start(&mut bytes, limit).await?;
            if start.is_empty() {
                return Err(TransferError::Invalid("Uploaded file is empty.".into()));
            }
            let strict = allowed == AllowedTypes::OnlyKnown;
            let name = match name {
                UploadName::Path(path) => UploadFilename::try_from_path(path)?,
                UploadName::Checked(name) => name,
            };
            let (filename, mime_type) =
                enforce_upload_mime_policy(name.as_str(), declared_type, &start, strict)?;
            let start = futures_util::stream::iter([Ok(Bytes::from(start))]);
            let staged = self.store(start.chain(bytes), limit).await?;
            Ok((filename.into_inner(), mime_type, staged))
        };
        let (filename, mime_type, staged) = received
            .await
            .map_err(|err| quota_or_maximum(err, limit, maximum))?;
        Ok(ReceivedFile {
            filename,
            mime_type,
            staged,
            slot: self.slot,
        })
    }

    /// The store wants a reader that owns its bytes, so they go through a channel.
    async fn store(
        &self,
        bytes: impl Stream<Item = Result<Bytes, TransferError>> + Send,
        limit: u64,
    ) -> Result<Staged, TransferError> {
        let (sender, mut receiver) = mpsc::channel::<std::io::Result<Bytes>>(4);
        let reader = StreamReader::new(futures_util::stream::poll_fn(move |cx| {
            receiver.poll_recv(cx)
        }));
        let storing = self.transfers.store.stage(Box::pin(reader), limit);
        let reading = async move {
            let mut bytes = pin!(bytes);
            let mut size: u64 = 0;
            loop {
                let chunk = tokio::select! {
                    biased;
                    // The store failed, so nobody has to send the rest.
                    () = sender.closed() => break,
                    chunk = bytes.next() => chunk,
                };
                let chunk = match chunk {
                    None => break,
                    Some(chunk) => chunk.and_then(|chunk| {
                        size = size.saturating_add(chunk.len() as u64);
                        if size > limit {
                            return Err(too_large(limit));
                        }
                        Ok(chunk)
                    }),
                };
                match chunk {
                    Ok(chunk) if chunk.is_empty() => {}
                    Ok(chunk) => {
                        if sender.send(Ok(chunk)).await.is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        // Without it, the store would take what came so far for the whole file.
                        let stop = std::io::Error::other(err.to_string());
                        if sender.send(Err(stop)).await.is_err() {
                            tracing::debug!("the store stopped before the upload did");
                        }
                        return Err(err);
                    }
                }
            }
            Ok(())
        };
        let (read, stored) = tokio::join!(reading, storing);
        read?;
        Ok(stored?)
    }
}

fn too_large(limit: u64) -> TransferError {
    TransferError::TooLarge(format!(
        "File exceeds maximum allowed size of {}.",
        format_bytes(limit)
    ))
}

/// A file that is too large, also if the store says so, is over the quota if that allows less than the server.
fn quota_or_maximum(err: TransferError, limit: u64, maximum: u64) -> TransferError {
    match err {
        TransferError::TooLarge(_) | TransferError::Store(BlobError::PayloadTooLarge(_))
            if limit < maximum =>
        {
            ServiceError::quota_exceeded(QuotaResource::FileBytes).into()
        }
        err => err,
    }
}

/// Enough bytes to know the type, or the whole file if it is shorter.
async fn read_start(
    bytes: &mut (impl Stream<Item = Result<Bytes, TransferError>> + Unpin),
    limit: u64,
) -> Result<Vec<u8>, TransferError> {
    let mut start = Vec::new();
    while start.len() < SIGNATURE_BYTES
        && let Some(chunk) = bytes.next().await
    {
        let chunk = chunk?;
        if (start.len() as u64).saturating_add(chunk.len() as u64) > limit {
            return Err(too_large(limit));
        }
        start.extend_from_slice(&chunk);
    }
    Ok(start)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use futures_util::stream;
    use myctx_blobs::{BlobStoreGc as _, LocalPlaintextBlobStore};
    use myctx_database::Database;
    use myctx_sealing::Keys;
    use myctx_test_basics::TestTempDir;

    use super::*;
    use crate::FileStore;
    use crate::options::FileOptions;
    use crate::test_support::{lazy_pools, test_options};

    const PDF: &[u8] = b"%PDF-1.7\nraw put stream payload";

    struct Fixture {
        transfers: FileTransfers,
        blobs: Arc<LocalPlaintextBlobStore>,
        _root: TestTempDir,
    }

    impl Fixture {
        fn new(max_blob_bytes: u64) -> anyhow::Result<Self> {
            let root = TestTempDir::uncreated("receive");
            let blobs = Arc::new(LocalPlaintextBlobStore::open(root.path().to_path_buf())?);
            let options = FileOptions {
                max_blob_bytes,
                ..test_options()
            };
            let pools = lazy_pools()?;
            Ok(Self {
                transfers: FileTransfers::new(
                    Arc::new(options),
                    Database::new(pools.clone(), Keys::default(), 3),
                    pools,
                    Keys::default(),
                    FileStore::new(blobs.clone()),
                ),
                blobs,
                _root: root,
            })
        }

        async fn receive(
            &self,
            budget: UploadBudget,
            name: &str,
            declared_type: Option<&str>,
            allowed: AllowedTypes,
            chunks: Vec<Result<&[u8], TransferError>>,
        ) -> Result<ReceivedFile, TransferError> {
            let chunks: Vec<_> = chunks
                .into_iter()
                .map(|chunk| chunk.map(Bytes::copy_from_slice))
                .collect();
            let incoming = self.transfers.begin_upload_within(budget).await?;
            incoming
                .receive(
                    UploadName::Path(name),
                    declared_type,
                    allowed,
                    stream::iter(chunks),
                )
                .await
        }

        async fn stored(&self) -> anyhow::Result<usize> {
            Ok(self.blobs.list_page(None, 10).await?.entries.len())
        }
    }

    /// Each ends the upload, leaves nothing behind and frees the slot, of which there is only one.
    #[tokio::test]
    async fn each_reason_to_stop_has_its_own_error() -> anyhow::Result<()> {
        let files = Fixture::new(1024)?;
        let free = UploadBudget::default();
        let little = UploadBudget::with_limits(Some(512), None);
        let receive =
            |budget, chunks| files.receive(budget, "notes.txt", None, AllowedTypes::Any, chunks);
        let half = &[b'a'; 512][..];

        let err = receive(free, vec![]).await.err();
        assert!(matches!(err, Some(TransferError::Invalid(text)) if text.contains("empty")));
        // Too large in the first chunk, or only later.
        for chunks in [
            vec![Ok(&[b'a'; 1025][..])],
            vec![Ok(half), Ok(half), Ok(b"a")],
        ] {
            let err = receive(free, chunks).await.err();
            assert!(matches!(err, Some(TransferError::TooLarge(text)) if text.contains("1.0 KB")));
        }
        for chunks in [vec![Ok(&[b'a'; 513][..])], vec![Ok(half), Ok(b"a")]] {
            let err = receive(little, chunks).await.err();
            assert!(
                matches!(&err, Some(TransferError::Database(err)) if err.public_message() == "File storage quota exceeded."),
                "{err:?}"
            );
        }
        // What the surface says about its connection stays as it is, also below the quota.
        for start in [&b"abc"[..], half] {
            let broken = TransferError::Interrupted("cable".into());
            let err = receive(little, vec![Ok(start), Err(broken)]).await.err();
            assert!(matches!(err, Some(TransferError::Interrupted(text)) if text == "cable"));
        }
        assert_eq!(files.stored().await?, 0);

        // Exactly the limit is not too large, also if the last byte comes alone.
        let file = receive(free, vec![Ok(&[b'a'; 1023][..]), Ok(b""), Ok(b"b")]).await?;
        assert_eq!(file.staged().size_bytes(), 1024);
        assert_eq!(files.stored().await?, 1);
        Ok(())
    }

    #[test]
    fn only_a_size_can_be_over_the_quota() {
        let store = || TransferError::from(BlobError::PayloadTooLarge("store".into()));
        let over = |err, limit| match quota_or_maximum(err, limit, 1024) {
            TransferError::Database(err) => err.public_message() == "File storage quota exceeded.",
            _ => false,
        };
        assert!(over(store(), 512));
        assert!(over(too_large(512), 512));
        assert!(!over(store(), 1024));
        assert!(!over(too_large(1024), 1024));
        assert!(!over(TransferError::Invalid("empty".into()), 512));
    }

    #[tokio::test]
    async fn the_first_bytes_say_which_file_it_is() -> anyhow::Result<()> {
        let files = Fixture::new(1024)?;
        let free = UploadBudget::default();
        // In pieces that are shorter than the signature.
        let pieces = || PDF.chunks(2).map(Ok).collect::<Vec<_>>();
        let form = Some("application/x-www-form-urlencoded");
        for (declared, allowed) in [
            (form, AllowedTypes::Any),
            (None, AllowedTypes::Any),
            (None, AllowedTypes::OnlyKnown),
            (Some("application/pdf"), AllowedTypes::OnlyKnown),
        ] {
            let file = files
                .receive(free, "scan", declared, allowed, pieces())
                .await?;
            assert_eq!(
                (file.filename(), file.mime_type()),
                ("scan.pdf", "application/pdf")
            );
            assert_eq!(file.staged().size_bytes(), PDF.len() as u64);
        }
        let stored = files.stored().await?;
        let long = "x".repeat(myctx_types::UploadFilename::MAX_CHARS);
        let text = || vec![Ok(&b"only a text"[..])];
        let wrong_name = files
            .receive(free, &long, None, AllowedTypes::Any, pieces())
            .await;
        assert!(matches!(wrong_name, Err(TransferError::Invalid(_))));
        let wrong_type = files
            .receive(free, "a.pdf", None, AllowedTypes::OnlyKnown, text())
            .await;
        assert!(matches!(wrong_type, Err(TransferError::WrongFileType(_))));
        assert_eq!(files.stored().await?, stored);
        Ok(())
    }

    #[tokio::test]
    async fn a_checked_name_keeps_its_leading_dot() -> anyhow::Result<()> {
        let files = Fixture::new(1024)?;
        let name = UploadFilename::try_from_path(". .report.pdf")?;
        let incoming = files
            .transfers
            .begin_upload_within(UploadBudget::default())
            .await?;
        let bytes = stream::iter([Ok(Bytes::from_static(PDF))]);
        let file = incoming
            .receive(UploadName::Checked(name), None, AllowedTypes::Any, bytes)
            .await?;
        assert_eq!(file.filename(), ".report.pdf");
        Ok(())
    }

    /// The next upload waits until the file is published or thrown away.
    #[tokio::test(start_paused = true)]
    async fn a_received_file_keeps_its_slot() -> anyhow::Result<()> {
        let files = Fixture::new(1024)?;
        let receive = || {
            let pdf = vec![Ok(PDF)];
            files.receive(UploadBudget::default(), "a", None, AllowedTypes::Any, pdf)
        };
        let first = receive().await?;
        let busy = receive().await.err();
        assert!(matches!(busy, Some(TransferError::Unavailable(_))));
        files.transfers.discard(first).await;
        receive().await?;
        Ok(())
    }
}
