use myctx_database::records::files::contents::{NewContents, UploadedFileResult};
use myctx_database::records::files::place::{PlaceRequest, UploadPlace};
use myctx_database::records::quotas::check_upload;
use myctx_database::transfers::publish::publish_upload;
use myctx_database::{AuthUser, Caller, ServiceError};
use myctx_types::{AuditReason, RecordText, UploadFilename, format_bytes};

use crate::error::TransferError;
use crate::file_type::resolve_upload_mime;
use crate::{FileTransfers, ReceivedFile, Staged};

/// A file that came in one request, with its contents in memory. No `Debug`, because they can be private.
pub struct DirectUploadRequest {
    pub place: PlaceRequest,
    pub filename: String,
    pub bytes: Vec<u8>,
    pub mime_type: Option<String>,
    pub is_text: bool,
    /// Empty for a new version, which keeps the description of the file.
    pub description: RecordText,
    pub reason: AuditReason,
}

impl FileTransfers {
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
}

/// Save stored contents as a file.
async fn publish_staged(
    FileTransfers { pools, keys, .. }: &FileTransfers,
    caller: &Caller,
    new: NewContents,
    Staged(blob): Staged,
) -> Result<UploadedFileResult, ServiceError> {
    publish_upload(pools, keys, caller, new, blob, None).await
}

/// Store a file that came in one request.
pub async fn store_direct_upload(
    transfers: &FileTransfers,
    auth: &AuthUser,
    req: DirectUploadRequest,
) -> Result<UploadedFileResult, TransferError> {
    let options = transfers.options();
    let effective_max = (options.max_direct_upload_bytes as u64).min(options.max_blob_bytes);
    if req.bytes.is_empty() {
        return Err(TransferError::Invalid(
            "Uploaded file is empty.".to_string(),
        ));
    }
    let size_bytes = req.bytes.len() as u64;
    if size_bytes > effective_max {
        return Err(TransferError::TooLarge(format!(
            "File exceeds maximum allowed direct upload size of {}.",
            format_bytes(effective_max)
        )));
    }

    let filename = UploadFilename::try_from_path(&req.filename)?;
    let mime_type = resolve_upload_mime(req.mime_type.as_deref(), &req.bytes, req.is_text)?;
    let filename = UploadFilename::try_with_mime(filename.as_str(), &mime_type)?.into_inner();

    // Check the rights before anything is stored, so that a refused upload leaves no file behind.
    req.place.check_description(&req.description)?;
    let place = req.place.resolve(&transfers.database, &auth.caller).await?;

    check_upload(
        &transfers.database,
        &auth.caller,
        &place,
        &filename,
        req.description.as_ref().expose(),
        size_bytes,
    )
    .await?;
    let staged = transfers
        .store
        .stage(Box::pin(std::io::Cursor::new(req.bytes)), effective_max)
        .await?;

    let result = publish_staged(
        transfers,
        &auth.caller.with_reason(req.reason.into_inner()),
        NewContents {
            place,
            filename,
            description: req.description,
            mime_type,
        },
        staged,
    )
    .await?;

    tracing::info!(
        file_id = %result.file_id,
        document_id = ?result.document_id,
        db_role = %auth.db_role,
        mime_type = %result.mime_type,
        size_bytes = result.size_bytes,
        "uploaded a file in one request"
    );

    Ok(result)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use anyhow::Context as _;
    use myctx_blobs::{BlobStoreGc as _, LocalPlaintextBlobStore};
    use myctx_database::Database;
    use myctx_database::db::DbPools;
    use myctx_sealing::Keys;
    use myctx_types::{AuthScope, DbRole, EffectiveScopes};
    use sqlx::postgres::PgPoolOptions;
    use uuid::Uuid;

    use super::*;
    use crate::FileStore;
    use crate::options::FileOptions;
    use crate::test_support::test_options;

    type DummyUploadEnv = (
        FileTransfers,
        Arc<LocalPlaintextBlobStore>,
        AuthUser,
        myctx_test_basics::TestTempDir,
    );

    #[expect(clippy::disallowed_methods, reason = "a caller of the test")]
    fn dummy_env() -> anyhow::Result<DummyUploadEnv> {
        let main_pool = PgPoolOptions::new()
            .connect_lazy("postgres://myctx_runtime:pw@127.0.0.1:5432/context")?;
        let file_pool = PgPoolOptions::new()
            .connect_lazy("postgres://myctx_runtime:pw@127.0.0.1:5432/context")?;
        let pools = DbPools::from_pools(
            main_pool,
            file_pool,
            std::time::Duration::from_secs(10),
            std::time::Duration::from_secs(30),
        );
        let root = myctx_test_basics::TestTempDir::uncreated("upload-test");
        let blobs = Arc::new(LocalPlaintextBlobStore::open(root.path().to_path_buf())?);
        let options = FileOptions {
            max_direct_upload_bytes: 1024,
            ..test_options()
        };
        let auth = AuthUser {
            caller: Caller::new(
                myctx_types::UserId::from_non_nil(Uuid::now_v7())?,
                EffectiveScopes::from_scopes([AuthScope::VaultRead, AuthScope::VaultWrite])?,
                "claude-mcp",
            ),
            db_role: DbRole::parse("alice")?,
        };
        let transfers = FileTransfers::new(
            Arc::new(options),
            Database::new(pools.clone(), Keys::default(), 3),
            pools,
            Keys::default(),
            FileStore::new(blobs.clone()),
        );
        Ok((transfers, blobs, auth, root))
    }

    #[tokio::test]
    async fn store_direct_upload_validates_inputs_before_touching_db_or_blobs() -> anyhow::Result<()>
    {
        let (transfers, local_blobs, auth, _root) = dummy_env()?;

        // 1. Empty bytes -> `Invalid`
        let err = store_direct_upload(
            &transfers,
            &auth,
            DirectUploadRequest {
                place: PlaceRequest::default(),
                filename: "note.txt".to_string(),
                bytes: Vec::new(),
                mime_type: None,
                is_text: true,
                description: RecordText::default(),
                reason: AuditReason::try_new("test")?,
            },
        )
        .await
        .err()
        .context("empty upload must fail")?;
        assert!(matches!(err, TransferError::Invalid(_)));

        // 2. Oversized bytes (> max_direct_upload_bytes) -> `TooLarge`
        let err = store_direct_upload(
            &transfers,
            &auth,
            DirectUploadRequest {
                place: PlaceRequest::default(),
                filename: "big.bin".to_string(),
                bytes: vec![b'x'; 2048],
                mime_type: None,
                is_text: false,
                description: RecordText::default(),
                reason: AuditReason::try_new("test")?,
            },
        )
        .await
        .err()
        .context("oversized upload must fail")?;
        assert!(matches!(err, TransferError::TooLarge(_)));

        // 3. Traversal-only / empty filename -> `Invalid`
        let err = store_direct_upload(
            &transfers,
            &auth,
            DirectUploadRequest {
                place: PlaceRequest::default(),
                filename: "../../..".to_string(),
                bytes: b"hello".to_vec(),
                mime_type: None,
                is_text: true,
                description: RecordText::default(),
                reason: AuditReason::try_new("test")?,
            },
        )
        .await
        .err()
        .context("traversal filename must fail")?;
        assert!(matches!(err, TransferError::Invalid(_)));

        // 4. Invalid explicit MIME type -> `Invalid`
        let err = store_direct_upload(
            &transfers,
            &auth,
            DirectUploadRequest {
                place: PlaceRequest::default(),
                filename: "note.txt".to_string(),
                bytes: b"hello".to_vec(),
                mime_type: Some("bad mime".to_string()),
                is_text: true,
                description: RecordText::default(),
                reason: AuditReason::try_new("test")?,
            },
        )
        .await
        .err()
        .context("invalid mime_type must fail")?;
        assert!(matches!(err, TransferError::Invalid(_)));

        // Confirm zero blobs were written to disk
        assert!(local_blobs.list_page(None, 1).await?.entries.is_empty());
        Ok(())
    }
}
