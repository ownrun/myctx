use myctx_caller::{AuthUser, Caller, ServiceError};
use myctx_records::files::contents::{NewContents, UploadedFileResult, add_contents};
use myctx_records::files::place::PlaceRequest;
use myctx_records::quotas::check_upload;
use myctx_records::signals::Signals;
use myctx_sealing::Keys;
use myctx_transactions::db::DbPools;
use myctx_transactions::from_sqlx;
use myctx_transactions::tx::UserTx;
use myctx_types::{AuditReason, BlobPutResult, RecordText, UploadFilename, VersionUuid};
use uuid::Uuid;

use crate::error::{UploadError, UploadErrorCode};
use crate::multipart::upload_lock;
use crate::security::{extract_and_validate_filename, format_bytes, resolve_upload_mime};
use crate::{FileTransfers, Staged};

/// A file for the MCP `upload_file` tool, with its contents in memory.
#[derive(Debug, Clone)]
pub struct DirectUploadRequest {
    pub place: PlaceRequest,
    pub filename: String,
    pub bytes: Vec<u8>,
    pub mime_type: Option<String>,
    pub is_text: bool,
    /// Replacing a file keeps its description.
    pub description: RecordText,
    pub reason: String,
}

/// Save stored contents as a file, in one transaction with the access checks.
pub async fn commit_direct_upload(
    FileTransfers {
        pools,
        keys,
        signals,
        ..
    }: &FileTransfers,
    caller: &Caller,
    new: NewContents,
    staged: Staged,
) -> Result<UploadedFileResult, ServiceError> {
    commit_upload(
        pools,
        keys,
        signals,
        caller,
        new,
        staged,
        UploadOrigin::Direct,
    )
    .await
}

/// As [`commit_direct_upload`], for an upload in parts. It has reserved the ID of the `version`, and its lock keeps the
/// sweeper from deleting the contents while they are published.
pub async fn commit_multipart_upload(
    pools: &DbPools,
    keys: &Keys,
    signals: &Signals,
    caller: &Caller,
    new: NewContents,
    staged: BlobPutResult,
    version: VersionUuid,
) -> Result<UploadedFileResult, UploadError> {
    // The contents are stored already, so this gets more time than other work.
    let mut tx = pools.with_file_timeout().begin_write_tx(caller).await?;
    let published = match publish_multipart_upload(&mut tx, new, staged, version, keys).await {
        Ok(published) => published,
        Err(err) => {
            // Not only when it is dropped, because the caller takes the same lock next.
            tx.rollback_or_log().await;
            return Err(err);
        }
    };
    tx.commit().await?;
    signals.wake_file_indexing();
    Ok(published)
}

pub(crate) enum UploadOrigin {
    Direct,
    Link { attempt: Uuid, target: Option<Uuid> },
}

pub(crate) async fn commit_upload(
    pools: &DbPools,
    keys: &Keys,
    signals: &Signals,
    caller: &Caller,
    new: NewContents,
    staged: Staged,
    origin: UploadOrigin,
) -> Result<UploadedFileResult, ServiceError> {
    let keys = keys.clone();
    // The contents are stored already, so this gets more time than other work.
    let published = pools
        .with_file_timeout()
        .with_write_tx(caller, move |tx| {
            Box::pin(async move { publish_upload(tx, new, staged, origin, &keys).await })
        })
        .await?;
    signals.wake_file_indexing();
    Ok(published)
}

async fn publish_multipart_upload(
    tx: &mut UserTx,
    new: NewContents,
    staged: BlobPutResult,
    version: VersionUuid,
    keys: &Keys,
) -> Result<UploadedFileResult, UploadError> {
    let ended = || {
        UploadError::coded(
            UploadErrorCode::UploadAborted,
            "Upload session is no longer publishable.",
        )
    };
    tx.lock(&upload_lock(version), 0).await?;
    let publishable: bool = sqlx::query_scalar("SELECT context.assert_upload_publishable($1, $2)")
        .bind(version.as_uuid())
        .bind(staged.blob_ref.to_uri())
        .fetch_one(&mut **tx)
        .await?;
    if !publishable {
        return Err(ended());
    }
    let published = publish_version(tx, new, Staged(staged), version, keys)
        .await
        .map_err(UploadError::App)?;
    // The emptied trash can have ended the upload since, and then the server deletes its object.
    let is_published: bool = sqlx::query_scalar("SELECT context.note_upload_published($1, $2)")
        .bind(version.as_uuid())
        .bind(published.version_id.as_uuid())
        .fetch_one(&mut **tx)
        .await?;
    if !is_published {
        return Err(ended());
    }
    Ok(published)
}

async fn publish_upload(
    tx: &mut UserTx,
    new: NewContents,
    staged: Staged,
    origin: UploadOrigin,
    keys: &Keys,
) -> Result<UploadedFileResult, ServiceError> {
    let version = match origin {
        UploadOrigin::Direct => VersionUuid::now_v7(),
        UploadOrigin::Link { attempt, target } => {
            crate::capability::spend(tx, target, attempt).await?;
            VersionUuid::now_v7()
        }
    };
    publish_version(tx, new, staged, version, keys).await
}

/// Record contents that a store has just written. Do this before anything that locks or saves a record, or two
/// transactions can wait for each other. With several blobs, go in the order of their checksums.
pub async fn add_blob(tx: &mut UserTx, Staged(blob): &Staged) -> Result<(), ServiceError> {
    let size = i64::try_from(blob.size_bytes)
        .map_err(|_out_of_range| ServiceError::TooLarge("File is too large.".into()))?;
    sqlx::query("SELECT context.add_blob($1, $2, $3)")
        .bind(blob.sha256_hex.as_str())
        .bind(size)
        .bind(blob.blob_ref.to_uri())
        .execute(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    Ok(())
}

async fn publish_version(
    tx: &mut UserTx,
    new: NewContents,
    staged: Staged,
    version: VersionUuid,
    keys: &Keys,
) -> Result<UploadedFileResult, ServiceError> {
    add_blob(tx, &staged).await?;
    let Staged(staged) = staged;
    add_contents(tx, new, version, staged.sha256_hex, staged.size_bytes, keys).await
}

/// Store a direct (in-memory) file upload for the MCP `upload_file` tool.
pub async fn store_direct_upload(
    transfers: &FileTransfers,
    auth: &AuthUser,
    req: DirectUploadRequest,
) -> Result<UploadedFileResult, ServiceError> {
    let options = transfers.options();
    let effective_max = (options.max_direct_upload_bytes as u64).min(options.max_blob_bytes);
    if req.bytes.is_empty() {
        return Err(ServiceError::Invalid("Uploaded file is empty.".to_string()));
    }
    let size_bytes = req.bytes.len() as u64;
    if size_bytes > effective_max {
        return Err(ServiceError::TooLarge(format!(
            "File exceeds maximum allowed direct upload size of {}.",
            format_bytes(effective_max)
        )));
    }

    let filename = extract_and_validate_filename(&req.filename)?;
    let mime_type = resolve_upload_mime(req.mime_type.as_deref(), &req.bytes, req.is_text)?;
    let filename = UploadFilename::try_with_mime(filename.as_str(), &mime_type)?.into_inner();
    let reason = AuditReason::parse_or_default(Some(&req.reason), "MCP file upload")?;

    // Pre-flight RLS & privilege check BEFORE writing to BlobStore (zero orphan blobs)
    let place = req.place.resolve(&transfers.records, &auth.caller).await?;

    check_upload(
        &transfers.records,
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

    let result = commit_direct_upload(
        transfers,
        &auth.caller.with_reason(reason.into_inner()),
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
        "uploaded file via direct mcp helper"
    );

    Ok(result)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use anyhow::Context as _;
    use myctx_blobs::{BlobStoreGc as _, LocalPlaintextBlobStore};
    use myctx_types::{AuthScope, DbRole, EffectiveScopes};
    use sqlx::postgres::PgPoolOptions;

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
        let main_pool =
            PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1:5432/context")?;
        let file_pool =
            PgPoolOptions::new().connect_lazy("postgres://myctx_mcp:pw@127.0.0.1:5432/context")?;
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
            pools,
            Keys::default(),
            Signals::default(),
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
                reason: "test".to_string(),
            },
        )
        .await
        .err()
        .context("empty upload must fail")?;
        assert!(matches!(err, ServiceError::Invalid(_)));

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
                reason: "test".to_string(),
            },
        )
        .await
        .err()
        .context("oversized upload must fail")?;
        assert!(matches!(err, ServiceError::TooLarge(_)));

        // 3. Traversal-only / empty filename -> `Validation`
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
                reason: "test".to_string(),
            },
        )
        .await
        .err()
        .context("traversal filename must fail")?;
        assert!(matches!(err, ServiceError::Validation(_)));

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
                reason: "test".to_string(),
            },
        )
        .await
        .err()
        .context("invalid mime_type must fail")?;
        assert!(matches!(err, ServiceError::Invalid(_)));

        let result = store_direct_upload(
            &transfers,
            &auth,
            DirectUploadRequest {
                place: PlaceRequest::default(),
                filename: "note.txt".into(),
                bytes: b"hello".to_vec(),
                mime_type: None,
                is_text: true,
                description: RecordText::default(),
                reason: "two\nlines".into(),
            },
        )
        .await;
        assert!(matches!(result, Err(ServiceError::Validation(_))));

        // Confirm zero blobs were written to disk
        assert!(local_blobs.list_page(None, 1).await?.entries.is_empty());
        Ok(())
    }
}
