//! Complete an upload in parts, or cancel it. The store joins the parts between two transactions, so each step says what
//! it expects, and a step that comes too late changes nothing.
use jiff_sqlx::ToSqlx;
use myctx_sealing::Keys;
use myctx_types::{MultipartUploadStatus, UploadUuid, VersionUuid};
use sqlx::Row;

use crate::db::DbPools;
use crate::records::files::contents::{PublishedUpload, UploadedFileResult, uploaded_file};
use crate::transfers::multipart::{SavedPart, UploadSession, load_parts, lock_session};
use crate::transfers::publish::upload_lock;
use crate::tx::SystemTx;
use crate::{Caller, RowEntityUuid, RowTimestamp, RowValidated, ServiceError, from_sqlx};

/// What to do with an upload that somebody completes.
pub enum CompletionStep<T, E> {
    /// The store has joined its parts already.
    Skip,
    /// Join its parts. Other requests wait until 15 minutes after the last claim.
    Claim(T),
    /// End the upload, and answer with this error.
    Refuse(E),
}

/// An upload that somebody completes. The status is the one from before.
pub enum Completion<T> {
    Skipped(UploadSession),
    Claimed {
        session: UploadSession,
        parts: Vec<SavedPart>,
        /// From [`CompletionStep::Claim`].
        checked: T,
    },
}

/// Do what `decide` says for the upload as it is now. `None` if there is no such upload.
pub async fn claim_completion<T, E: From<ServiceError>>(
    pools: &DbPools,
    upload_id: UploadUuid,
    decide: impl FnOnce(&UploadSession) -> Result<CompletionStep<T, E>, E>,
) -> Result<Option<Completion<T>>, E> {
    let mut tx = pools.begin_system_tx().await?;
    let Some(mut session) = lock_session(&mut tx, upload_id).await? else {
        return Ok(None);
    };
    let checked = match decide(&session)? {
        CompletionStep::Skip => {
            tx.commit().await?;
            return Ok(Some(Completion::Skipped(session)));
        }
        CompletionStep::Refuse(err) => {
            if !request_abort(&mut tx, upload_id).await? {
                return Err(not_possible("refused", session.status).into());
            }
            tx.commit().await?;
            return Err(err);
        }
        CompletionStep::Claim(checked) => checked,
    };
    let parts = load_parts(&mut *tx, upload_id).await?;
    let total_parts = session.upload.total_parts;
    if parts.len() != total_parts as usize {
        return Err(ServiceError::Internal(anyhow::anyhow!(
            "part table count {} does not match total_parts {total_parts}",
            parts.len()
        ))
        .into());
    }
    let claimed = sqlx::query(
        "UPDATE mcp.blob_uploads
         SET status = 'completing',
             in_flight_part = NULL,
             in_flight_attempt_id = NULL,
             in_flight_until = NULL,
             updated_at = now()
         WHERE id = $1 AND status IN ('open', 'completing')
         RETURNING updated_at",
    )
    .bind(upload_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?
    .ok_or_else(|| not_possible("completed", session.status))?;
    session.updated_at = claimed.timestamp("updated_at");
    tx.commit().await?;
    Ok(Some(Completion::Claimed {
        session,
        parts,
        checked,
    }))
}

/// What became of the parts in the store.
pub enum JoinedParts<'a> {
    Stored {
        etag: Option<&'a str>,
    },
    /// The store can never join them.
    Lost,
    /// The object is there, but it is not what was sent. It stays for a while, so that somebody can look at it.
    Damaged,
}

/// Note what the store did with a `completing` upload. `false` if another attempt was faster.
pub async fn note_joined_parts(
    pools: &DbPools,
    upload_id: UploadUuid,
    joined: JoinedParts<'_>,
) -> Result<bool, ServiceError> {
    let (status, etag) = match joined {
        JoinedParts::Stored { etag } => (MultipartUploadStatus::ObjectCommitted, etag),
        JoinedParts::Lost => (MultipartUploadStatus::AbortRequested, None),
        JoinedParts::Damaged => (MultipartUploadStatus::Aborted, None),
    };
    let mut tx = pools.begin_system_tx().await?;
    let noted = sqlx::query(
        "UPDATE mcp.blob_uploads
         SET status = $2,
             s3_etag = COALESCE($3, s3_etag),
             encrypted_dek = CASE WHEN $2 = 'aborted' THEN NULL ELSE encrypted_dek END,
             updated_at = now()
         WHERE id = $1 AND status = 'completing'",
    )
    .bind(upload_id.as_uuid())
    .bind(status.as_str())
    .bind(etag)
    .execute(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    Ok(noted.rows_affected() > 0)
}

/// Undo a claim of [`claim_completion`], if the upload was open before it and nobody has claimed it since.
pub async fn reopen_session(pools: &DbPools, claimed: &UploadSession) -> Result<(), ServiceError> {
    // For one that was `completing`, the caller knows nothing about the attempt before, which may have stored the file.
    // A store that is read-only since then can still finish it.
    if claimed.status != MultipartUploadStatus::Open {
        return Ok(());
    }
    let mut tx = pools.begin_system_tx().await?;
    sqlx::query(
        "UPDATE mcp.blob_uploads
         SET status = 'open',
             updated_at = now()
         WHERE id = $1 AND status = 'completing' AND updated_at = $2",
    )
    .bind(claimed.id.as_uuid())
    .bind(claimed.updated_at.to_sqlx())
    .execute(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    Ok(())
}

/// What [`settle_session`] does with a stored upload that has no version.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Unpublished {
    /// Leave it as it is.
    Keep,
    RequestAbort,
    /// Leave one that has not expired, and let the next pass look at others first.
    RequestAbortIfExpired,
}

/// The status of an upload, before and after [`settle_session`].
pub struct Settled {
    pub before: MultipartUploadStatus,
    pub now: MultipartUploadStatus,
}

/// Find out whether the version of an upload exists, and note it. This takes the lock for publishing, so no attempt is
/// under way meanwhile. It only changes an upload whose parts are joined or that is to be cancelled. `None` if there is no
/// such upload.
pub async fn settle_session(
    pools: &DbPools,
    session: &UploadSession,
    unpublished: Unpublished,
) -> Result<Option<Settled>, ServiceError> {
    use MultipartUploadStatus::{AbortRequested, ObjectCommitted, Published};

    let mut tx = pools.begin_system_tx().await?;
    let (name, seed) = upload_lock(session.file_id);
    tx.lock(&name, seed).await?;
    let Some(row) = sqlx::query(
        "SELECT status, (expires_at < now()) AS is_expired
         FROM mcp.blob_uploads
         WHERE id = $1
         FOR UPDATE",
    )
    .bind(session.id.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?
    else {
        return Ok(None);
    };
    let before: MultipartUploadStatus = row.validated("status")?;
    let mut now = before;
    if matches!(before, ObjectCommitted | AbortRequested) {
        let is_published: bool = sqlx::query_scalar("SELECT mcp.check_file_published($1)")
            .bind(session.file_id.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .map_err(from_sqlx)?;
        if is_published {
            now = Published;
        } else if unpublished == Unpublished::RequestAbort
            || unpublished == Unpublished::RequestAbortIfExpired && row.get("is_expired")
        {
            now = AbortRequested;
        }
    }
    if now != before || unpublished == Unpublished::RequestAbortIfExpired && now == ObjectCommitted
    {
        sqlx::query(
            "UPDATE mcp.blob_uploads
             SET status = $2,
                 encrypted_dek = CASE WHEN $2 = 'published' THEN NULL ELSE encrypted_dek END,
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(session.id.as_uuid())
        .bind(now.as_str())
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    }
    tx.commit().await?;
    Ok(Some(Settled { before, now }))
}

/// The file of an upload that was published before. This trusts its caller that the upload is published, and that
/// `caller` is the person who made it.
pub async fn load_published_file(
    pools: &DbPools,
    keys: &Keys,
    caller: &Caller,
    session: &UploadSession,
) -> Result<UploadedFileResult, ServiceError> {
    // The session was read before its version was known.
    let version: VersionUuid = sqlx::query(
        "SELECT coalesce(published_version_id, file_id) AS version_id FROM mcp.blob_uploads WHERE id = $1",
    )
    .bind(session.id.as_uuid())
    .fetch_one(pools.system())
    .await
    .map_err(from_sqlx)?
    .entity_uuid("version_id")?;
    let (place, at) = (session.place.clone(), session.updated_at);
    let (Some(checksum), Some(mime_type)) = (
        session.upload.computed_sha256.clone(),
        session.resolved_mime_type.clone(),
    ) else {
        return Err(ServiceError::Internal(anyhow::anyhow!(
            "published session without checksum or type"
        )));
    };
    // Not the title of the file, which somebody can have changed since.
    let filename = place.file_name(&session.filename, &mime_type)?;
    let size_bytes = session.upload.total_size_bytes;
    let keys = keys.clone();
    pools
        .with_read_tx(caller, move |tx| {
            Box::pin(async move {
                let upload = PublishedUpload {
                    place: &place,
                    filename,
                    mime_type,
                    size_bytes,
                    checksum,
                    at,
                };
                uploaded_file(tx, version, upload, &keys).await
            })
        })
        .await
}

/// Cancel an upload that is not complete, if `check` allows it. Returns the upload from before, or `None` if there is no
/// such upload. The caller then cancels it in the store.
pub async fn cancel_session<E: From<ServiceError>>(
    pools: &DbPools,
    upload_id: UploadUuid,
    check: impl FnOnce(&UploadSession) -> Result<(), E>,
) -> Result<Option<UploadSession>, E> {
    let mut tx = pools.begin_system_tx().await?;
    let Some(session) = lock_session(&mut tx, upload_id).await? else {
        return Ok(None);
    };
    check(&session)?;
    let is_cancelled = request_abort(&mut tx, upload_id).await?
        || matches!(
            session.status,
            MultipartUploadStatus::AbortRequested | MultipartUploadStatus::Aborted
        );
    if !is_cancelled {
        return Err(not_possible("cancelled", session.status).into());
    }
    tx.commit().await?;
    Ok(Some(session))
}

/// The workflow allowed a step that the status of the upload does not.
fn not_possible(step: &str, status: MultipartUploadStatus) -> ServiceError {
    ServiceError::Internal(anyhow::anyhow!(
        "an upload with the status {} cannot be {step}",
        status.as_str()
    ))
}

/// `false` if the upload is neither reserved nor open. The epoch of the last claim of a part stays, so that its request
/// cannot change anything any more.
async fn request_abort(tx: &mut SystemTx, upload_id: UploadUuid) -> Result<bool, ServiceError> {
    let requested = sqlx::query(
        "UPDATE mcp.blob_uploads
         SET status = 'abort_requested',
             in_flight_part = NULL,
             in_flight_attempt_id = NULL,
             in_flight_until = NULL,
             updated_at = now()
         WHERE id = $1 AND status IN ('initializing', 'open')",
    )
    .bind(upload_id.as_uuid())
    .execute(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    Ok(requested.rows_affected() > 0)
}
