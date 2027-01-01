//! Start an upload in parts: reserve it, let the store open it, then open it here.
//!
//! A reserved upload has the status `initializing`. If the server stops before it is open here, the sweeper ends it. What
//! the store has opened by then has to expire in the store, because nobody has saved its ID.
use anyhow::Context as _;
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_caller::{Caller, ServiceError};
use myctx_types::{
    AgentId, MultipartUploadStatus, RecordUuid, SavedUpload, Sha256Hex, SpaceName, StoreName,
    TokenHash, UploadUuid, VersionUuid,
};
use sqlx::Row;
use sqlx::types::Json;

use crate::db::DbPools;
use crate::records::files::place::{NewFileDetails, UploadPlace};
use crate::records::texts::StoredText;
use crate::transfers::links::{LinkAttempt, spend_multipart_link};
use crate::{RowValidated, answer_for_constraint, from_sqlx};

/// An upload that the store does not know yet.
pub struct NewSession<'a> {
    pub id: UploadUuid,
    pub file_id: VersionUuid,
    pub actor: &'a str,
    pub place: &'a UploadPlace,
    pub capability_token_hash: Option<TokenHash>,
    pub store_name: &'a StoreName,
    pub upload: &'a SavedUpload,
    pub filename: &'a str,
    pub description: &'a StoredText,
    pub declared_mime_type: Option<&'a str>,
    pub reason: &'a str,
    pub expected_sha256: Option<&'a Sha256Hex>,
    pub expires_at: Timestamp,
}

/// Save a new upload of the caller. `false` if `max_open` of this person are open already.
pub async fn reserve_session(
    pools: &DbPools,
    caller: &Caller,
    new: NewSession<'_>,
    max_open: usize,
) -> Result<bool, ServiceError> {
    let user = caller.user_id().as_uuid();
    let mut tx = pools.begin_system_tx().await?;
    // Two requests of one person must not both take the last place.
    tx.lock(&format!("myctx:blob_uploads_quota:{user}"), 0)
        .await?;

    // Reclaim any stale `initializing` row (> 60s) holding this capability token hash so a
    // dropped/crashed start never blocks the link with 23505 until the hourly sweeper.
    if let Some(link) = new.capability_token_hash {
        sqlx::query(
            "UPDATE mcp.blob_uploads
             SET status = 'aborted',
                 encrypted_dek = NULL,
                 updated_at = now()
             WHERE capability_token_hash = $1
               AND status = 'initializing'
               AND updated_at < now() - interval '60 seconds'",
        )
        .bind(link.to_bytes())
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;
    }

    let active_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)
         FROM mcp.blob_uploads
         WHERE user_id = $1
           AND status IN ('initializing', 'open', 'completing', 'object_committed')
           AND (status <> 'open' OR expires_at > now())",
    )
    .bind(user)
    .fetch_one(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    if active_count >= max_open as i64 {
        return Ok(false);
    }

    let (space, prefix, sensitive, details) = match new.place {
        UploadPlace::New {
            space,
            prefix,
            sensitive,
            details,
            ..
        } => (
            space.as_ref().map(SpaceName::as_str),
            prefix.as_str(),
            *sensitive,
            (*details != NewFileDetails::default()).then_some(Json(details)),
        ),
        UploadPlace::Replace { .. } => (None, "", false, None),
    };
    let upload = new.upload;
    sqlx::query(
        "INSERT INTO mcp.blob_uploads (
           id, file_id, user_id, actor, document_id, replace_file_id, capability_token_hash,
           store_name, store_id, blob_id, s3_key, s3_upload_id,
           chunks_per_part, gen_id, gen_commitment, encrypted_dek,
           filename, description, sealed_description, declared_mime_type, reason,
           total_size_bytes, part_size_bytes, total_parts,
           next_part_number, expected_sha256, status, expires_at, agent_id, sensitive,
           space, prefix, details
         ) VALUES (
           $1, $2, $3, $4, $5, $6, $7,
           $8, $9, $10, $11, NULL,
           $12, $13, $14, $15,
           $16, $17, $29, $18, $19,
           $20, $21, $22,
           1, $23, 'initializing', $24, $25, $26,
           $27, $28, coalesce($30, '{}'::jsonb)
         )",
    )
    .bind(new.id.as_uuid())
    .bind(new.file_id.as_uuid())
    .bind(user)
    .bind(new.actor)
    .bind(new.place.attach_to().map(RecordUuid::into_uuid))
    .bind(new.place.replaced_version().map(VersionUuid::into_uuid))
    .bind(new.capability_token_hash.map(TokenHash::to_bytes))
    .bind(new.store_name.as_str())
    .bind(upload.store_id.as_uuid())
    .bind(upload.blob_id.as_uuid())
    .bind(&upload.s3_key)
    .bind(i32::try_from(upload.chunks_per_part).context("chunks_per_part")?)
    .bind(i64::from(upload.gen_id.get()))
    .bind(upload.gen_commitment.as_hex())
    .bind(upload.encrypted_dek.as_deref())
    .bind(new.filename)
    .bind(new.description.readable())
    .bind(new.declared_mime_type)
    .bind(new.reason)
    .bind(i64::try_from(upload.total_size_bytes).context("total_size_bytes")?)
    .bind(i64::try_from(upload.part_size_bytes).context("part_size_bytes")?)
    .bind(i32::try_from(upload.total_parts).context("total_parts")?)
    .bind(new.expected_sha256.map(Sha256Hex::as_str))
    .bind(new.expires_at.to_sqlx())
    .bind(caller.scopes().agent_id().map(AgentId::as_str))
    .bind(sensitive)
    .bind(space)
    .bind(prefix)
    .bind(new.description.sealed_bytes())
    .bind(details)
    .execute(&mut *tx)
    .await
    .map_err(answer_for_constraint(
        "uq_mcp_blob_uploads_cap_hash",
        ServiceError::Conflict(
            "An active upload session already exists for this upload link.".into(),
        ),
    ))?;
    tx.commit().await?;
    Ok(true)
}

/// End a reserved upload that the store did not confirm.
pub async fn abort_reserved_session(pools: &DbPools, id: UploadUuid) -> Result<(), ServiceError> {
    sqlx::query(
        "UPDATE mcp.blob_uploads
         SET status = 'aborted',
             encrypted_dek = NULL,
             updated_at = now()
         WHERE id = $1 AND status = 'initializing'",
    )
    .bind(id.as_uuid())
    .execute(pools.system())
    .await
    .map_err(from_sqlx)?;
    Ok(())
}

/// The link that an upload in parts uses up when it opens.
#[derive(Clone, Copy)]
pub struct LinkClaim {
    pub token: TokenHash,
    pub attempt: LinkAttempt,
    /// A hash of what the holder of the link asked for. If the answer gets lost, only the same question gets the same
    /// upload.
    pub declaration: [u8; 32],
}

/// Why an upload was not opened.
#[derive(Debug, thiserror::Error)]
pub enum OpenSessionError {
    #[error("the upload was not opened")]
    BeforeCommit(#[source] ServiceError),
    /// The commit was sent, so it may be open.
    #[error("the upload may have been opened")]
    DuringCommit(#[source] ServiceError),
}

/// Open a reserved upload that the store has opened as `s3_upload_id`, and use up its link. `false` if it or the attempt
/// of the link has ended meanwhile, or if `link` is not the link of this upload.
pub async fn open_session(
    pools: &DbPools,
    id: UploadUuid,
    s3_upload_id: &str,
    link: Option<LinkClaim>,
) -> Result<bool, OpenSessionError> {
    let opening = async {
        let mut tx = pools.begin_system_tx().await?;
        if let Some(LinkClaim { token, attempt, .. }) = link
            && !spend_multipart_link(&mut tx, token, attempt, id).await?
        {
            return Ok(None);
        }
        let opened = sqlx::query(
            "UPDATE mcp.blob_uploads SET s3_upload_id=$2, status='open',
               declaration_digest=$3,updated_at=now() WHERE id=$1 AND status='initializing'
               AND capability_token_hash IS NOT DISTINCT FROM $4",
        )
        .bind(id.as_uuid())
        .bind(s3_upload_id)
        .bind(link.as_ref().map(|link| link.declaration.as_slice()))
        .bind(link.map(|link| link.token.to_bytes()))
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?
        .rows_affected()
            == 1;
        Ok(opened.then_some(tx))
    };
    match opening.await {
        Ok(Some(tx)) => tx
            .commit()
            .await
            .map(|()| true)
            .map_err(OpenSessionError::DuringCommit),
        Ok(None) => Ok(false),
        Err(err) => Err(OpenSessionError::BeforeCommit(err)),
    }
}

/// What is left to do for an upload after [`open_session`] has failed.
pub enum UnopenedSession {
    /// It is open after all.
    Open,
    /// It was open, and somebody went on with it. They also take care of it in the store.
    Continued,
    /// Cancel it in the store. If the upload `waits`, call [`note_session_aborted`] then. Otherwise it has ended already.
    Cancel { waits: bool },
}

/// Give up a reserved upload that the store has opened as `s3_upload_id`, unless it is open. This frees its link, and the
/// sweeper cancels the upload in the store if the caller cannot. It waits for a transaction that is still opening it.
pub async fn give_up_session(
    pools: &DbPools,
    id: UploadUuid,
    s3_upload_id: &str,
) -> Result<UnopenedSession, ServiceError> {
    let given_up = sqlx::query(
        "UPDATE mcp.blob_uploads
         SET status='abort_requested',s3_upload_id=$2,capability_token_hash=NULL,updated_at=now()
         WHERE id=$1 AND status='initializing'",
    )
    .bind(id.as_uuid())
    .bind(s3_upload_id)
    .execute(pools.system())
    .await
    .map_err(from_sqlx)?;
    if given_up.rows_affected() == 1 {
        return Ok(UnopenedSession::Cancel { waits: true });
    }
    let row = sqlx::query("SELECT status, s3_upload_id FROM mcp.blob_uploads WHERE id = $1")
        .bind(id.as_uuid())
        .fetch_optional(pools.system())
        .await
        .map_err(from_sqlx)?;
    let Some((status, Some(saved))) = row
        .map(|row| {
            let status: MultipartUploadStatus = row.validated("status")?;
            Ok::<_, ServiceError>((status, row.get::<Option<String>, _>("s3_upload_id")))
        })
        .transpose()?
    else {
        // It ended before the store gave it an ID, so nobody else knows the ID.
        return Ok(UnopenedSession::Cancel { waits: false });
    };
    Ok(
        if status == MultipartUploadStatus::Open && saved == s3_upload_id {
            UnopenedSession::Open
        } else {
            UnopenedSession::Continued
        },
    )
}

/// Note that the store has cancelled an upload. `false` if its status is not `abort_requested` any more.
pub async fn note_session_aborted(pools: &DbPools, id: UploadUuid) -> Result<bool, ServiceError> {
    let aborted = sqlx::query(
        "UPDATE mcp.blob_uploads SET status='aborted',encrypted_dek=NULL,updated_at=now()
         WHERE id=$1 AND status='abort_requested'",
    )
    .bind(id.as_uuid())
    .execute(pools.system())
    .await
    .map_err(from_sqlx)?;
    Ok(aborted.rows_affected() > 0)
}
