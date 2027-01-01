//! Save an upload part by part. One request at a time sends the next part, and its claim keeps the others out.
use anyhow::Context as _;
use myctx_caller::ServiceError;
use myctx_types::{Sha256Hex, UploadUuid};
use uuid::Uuid;

use crate::db::DbPools;
use crate::from_sqlx;
use crate::transfers::multipart::{UploadSession, lock_session};

/// The right of one request to send the next part. It ends after five minutes without [`extend_claim`]. The epoch keeps
/// a request that lost it from changing anything.
#[derive(Debug, Clone, Copy)]
pub struct PartClaim {
    upload_id: UploadUuid,
    part_number: u32,
    attempt_id: Uuid,
    epoch: i64,
}

/// An upload whose next part the caller may send now.
pub struct ClaimedPart<T> {
    pub session: UploadSession,
    pub claim: PartClaim,
    /// The answer of `check`.
    pub checked: T,
}

/// Claim the next part, if `check` allows it for the upload as it is now. `None` if there is no such upload.
pub async fn claim_part<T, E: From<ServiceError>>(
    pools: &DbPools,
    upload_id: UploadUuid,
    part_number: u32,
    check: impl FnOnce(&UploadSession) -> Result<T, E>,
) -> Result<Option<ClaimedPart<T>>, E> {
    let mut tx = pools.begin_system_tx().await?;
    let Some(session) = lock_session(&mut tx, upload_id).await? else {
        return Ok(None);
    };
    let checked = check(&session)?;
    let attempt_id = Uuid::now_v7();
    let epoch: i64 = sqlx::query_scalar(
        "UPDATE mcp.blob_uploads
         SET in_flight_part = $2,
             in_flight_attempt_id = $3,
             in_flight_lease_epoch = in_flight_lease_epoch + 1,
             in_flight_until = now() + interval '5 minutes',
             updated_at = now()
         WHERE id = $1
         RETURNING in_flight_lease_epoch",
    )
    .bind(upload_id.as_uuid())
    .bind(part_number as i32)
    .bind(attempt_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    Ok(Some(ClaimedPart {
        session,
        claim: PartClaim {
            upload_id,
            part_number,
            attempt_id,
            epoch,
        },
        checked,
    }))
}

/// Keep a claim for five more minutes. `false` if it was lost.
pub async fn extend_claim(pools: &DbPools, claim: PartClaim) -> Result<bool, ServiceError> {
    let extended = sqlx::query(
        "UPDATE mcp.blob_uploads
         SET in_flight_until = now() + interval '5 minutes',
             updated_at = now()
         WHERE id = $1
           AND status = 'open'
           AND in_flight_attempt_id = $2
           AND in_flight_lease_epoch = $3
           AND in_flight_until > now()",
    )
    .bind(claim.upload_id.as_uuid())
    .bind(claim.attempt_id)
    .bind(claim.epoch)
    .execute(pools.system())
    .await
    .map_err(from_sqlx)?;
    Ok(extended.rows_affected() > 0)
}

/// Give a claim back, so that the part can be sent again at once.
pub async fn release_claim(pools: &DbPools, claim: PartClaim) -> Result<(), ServiceError> {
    sqlx::query(
        "UPDATE mcp.blob_uploads
         SET in_flight_part = NULL,
             in_flight_attempt_id = NULL,
             in_flight_until = NULL,
             updated_at = now()
         WHERE id = $1
           AND status = 'open'
           AND in_flight_attempt_id = $2
           AND in_flight_lease_epoch = $3",
    )
    .bind(claim.upload_id.as_uuid())
    .bind(claim.attempt_id)
    .bind(claim.epoch)
    .execute(pools.system())
    .await
    .map_err(from_sqlx)?;
    Ok(())
}

/// End the upload together with the claim, because sending the part again would not help.
pub async fn refuse_claimed_upload(pools: &DbPools, claim: PartClaim) -> Result<(), ServiceError> {
    sqlx::query(
        "UPDATE mcp.blob_uploads
         SET status = 'abort_requested',
             in_flight_part = NULL,
             in_flight_attempt_id = NULL,
             in_flight_until = NULL,
             updated_at = now()
         WHERE id = $1
           AND status = 'open'
           AND in_flight_attempt_id = $2
           AND in_flight_lease_epoch = $3",
    )
    .bind(claim.upload_id.as_uuid())
    .bind(claim.attempt_id)
    .bind(claim.epoch)
    .execute(pools.system())
    .await
    .map_err(from_sqlx)?;
    Ok(())
}

/// A part that the store has just written.
pub struct NewPart<'a> {
    pub etag: &'a str,
    pub plaintext_bytes: u64,
    pub ciphertext_bytes: u64,
    /// The running hash, unless this is the final part.
    pub sha256_checkpoint: Option<&'a [u8]>,
    /// The hash of the whole file, if this is the final part.
    pub computed_sha256: Option<&'a Sha256Hex>,
    /// What the first bytes show. Without it, both stay as they are.
    pub resolved_mime_type: Option<&'a str>,
    pub filename: Option<&'a str>,
}

/// Save a part and end its claim. `false` if the claim was lost. Then nothing is saved.
pub async fn save_part(
    pools: &DbPools,
    claim: PartClaim,
    part: NewPart<'_>,
) -> Result<bool, ServiceError> {
    let mut tx = pools.begin_system_tx().await?;
    let saved = sqlx::query(
        "UPDATE mcp.blob_uploads
         SET next_part_number = $2,
             resolved_mime_type = COALESCE($3, resolved_mime_type),
             filename = COALESCE($4, filename),
             sha256_checkpoint = $5,
             computed_sha256 = $6,
             in_flight_part = NULL,
             in_flight_attempt_id = NULL,
             in_flight_until = NULL,
             updated_at = now()
         WHERE id = $1
           AND status = 'open'
           AND next_part_number = $7
           AND in_flight_part = $7
           AND in_flight_attempt_id = $8
           AND in_flight_lease_epoch = $9
           AND in_flight_until > now()",
    )
    .bind(claim.upload_id.as_uuid())
    .bind((claim.part_number + 1) as i32)
    .bind(part.resolved_mime_type)
    .bind(part.filename)
    .bind(part.sha256_checkpoint)
    .bind(part.computed_sha256.map(Sha256Hex::as_str))
    .bind(claim.part_number as i32)
    .bind(claim.attempt_id)
    .bind(claim.epoch)
    .execute(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    if saved.rows_affected() == 0 {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO mcp.blob_upload_parts (
           upload_id, part_number, etag, plaintext_bytes, ciphertext_bytes
         ) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (upload_id, part_number) DO UPDATE
           SET etag = EXCLUDED.etag,
               plaintext_bytes = EXCLUDED.plaintext_bytes,
               ciphertext_bytes = EXCLUDED.ciphertext_bytes,
               created_at = now()",
    )
    .bind(claim.upload_id.as_uuid())
    .bind(claim.part_number as i32)
    .bind(part.etag)
    .bind(i64::try_from(part.plaintext_bytes).context("plaintext_bytes")?)
    .bind(i64::try_from(part.ciphertext_bytes).context("ciphertext_bytes")?)
    .execute(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    tx.commit().await?;
    Ok(true)
}
