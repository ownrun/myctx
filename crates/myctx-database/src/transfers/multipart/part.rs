//! Save an upload part by part. One request at a time sends the next part, and its claim keeps the others out.
use anyhow::Context as _;
use myctx_caller::ServiceError;
use myctx_types::{Sha256Hex, UploadFilename, UploadUuid};
use tracing::Instrument as _;
use uuid::Uuid;

use crate::db::DbPools;
use crate::from_sqlx;
use crate::transfers::multipart::{UploadSession, lock_session};

/// The right of one request to send the next part. It ends after five minutes without [`Self::extend`]. The epoch keeps
/// a request that lost it from changing anything.
///
/// Dropping it gives it back in the background, for example when the client disconnects.
pub struct PartClaim {
    pools: DbPools,
    upload_id: UploadUuid,
    part_number: u32,
    attempt_id: Uuid,
    epoch: i64,
    /// Whether the upload can still have it.
    held: bool,
}

/// An upload whose next part the caller may send now.
pub struct ClaimedPart<T> {
    pub session: UploadSession,
    pub claim: PartClaim,
    /// The answer of `check`.
    pub checked: T,
}

/// Claim the next part, if `check` allows it for the upload as it is now. `check` refuses an upload whose claim still
/// runs, or this fails. `None` if there is no such upload.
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
    let epoch: Option<i64> = sqlx::query_scalar(
        "UPDATE mcp.blob_uploads
         SET in_flight_part = $2,
             in_flight_attempt_id = $3,
             in_flight_lease_epoch = in_flight_lease_epoch + 1,
             in_flight_until = now() + interval '5 minutes',
             updated_at = now()
         WHERE id = $1
           AND (in_flight_until IS NULL OR in_flight_until <= now())
         RETURNING in_flight_lease_epoch",
    )
    .bind(upload_id.as_uuid())
    .bind(part_number as i32)
    .bind(attempt_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(from_sqlx)?;
    let Some(epoch) = epoch else {
        return Err(
            ServiceError::Internal(anyhow::anyhow!("the upload has a claim already")).into(),
        );
    };
    let pools = pools.clone();
    // A caller that goes away must not separate the commit from the claim, or nobody would give it back. A task runs to
    // its end and then drops the claim itself.
    let commit = async move {
        tx.commit().await?;
        Ok::<_, ServiceError>(PartClaim {
            pools,
            upload_id,
            part_number,
            attempt_id,
            epoch,
            held: true,
        })
    };
    let claim = tokio::spawn(commit.in_current_span())
        .await
        .map_err(|err| ServiceError::Internal(err.into()))??;
    Ok(Some(ClaimedPart {
        session,
        claim,
        checked,
    }))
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
    /// What the first bytes show. What is missing here stays as it is.
    pub resolved_mime_type: Option<&'a str>,
    pub filename: Option<&'a UploadFilename>,
}

impl PartClaim {
    /// Keep it for five more minutes. `false` if it was lost.
    pub async fn extend(&self) -> Result<bool, ServiceError> {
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
        .bind(self.upload_id.as_uuid())
        .bind(self.attempt_id)
        .bind(self.epoch)
        .execute(self.pools.system())
        .await
        .map_err(from_sqlx)?;
        Ok(extended.rows_affected() > 0)
    }

    /// Give it back now, so that the client can send the part again at once.
    pub async fn release(mut self) {
        release(&self.pools, self.upload_id, self.attempt_id, self.epoch).await;
        self.held = false;
    }

    /// End the upload together with the claim, because sending the part again would not help. If that fails, this gives
    /// the claim back.
    pub async fn refuse_upload(mut self) -> Result<(), ServiceError> {
        let refused = sqlx::query(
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
        .bind(self.upload_id.as_uuid())
        .bind(self.attempt_id)
        .bind(self.epoch)
        .execute(self.pools.system())
        .await;
        if let Err(err) = refused {
            self.release().await;
            return Err(from_sqlx(err));
        }
        self.held = false;
        Ok(())
    }

    /// Save a part. `false` if the claim was lost. Then nothing is saved.
    pub async fn save(mut self, part: NewPart<'_>) -> Result<bool, ServiceError> {
        let saved = self.save_in_tx(part).await?;
        // The upload has it no longer, or somebody else has taken it.
        self.held = false;
        Ok(saved)
    }

    async fn save_in_tx(&self, part: NewPart<'_>) -> Result<bool, ServiceError> {
        let mut tx = self.pools.begin_system_tx().await?;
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
        .bind(self.upload_id.as_uuid())
        .bind((self.part_number + 1) as i32)
        .bind(part.resolved_mime_type)
        .bind(part.filename.map(UploadFilename::as_str))
        .bind(part.sha256_checkpoint)
        .bind(part.computed_sha256.map(Sha256Hex::as_str))
        .bind(self.part_number as i32)
        .bind(self.attempt_id)
        .bind(self.epoch)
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
        .bind(self.upload_id.as_uuid())
        .bind(self.part_number as i32)
        .bind(part.etag)
        .bind(i64::try_from(part.plaintext_bytes).context("plaintext_bytes")?)
        .bind(i64::try_from(part.ciphertext_bytes).context("ciphertext_bytes")?)
        .execute(&mut *tx)
        .await
        .map_err(from_sqlx)?;
        tx.commit().await?;
        Ok(true)
    }
}

impl Drop for PartClaim {
    fn drop(&mut self) {
        if !self.held {
            return;
        }
        let pools = self.pools.clone();
        let (upload_id, attempt_id, epoch) = (self.upload_id, self.attempt_id, self.epoch);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(
                async move { release(&pools, upload_id, attempt_id, epoch).await }
                    .in_current_span(),
            );
        }
    }
}

async fn release(pools: &DbPools, upload_id: UploadUuid, attempt_id: Uuid, epoch: i64) {
    if let Err(err) = sqlx::query(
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
    .bind(upload_id.as_uuid())
    .bind(attempt_id)
    .bind(epoch)
    .execute(pools.system())
    .await
    {
        tracing::warn!(%upload_id, error = %err, "failed to give back the claim of a part");
    }
}
