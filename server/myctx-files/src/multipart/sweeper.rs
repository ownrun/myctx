#![expect(clippy::disallowed_methods, reason = "upload sessions live in mcp.*")]

use std::sync::Arc;
use std::time::Duration;

use myctx_core::error::AppError;
use myctx_core::{RowEntityUuid, RowValidated};
use myctx_types::{MultipartUploadStatus, UploadUuid};
use sqlx::Row as _;

use super::FileTransfers;
use super::session::reconcile_completing_via_footer;
use super::types::{
    FooterReconcileOutcome, MultipartSweepStats, SWEEPER_BATCH_LIMIT, UploadSessionRow,
    VerifiedSessionStore, is_definite_complete_rejection, load_completed_parts, parse_session_row,
};

/// A failed update leaves the row as it was, so a later sweep retries it.
fn rows_or_warn(
    upload_id: UploadUuid,
    updated: Result<sqlx::postgres::PgQueryResult, sqlx::Error>,
) -> u64 {
    match updated {
        Ok(done) => done.rows_affected(),
        Err(err) => {
            tracing::warn!(%upload_id, error = %err, "sweeper failed to record upload state");
            0
        }
    }
}

impl FileTransfers {
    /// 6. Run one complete pass of the 6-state multipart upload sweeper / reconciler
    ///    (RFC 0006 Section 4.1 Step 4).
    pub async fn run_sweeper_once(&self) -> Result<MultipartSweepStats, AppError> {
        let mut stats = MultipartSweepStats::default();

        // 1. Stale `initializing` (> 15m): no s3_upload_id stored -> `aborted`, clear encrypted_dek.
        let init_res = sqlx::query(
            "UPDATE mcp.blob_uploads
             SET status = 'aborted',
                 encrypted_dek = NULL,
                 updated_at = now()
             WHERE status = 'initializing'
               AND updated_at < now() - interval '15 minutes'",
        )
        .execute(self.pools.main_pool())
        .await
        .map_err(AppError::from_sqlx)?;
        stats.initializing_aborted = init_res.rows_affected();

        // 2. Expired `open` (`expires_at < now()`): `open -> abort_requested`, clearing nullable lease columns.
        let open_res = sqlx::query(
            "UPDATE mcp.blob_uploads
             SET status = 'abort_requested',
                 in_flight_part = NULL,
                 in_flight_attempt_id = NULL,
                 in_flight_until = NULL,
                 updated_at = now()
             WHERE status = 'open'
               AND expires_at < now()",
        )
        .execute(self.pools.main_pool())
        .await
        .map_err(AppError::from_sqlx)?;
        stats.open_expired = open_res.rows_affected();

        // 3. Stalled `completing` (> 15m): reconcile via CompleteMultipartUpload + authenticated 160B footer.
        self.sweep_stale_completing_sessions(&mut stats).await?;

        // 4. `object_committed` (stalled > 15m OR expired): reconcile under shared advisory lock.
        self.sweep_object_committed_sessions(&mut stats).await?;

        // 5. `abort_requested`: abort S3 MPU, verify `check_file_published == false` under
        //    advisory lock before deleting any possibly-assembled S3 object, preserve
        //    `abort_requested` on transient failure, and only then mark `aborted` (DEK = NULL).
        self.sweep_abort_requested_sessions(&mut stats).await?;

        // 6. Terminal pruning: delete `published` and `aborted` rows older than 7 days.
        let prune_res = sqlx::query(
            "DELETE FROM mcp.blob_uploads
             WHERE status IN ('published', 'aborted')
               AND updated_at < now() - interval '7 days'",
        )
        .execute(self.pools.main_pool())
        .await
        .map_err(AppError::from_sqlx)?;
        stats.terminal_pruned = prune_res.rows_affected();

        Ok(stats)
    }

    async fn sweep_stale_completing_sessions(
        &self,
        stats: &mut MultipartSweepStats,
    ) -> Result<(), AppError> {
        let completing_rows = sqlx::query(session_select_sql!(
            "WHERE status = 'completing'
               AND updated_at < now() - interval '15 minutes'
             ORDER BY updated_at ASC
             LIMIT $1"
        ))
        .bind(SWEEPER_BATCH_LIMIT)
        .fetch_all(self.pools.main_pool())
        .await
        .map_err(AppError::from_sqlx)?;

        for row in &completing_rows {
            let session = parse_session_row(row)?;
            self.reconcile_single_completing_session(&session, stats)
                .await;
        }
        Ok(())
    }

    async fn reconcile_single_completing_session(
        &self,
        session: &UploadSessionRow,
        stats: &mut MultipartSweepStats,
    ) {
        // Claim this stalled `completing` row before calling S3 so concurrent sweepers or
        // client retries cannot race on CompleteMultipartUpload -> NoSuchUpload -> abort.
        let claimed: Option<UploadUuid> = match sqlx::query(
            "UPDATE mcp.blob_uploads
             SET updated_at = now()
             WHERE id = $1
               AND status = 'completing'
               AND updated_at < now() - interval '15 minutes'
             RETURNING id",
        )
        .bind(session.id.as_uuid())
        .fetch_optional(self.pools.main_pool())
        .await
        {
            Ok(Some(row)) => match row.entity_uuid("id") {
                Ok(id) => Some(id),
                Err(err) => {
                    tracing::warn!(upload_id = %session.id, error = %err, "sweeper decoded invalid upload_id");
                    return;
                }
            },
            Ok(None) => None,
            Err(err) => {
                tracing::warn!(upload_id = %session.id, error = %err, "sweeper failed claiming completing row");
                return;
            }
        };
        if claimed.is_none() {
            return;
        }

        let Ok(VerifiedSessionStore {
            s3_store,
            store_id,
            gen_id,
            ..
        }) = self.resolve_verified_session_store(session, false)
        else {
            tracing::warn!(
                upload_id = %session.id,
                store = %session.store_name,
                "sweeper skipping completing session whose store/generation is not loaded"
            );
            return;
        };
        let parts = match load_completed_parts(self.pools.main_pool(), session.id).await {
            Ok(p) => p,
            Err(err) => {
                tracing::warn!(upload_id = %session.id, error = %err, "sweeper failed loading parts");
                return;
            }
        };
        let Some(ref s3_upload_id) = session.s3_upload_id else {
            return;
        };

        match s3_store
            .s3_client()
            .complete_multipart_upload(&session.s3_key, s3_upload_id, &parts)
            .await
        {
            Ok(out) => {
                let upd = sqlx::query(
                    "UPDATE mcp.blob_uploads
                     SET status = 'object_committed',
                         s3_etag = $2,
                         updated_at = now()
                     WHERE id = $1 AND status = 'completing'",
                )
                .bind(session.id.as_uuid())
                .bind(&out.etag)
                .execute(self.pools.main_pool())
                .await;
                stats.completing_reconciled_committed += rows_or_warn(session.id, upd);
            }
            Err(s3_err) if s3_err.is_no_such_upload() => {
                match reconcile_completing_via_footer(self, session, &s3_store, store_id, gen_id)
                    .await
                {
                    FooterReconcileOutcome::Matched { etag } => {
                        let updated = sqlx::query(
                            "UPDATE mcp.blob_uploads
                             SET status = 'object_committed',
                                 s3_etag = COALESCE($2, s3_etag),
                                 updated_at = now()
                             WHERE id = $1 AND status = 'completing'",
                        )
                        .bind(session.id.as_uuid())
                        .bind(etag.as_deref())
                        .execute(self.pools.main_pool())
                        .await;
                        stats.completing_reconciled_committed += rows_or_warn(session.id, updated);
                    }
                    FooterReconcileOutcome::ConfirmedAbsent => {
                        let updated = sqlx::query(
                            "UPDATE mcp.blob_uploads
                             SET status = 'abort_requested',
                                 updated_at = now()
                             WHERE id = $1 AND status = 'completing'",
                        )
                        .bind(session.id.as_uuid())
                        .execute(self.pools.main_pool())
                        .await;
                        stats.completing_aborted += rows_or_warn(session.id, updated);
                    }
                    FooterReconcileOutcome::Quarantine(reason) => {
                        tracing::error!(
                            upload_id = %session.id,
                            blob_id = %session.blob_id,
                            s3_key = %session.s3_key,
                            reason = %reason,
                            "CRITICAL: sweeper quarantined completing upload on authenticated EOF footer mismatch; leaving S3 object intact"
                        );
                        let updated = sqlx::query(
                            "UPDATE mcp.blob_uploads
                             SET status = 'aborted',
                                 encrypted_dek = NULL,
                                 updated_at = now()
                             WHERE id = $1 AND status = 'completing'",
                        )
                        .bind(session.id.as_uuid())
                        .execute(self.pools.main_pool())
                        .await;
                        stats.completing_quarantined += rows_or_warn(session.id, updated);
                    }
                    FooterReconcileOutcome::Transient(reason) => {
                        tracing::warn!(
                            upload_id = %session.id,
                            reason = %reason,
                            "sweeper preserving completing session across transient S3 error"
                        );
                    }
                }
            }
            Err(s3_err) if is_definite_complete_rejection(&s3_err) => {
                tracing::warn!(
                    upload_id = %session.id,
                    error = %s3_err,
                    "sweeper moving completing session to abort_requested after definite S3 4xx"
                );
                let updated = sqlx::query(
                    "UPDATE mcp.blob_uploads
                     SET status = 'abort_requested',
                         updated_at = now()
                     WHERE id = $1 AND status = 'completing'",
                )
                .bind(session.id.as_uuid())
                .execute(self.pools.main_pool())
                .await;
                stats.completing_aborted += rows_or_warn(session.id, updated);
            }
            Err(s3_err) => {
                tracing::warn!(
                    upload_id = %session.id,
                    error = %s3_err,
                    "sweeper preserving completing session across ambiguous/transient CompleteMultipartUpload error"
                );
            }
        }
    }

    async fn sweep_object_committed_sessions(
        &self,
        stats: &mut MultipartSweepStats,
    ) -> Result<(), AppError> {
        let committed_rows = sqlx::query(session_select_sql!(
            "WHERE status = 'object_committed'
               AND (expires_at < now() OR updated_at < now() - interval '15 minutes')
             ORDER BY updated_at ASC
             LIMIT $1"
        ))
        .bind(SWEEPER_BATCH_LIMIT)
        .fetch_all(self.pools.main_pool())
        .await
        .map_err(AppError::from_sqlx)?;

        for row in &committed_rows {
            let session = parse_session_row(row)?;
            let reconcile_res: Result<(), AppError> = async {
                let mut tx = self.pools.main_pool().begin().await?;
                sqlx::query(
                    "SELECT pg_advisory_xact_lock(
                       hashtextextended('myctx:blob_upload:' || $1::text, 0)
                     )",
                )
                .bind(session.file_id.to_string())
                .execute(&mut *tx)
                .await?;

                let locked = sqlx::query(
                    "SELECT status, (expires_at < now()) AS is_expired
                     FROM mcp.blob_uploads
                     WHERE id = $1
                     FOR UPDATE",
                )
                .bind(session.id.as_uuid())
                .fetch_optional(&mut *tx)
                .await?;
                let Some(locked) = locked else {
                    tx.commit().await?;
                    return Ok(());
                };
                let cur_status: MultipartUploadStatus = locked.validated("status")?;
                let cur_expired: bool = locked.get("is_expired");
                if cur_status != MultipartUploadStatus::ObjectCommitted {
                    tx.commit().await?;
                    return Ok(());
                }

                let is_published: bool = sqlx::query_scalar("SELECT mcp.check_file_published($1)")
                    .bind(session.file_id.as_uuid())
                    .fetch_one(&mut *tx)
                    .await?;

                if is_published {
                    let r = sqlx::query(
                        "UPDATE mcp.blob_uploads
                         SET status = 'published',
                             encrypted_dek = NULL,
                             updated_at = now()
                         WHERE id = $1 AND status = 'object_committed'",
                    )
                    .bind(session.id.as_uuid())
                    .execute(&mut *tx)
                    .await?;
                    tx.commit().await?;
                    stats.object_committed_published += r.rows_affected();
                } else if cur_expired {
                    // Durably commit `abort_requested` under the advisory lock BEFORE any
                    // destructive S3 `DeleteObject`, fencing out late publishers!
                    let r = sqlx::query(
                        "UPDATE mcp.blob_uploads
                         SET status = 'abort_requested',
                             updated_at = now()
                         WHERE id = $1 AND status = 'object_committed'",
                    )
                    .bind(session.id.as_uuid())
                    .execute(&mut *tx)
                    .await?;
                    tx.commit().await?;
                    stats.object_committed_expired_to_abort += r.rows_affected();
                } else {
                    // Active within TTL and not yet published: leave `object_committed` for client retry. The
                    // next pass looks at others first.
                    sqlx::query("UPDATE mcp.blob_uploads SET updated_at = now() WHERE id = $1")
                        .bind(session.id.as_uuid())
                        .execute(&mut *tx)
                        .await?;
                    tx.commit().await?;
                }
                Ok(())
            }
            .await;

            if let Err(err) = reconcile_res {
                // Unknown DB outcome: NEVER delete the S3 object; preserve `object_committed`.
                tracing::warn!(
                    upload_id = %session.id,
                    error = %err,
                    "sweeper failed reconciling object_committed session; preserving object"
                );
            }
        }
        Ok(())
    }

    async fn sweep_abort_requested_sessions(
        &self,
        stats: &mut MultipartSweepStats,
    ) -> Result<(), AppError> {
        let abort_rows = sqlx::query(session_select_sql!(
            "WHERE status = 'abort_requested'
             ORDER BY updated_at ASC
             LIMIT $1"
        ))
        .bind(SWEEPER_BATCH_LIMIT)
        .fetch_all(self.pools.main_pool())
        .await
        .map_err(AppError::from_sqlx)?;

        for row in &abort_rows {
            let session = parse_session_row(row)?;
            // One that cannot be cleaned up now goes to the end of the line.
            sqlx::query(
                "UPDATE mcp.blob_uploads SET updated_at = now() WHERE id = $1 AND status = 'abort_requested'",
            )
            .bind(session.id.as_uuid())
            .execute(self.pools.main_pool())
            .await
            .map_err(AppError::from_sqlx)?;
            self.cleanup_single_abort_requested_session(&session, stats)
                .await;
        }
        Ok(())
    }

    async fn cleanup_single_abort_requested_session(
        &self,
        session: &UploadSessionRow,
        stats: &mut MultipartSweepStats,
    ) {
        let s3_store = self
            .registry
            .as_ref()
            .and_then(|reg| reg.s3_store(&session.store_name));
        let Some(s3_store) = s3_store else {
            tracing::warn!(
                upload_id = %session.id,
                store = %session.store_name,
                "sweeper deferring abort_requested session because store is not configured"
            );
            stats.abort_requested_deferred += 1;
            return;
        };

        // Step 5a: Abort multipart upload if an s3_upload_id exists (tolerates NoSuchUpload).
        if let Some(ref s3_upload_id) = session.s3_upload_id
            && let Err(err) = s3_store
                .s3_client()
                .abort_multipart_upload(&session.s3_key, s3_upload_id)
                .await
        {
            tracing::warn!(
                upload_id = %session.id,
                error = %err,
                "sweeper AbortMultipartUpload failed; preserving abort_requested"
            );
            stats.abort_requested_deferred += 1;
            return;
        }

        // Step 5b: If an object may have been assembled (`s3_etag IS NOT NULL` or all parts
        // were uploaded), confirm `status = 'abort_requested'` is durably committed and
        // `mcp.check_file_published == false` under `pg_advisory_xact_lock` BEFORE DeleteObject.
        let may_have_assembled =
            session.s3_etag.is_some() || session.next_part_number > session.total_parts;
        if may_have_assembled {
            let check_res: Result<Option<bool>, AppError> = async {
                let mut tx = self.pools.main_pool().begin().await?;
                sqlx::query(
                    "SELECT pg_advisory_xact_lock(
                       hashtextextended('myctx:blob_upload:' || $1::text, 0)
                     )",
                )
                .bind(session.file_id.to_string())
                .execute(&mut *tx)
                .await?;

                let cur_status =
                    sqlx::query("SELECT status FROM mcp.blob_uploads WHERE id = $1 FOR UPDATE")
                        .bind(session.id.as_uuid())
                        .fetch_optional(&mut *tx)
                        .await?
                        .map(|row| row.validated::<MultipartUploadStatus>("status"))
                        .transpose()?;
                if cur_status != Some(MultipartUploadStatus::AbortRequested) {
                    tx.commit().await?;
                    return Ok(None);
                }

                let is_published: bool = sqlx::query_scalar("SELECT mcp.check_file_published($1)")
                    .bind(session.file_id.as_uuid())
                    .fetch_one(&mut *tx)
                    .await?;
                if is_published {
                    sqlx::query(
                        "UPDATE mcp.blob_uploads
                         SET status = 'published',
                             encrypted_dek = NULL,
                             updated_at = now()
                         WHERE id = $1 AND status = 'abort_requested'",
                    )
                    .bind(session.id.as_uuid())
                    .execute(&mut *tx)
                    .await?;
                    tx.commit().await?;
                    return Ok(Some(true));
                }
                tx.commit().await?;
                Ok(Some(false))
            }
            .await;

            match check_res {
                Ok(Some(false)) => {
                    if let Err(err) = s3_store.s3_client().delete_object(&session.s3_key).await {
                        tracing::warn!(
                            upload_id = %session.id,
                            s3_key = %session.s3_key,
                            error = %err,
                            "sweeper DeleteObject failed; preserving abort_requested"
                        );
                        stats.abort_requested_deferred += 1;
                        return;
                    }
                }
                Ok(Some(true)) => {
                    // File is published in context.record_versions -> NEVER delete S3 object!
                    stats.object_committed_published += 1;
                    return;
                }
                Ok(None) => return,
                Err(err) => {
                    tracing::warn!(
                        upload_id = %session.id,
                        error = %err,
                        "sweeper check_file_published failed; preserving abort_requested"
                    );
                    stats.abort_requested_deferred += 1;
                    return;
                }
            }
        }

        // Step 5c: Cleanup succeeded -> mark terminal `aborted` and clear `encrypted_dek`.
        match sqlx::query(
            "UPDATE mcp.blob_uploads
             SET status = 'aborted',
                 encrypted_dek = NULL,
                 updated_at = now()
             WHERE id = $1 AND status = 'abort_requested'",
        )
        .bind(session.id.as_uuid())
        .execute(self.pools.main_pool())
        .await
        {
            Ok(r) => stats.abort_requested_finalized += r.rows_affected(),
            Err(err) => {
                tracing::warn!(
                    upload_id = %session.id,
                    error = %err,
                    "sweeper failed finalizing aborted status"
                );
                stats.abort_requested_deferred += 1;
            }
        }
    }

    /// Background sweeper loop for `myctx worker` (runs `run_sweeper_once` on `interval`
    /// until `shutdown_rx` signals `true`).
    pub async fn run_background_sweeper(
        self: Arc<Self>,
        interval: Duration,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    match self.run_sweeper_once().await {
                        Ok(stats) if stats != MultipartSweepStats::default() => {
                            tracing::info!(?stats, "multipart upload sweeper pass completed");
                        }
                        Ok(_) => {}
                        Err(err) => {
                            tracing::warn!(error = %err, "multipart upload sweeper pass failed");
                        }
                    }
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    }
}
