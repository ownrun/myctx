//! Finish or clean up the uploads in parts that nobody works on any more.

use std::sync::Arc;
use std::time::Duration;

use myctx_blobs::multipart_uploads::FinishUploadOutcome;
use myctx_database::ServiceError;
use myctx_database::maintenance::{self, Operation};
use myctx_database::transfers::multipart::complete::{Settled, Unpublished, settle_session};
use myctx_database::transfers::multipart::sweep::{
    abort_stale_reservations, claim_stale_completing, expire_completing_session,
    expire_open_sessions, find_abort_requested, find_stale_committed, find_stale_completing,
    postpone_abort, prune_ended_sessions,
};
use myctx_database::transfers::multipart::{
    UploadSession, load_session_parts, note_session_aborted,
};
use myctx_types::{MultipartUploadStatus, UploadUuid};
use tokio::sync::watch;

use crate::FileTransfers;
use crate::error::{TransferError, UploadError};
use crate::multipart::completed_parts;

/// How many uploads of each kind one pass looks at.
const SWEEPER_BATCH_LIMIT: i64 = 100;

/// Counters reported by a single execution of [`crate::FileTransfers::run_sweeper_once`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultipartSweepStats {
    pub initializing_aborted: u64,
    pub open_expired: u64,
    pub completing_reconciled_committed: u64,
    pub completing_aborted: u64,
    pub completing_quarantined: u64,
    pub object_committed_published: u64,
    pub object_committed_expired_to_abort: u64,
    pub abort_requested_finalized: u64,
    pub abort_requested_deferred: u64,
    pub terminal_pruned: u64,
}

/// A failed update leaves the row as it was, so a later sweep retries it.
fn count_or_warn(upload_id: UploadUuid, saved: Result<bool, ServiceError>) -> u64 {
    match saved {
        Ok(changed) => u64::from(changed),
        Err(err) => {
            tracing::warn!(%upload_id, error = %format!("{:#}", anyhow::Error::from(err)), "sweeper failed to record upload state");
            0
        }
    }
}

fn stopping(stop: Option<&watch::Receiver<bool>>) -> bool {
    stop.is_some_and(|rx| *rx.borrow() || rx.has_changed().is_err())
}

impl FileTransfers {
    /// Looks once at the uploads that nobody works on any more, and finishes them or cleans them up. One pass takes only
    /// some of those that need S3, and the next pass takes more.
    pub async fn run_sweeper_once(&self) -> anyhow::Result<MultipartSweepStats> {
        self.sweep(None).await
    }

    async fn sweep(
        &self,
        stop: Option<&watch::Receiver<bool>>,
    ) -> anyhow::Result<MultipartSweepStats> {
        let pass = self.sweep_claimed(stop);
        Ok(self
            .pools
            .maintenance()
            .try_run(Operation::Expiry, Box::pin(pass))
            .await?
            .unwrap_or_default())
    }

    async fn sweep_claimed(
        &self,
        stop: Option<&watch::Receiver<bool>>,
    ) -> anyhow::Result<MultipartSweepStats> {
        let mut stats = MultipartSweepStats::default();
        // Let each started transaction or store request settle before releasing the claim.
        if !stopping(stop) {
            stats.initializing_aborted = abort_stale_reservations(&self.pools).await?;
        }
        if !stopping(stop) {
            stats.open_expired = expire_open_sessions(&self.pools).await?;
        }
        if !stopping(stop) {
            self.sweep_stale_completing_sessions(&mut stats, stop)
                .await?;
        }
        if !stopping(stop) {
            self.sweep_object_committed_sessions(&mut stats, stop)
                .await?;
        }
        if !stopping(stop) {
            self.sweep_abort_requested_sessions(&mut stats, stop)
                .await?;
        }
        if !stopping(stop) {
            stats.terminal_pruned = prune_ended_sessions(&self.pools).await?;
        }
        Ok(stats)
    }

    async fn sweep_stale_completing_sessions(
        &self,
        stats: &mut MultipartSweepStats,
        stop: Option<&watch::Receiver<bool>>,
    ) -> Result<(), ServiceError> {
        let sessions = find_stale_completing(&self.pools, SWEEPER_BATCH_LIMIT).await?;

        for session in sessions {
            if stopping(stop) {
                break;
            }
            self.reconcile_single_completing_session(&session, stats)
                .await;
        }
        Ok(())
    }

    async fn reconcile_single_completing_session(
        &self,
        session: &UploadSession,
        stats: &mut MultipartSweepStats,
    ) {
        // Claim this stalled `completing` row before calling S3 so concurrent sweepers or
        // client retries cannot race on CompleteMultipartUpload -> NoSuchUpload -> abort.
        match claim_stale_completing(&self.pools, session.id).await {
            Ok(true) => {}
            Ok(false) => return,
            Err(err) => {
                tracing::warn!(upload_id = %session.id, error = %format!("{:#}", anyhow::Error::from(err)), "sweeper failed claiming completing row");
                return;
            }
        }

        let upload = match self.resume_session_upload(session, false) {
            Ok(upload) => upload,
            Err(err) => {
                // `resume_session_upload` has logged the other causes.
                if let UploadError::Transfer(err) = err {
                    tracing::warn!(
                        upload_id = %session.id,
                        store = %session.store_name,
                        error = %format!("{:#}", anyhow::Error::from(err)),
                        "sweeper cannot finish an upload"
                    );
                }
                self.end_expired_completing_session(session.id, stats).await;
                return;
            }
        };
        let parts = match load_session_parts(&self.pools, session.id)
            .await
            .map_err(TransferError::from)
            .and_then(completed_parts)
        {
            Ok(p) => p,
            Err(err) => {
                tracing::warn!(upload_id = %session.id, error = %format!("{:#}", anyhow::Error::from(err)), "sweeper failed loading parts");
                return;
            }
        };
        let (outcome, saved) = self.finish_in_s3(session, &upload, &parts).await;
        let changed = count_or_warn(session.id, saved);
        match outcome {
            FinishUploadOutcome::Stored { .. } => stats.completing_reconciled_committed += changed,
            FinishUploadOutcome::Absent => stats.completing_aborted += changed,
            FinishUploadOutcome::Damaged(_) => stats.completing_quarantined += changed,
            FinishUploadOutcome::Rejected(s3_err) => {
                tracing::warn!(
                    upload_id = %session.id,
                    error = %format!("{:#}", anyhow::Error::from(s3_err)),
                    "sweeper ends an upload: S3 can never join its parts"
                );
                stats.completing_aborted += changed;
            }
            FinishUploadOutcome::Unchecked(s3_err)
            | FinishUploadOutcome::NotFinished(s3_err)
            | FinishUploadOutcome::Uncertain(s3_err) => {
                tracing::warn!(
                    upload_id = %session.id,
                    error = %format!("{:#}", anyhow::Error::from(s3_err)),
                    "sweeper could not finish completing session; it tries again until the upload expires"
                );
                self.end_expired_completing_session(session.id, stats).await;
            }
        }
    }

    /// An error that never passes would keep the upload forever, and it counts in the limit of open uploads.
    async fn end_expired_completing_session(
        &self,
        upload_id: UploadUuid,
        stats: &mut MultipartSweepStats,
    ) {
        let updated = expire_completing_session(&self.pools, upload_id).await;
        stats.completing_aborted += count_or_warn(upload_id, updated);
    }

    async fn sweep_object_committed_sessions(
        &self,
        stats: &mut MultipartSweepStats,
        stop: Option<&watch::Receiver<bool>>,
    ) -> Result<(), ServiceError> {
        let sessions = find_stale_committed(&self.pools, SWEEPER_BATCH_LIMIT).await?;

        for session in sessions {
            if stopping(stop) {
                break;
            }
            // `abort_requested` is durable BEFORE any destructive S3 `DeleteObject`, fencing out late
            // publishers. An active one stays for a retry of the client.
            match settle_session(&self.pools, &session, Unpublished::RequestAbortIfExpired).await {
                Ok(Some(Settled {
                    before: MultipartUploadStatus::ObjectCommitted,
                    now,
                })) => match now {
                    MultipartUploadStatus::Published => stats.object_committed_published += 1,
                    MultipartUploadStatus::AbortRequested => {
                        stats.object_committed_expired_to_abort += 1;
                    }
                    _ => {}
                },
                Ok(_) => {}
                // Unknown DB outcome: NEVER delete the S3 object; preserve `object_committed`.
                Err(err) => tracing::warn!(
                    upload_id = %session.id,
                    error = %format!("{:#}", anyhow::Error::from(err)),
                    "sweeper failed reconciling object_committed session; preserving object"
                ),
            }
        }
        Ok(())
    }

    async fn sweep_abort_requested_sessions(
        &self,
        stats: &mut MultipartSweepStats,
        stop: Option<&watch::Receiver<bool>>,
    ) -> anyhow::Result<()> {
        let sessions = find_abort_requested(&self.pools, SWEEPER_BATCH_LIMIT).await?;

        for session in sessions {
            if stopping(stop) {
                break;
            }
            // One that cannot be cleaned up now goes to the end of the line.
            if let Err(err) = postpone_abort(&self.pools, session.id).await {
                maintenance::check().await?;
                tracing::warn!(
                    upload_id = %session.id,
                    error = %format!("{:#}", anyhow::Error::from(err)),
                    "sweeper could not postpone an abort_requested session; the next pass takes it"
                );
                stats.abort_requested_deferred += 1;
                continue;
            }
            self.cleanup_single_abort_requested_session(&session, stats, stop)
                .await?;
        }
        Ok(())
    }

    async fn cleanup_single_abort_requested_session(
        &self,
        session: &UploadSession,
        stats: &mut MultipartSweepStats,
        stop: Option<&watch::Receiver<bool>>,
    ) -> anyhow::Result<()> {
        let Some(upload_store) = self.multipart_upload_store(&session.store_name) else {
            tracing::warn!(
                upload_id = %session.id,
                store = %session.store_name,
                "sweeper deferring abort_requested session because store is not configured"
            );
            stats.abort_requested_deferred += 1;
            return Ok(());
        };

        match settle_session(&self.pools, session, Unpublished::Keep).await {
            Ok(Some(Settled {
                before: MultipartUploadStatus::AbortRequested,
                now: MultipartUploadStatus::AbortRequested,
            })) => {}
            Ok(Some(Settled {
                now: MultipartUploadStatus::Published,
                ..
            })) => {
                stats.object_committed_published += 1;
                return Ok(());
            }
            _ => {
                stats.abort_requested_deferred += 1;
                return Ok(());
            }
        }
        if stopping(stop) {
            return Ok(());
        }
        crate::gc::recorded(
            &session.store_name,
            Some(session.upload.store_id),
            stop,
            async {
                // Step 5a: Abort multipart upload if an s3_upload_id exists (tolerates NoSuchUpload).
                if let Some(ref s3_upload_id) = session.upload.s3_upload_id
                    && let Err(err) = upload_store
                        .abort_upload(&session.upload.s3_key, s3_upload_id)
                        .await
                {
                    tracing::warn!(
                        upload_id = %session.id,
                        error = %format!("{:#}", anyhow::Error::from(err)),
                        "sweeper AbortMultipartUpload failed; preserving abort_requested"
                    );
                    stats.abort_requested_deferred += 1;
                    // Only a definite refusal lets this pass proceed to the next upload.
                    return maintenance::check().await;
                }

                // Step 5b: If all parts were sent, S3 may have joined them. So check under the lock of the upload that it is still
                // `abort_requested` and that nobody published the file, BEFORE the object is deleted.
                if session.all_parts_sent() {
                    if stopping(stop) {
                        return Ok(());
                    }
                    let settled = settle_session(&self.pools, session, Unpublished::Keep).await;
                    match settled {
                        Ok(Some(Settled {
                            before: MultipartUploadStatus::AbortRequested,
                            now: MultipartUploadStatus::AbortRequested,
                        })) => {
                            if let Err(err) = upload_store
                                .delete_uploaded_object(&session.upload.s3_key)
                                .await
                            {
                                tracing::warn!(
                                    upload_id = %session.id,
                                    s3_key = %session.upload.s3_key,
                                    error = %format!("{:#}", anyhow::Error::from(err)),
                                    "sweeper DeleteObject failed; preserving abort_requested"
                                );
                                stats.abort_requested_deferred += 1;
                                return maintenance::check().await;
                            }
                        }
                        Ok(Some(Settled {
                            before: MultipartUploadStatus::AbortRequested,
                            ..
                        })) => {
                            // The file is published, so its object in S3 must stay.
                            stats.object_committed_published += 1;
                            return Ok(());
                        }
                        Ok(_) => return Ok(()),
                        Err(err) => {
                            tracing::warn!(
                                upload_id = %session.id,
                                error = %format!("{:#}", anyhow::Error::from(err)),
                                "sweeper check_file_published failed; preserving abort_requested"
                            );
                            stats.abort_requested_deferred += 1;
                            return Ok(());
                        }
                    }
                }

                // Step 5c: Cleanup succeeded -> mark terminal `aborted` and clear `encrypted_dek`.
                match note_session_aborted(&self.pools, session.id).await {
                    Ok(aborted) => stats.abort_requested_finalized += u64::from(aborted),
                    Err(err) => {
                        tracing::warn!(
                            upload_id = %session.id,
                            error = %format!("{:#}", anyhow::Error::from(err)),
                            "sweeper failed finalizing aborted status"
                        );
                        stats.abort_requested_deferred += 1;
                    }
                }
                Ok(())
            },
        )
        .await?
    }

    /// Finish the current request on shutdown, without starting another upload.
    pub async fn run_background_sweeper(
        self: Arc<Self>,
        interval: Duration,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        while !stopping(Some(&shutdown_rx)) {
            tokio::select! {
                _ = ticker.tick() => {
                    match self.sweep(Some(&shutdown_rx)).await {
                        Ok(stats) if stats != MultipartSweepStats::default() => {
                            tracing::info!(?stats, "multipart upload sweeper pass completed");
                        }
                        Ok(_) => {}
                        Err(err) => {
                            tracing::warn!(error = %format!("{err:#}"), "multipart upload sweeper pass failed");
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
