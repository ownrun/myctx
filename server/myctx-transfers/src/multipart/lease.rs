use myctx_caller::ServiceError;
use myctx_database::db::DbPools;
use myctx_database::transfers::multipart::part::{PartClaim, extend_claim, release_claim};
use myctx_types::UploadUuid;

/// The claim of one request on the next part, which is given back in the background when this is dropped, for example
/// when the client disconnects.
pub(super) struct PartLease {
    pools: DbPools,
    upload_id: UploadUuid,
    pub(super) claim: PartClaim,
    active: bool,
}

impl PartLease {
    pub(super) fn new(pools: DbPools, upload_id: UploadUuid, claim: PartClaim) -> Self {
        Self {
            pools,
            upload_id,
            claim,
            active: true,
        }
    }

    /// Returns `false` if the lease was lost.
    pub(super) async fn extend(&self) -> Result<bool, ServiceError> {
        extend_claim(&self.pools, self.claim).await
    }

    /// Give it back now, so that the client can send the part again at once.
    pub(super) async fn release(mut self) {
        release(&self.pools, self.upload_id, self.claim).await;
        self.active = false;
    }

    /// The row no longer has the lease.
    pub(super) fn forget(mut self) {
        self.active = false;
    }
}

impl Drop for PartLease {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let pools = self.pools.clone();
        let (upload_id, claim) = (self.upload_id, self.claim);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move { release(&pools, upload_id, claim).await });
        }
    }
}

async fn release(pools: &DbPools, upload_id: UploadUuid, claim: PartClaim) {
    if let Err(err) = release_claim(pools, claim).await {
        tracing::warn!(%upload_id, error = %err, "failed releasing fenced multipart upload lease");
    }
}
