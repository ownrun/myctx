//! Store handles opened before a clean-up can change the database.
use std::collections::BTreeMap;
use std::time::Duration;

use myctx_types::{StoreId, StoreKind, StoreName};

use crate::{BlobStoreGc, LocalEncryptedGcStore, LocalPlaintextBlobStore, S3EncryptedGcStore};

pub enum PreparedGcStore {
    LocalPlaintext(LocalPlaintextBlobStore),
    LocalEncrypted(Box<LocalEncryptedGcStore>),
    S3Encrypted(Box<S3EncryptedGcStore>),
}

impl PreparedGcStore {
    pub fn store_type(&self) -> StoreKind {
        match self {
            Self::LocalPlaintext(_) => StoreKind::Local,
            Self::LocalEncrypted(_) => StoreKind::LocalEncrypted,
            Self::S3Encrypted(_) => StoreKind::S3,
        }
    }

    pub fn as_gc(&self) -> &dyn BlobStoreGc {
        match self {
            Self::LocalPlaintext(s) => s,
            Self::LocalEncrypted(s) => s.as_ref(),
            Self::S3Encrypted(s) => s.as_ref(),
        }
    }
}

/// A clean-up whose settings are right and whose stores are open. Nothing is deleted yet.
pub struct OpenedGc {
    pub ids: BTreeMap<StoreName, Option<StoreId>>,
    pub dry_run: bool,
    pub effective_grace: Duration,
    pub stores: Vec<(StoreName, PreparedGcStore)>,
}

use std::sync::Arc;

use futures_util::future::BoxFuture;
use serde_json::{Value, json};
use uuid::Uuid;

/// An online sweep commits its intent before contacting the store. Standalone store
/// tests and offline tools can use the store without opening a database.
pub trait Journal: Send + Sync {
    fn start(&self, targets: Value) -> BoxFuture<'_, anyhow::Result<Uuid>>;
    fn finish(&self, id: Uuid, keys: Vec<String>) -> BoxFuture<'_, anyhow::Result<()>>;
}

tokio::task_local! {
    static LOG: Arc<dyn Journal>;
}

pub async fn recorded<T>(log: Arc<dyn Journal>, work: impl Future<Output = T>) -> T {
    LOG.scope(log, work).await
}

pub(crate) fn journal() -> Option<Arc<dyn Journal>> {
    LOG.try_with(Arc::clone).ok()
}

pub(crate) struct Request(Option<(Arc<dyn Journal>, Uuid)>);
impl Request {
    pub(crate) async fn start(
        log: Option<Arc<dyn Journal>>,
        targets: Value,
    ) -> anyhow::Result<Self> {
        let Some(log) = log else {
            return Ok(Self(None));
        };
        let id = log.start(targets).await?;
        Ok(Self(Some((log, id))))
    }
    pub(crate) async fn finish(self, keys: Vec<String>) -> anyhow::Result<()> {
        if let Some((log, id)) = self.0 {
            log.finish(id, keys).await?;
        }
        Ok(())
    }
}

/// Called on a blocking thread, once per unlink. The unlink returning is a definite result.
pub(crate) fn unlink<T>(
    log: Option<Arc<dyn Journal>>,
    path: &std::path::Path,
    modified: Option<std::time::SystemTime>,
    work: impl FnOnce() -> T,
) -> anyhow::Result<T> {
    let Some(log) = log else {
        return Ok(work());
    };
    let key = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF8 file path"))?
        .to_owned();
    let rt = tokio::runtime::Handle::current();
    let id = rt.block_on(log.start(json!({(key.clone()):{"path":path,"modified":modified}})))?;
    let outcome = work();
    rt.block_on(log.finish(id, vec![key]))?;
    Ok(outcome)
}
