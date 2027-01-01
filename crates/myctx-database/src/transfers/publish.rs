//! Make a file from contents that a store has just written, in one transaction with the access checks.
use myctx_caller::{Caller, ServiceError};
use myctx_sealing::Keys;
use myctx_types::{BlobPutResult, VersionUuid};
use uuid::Uuid;

use crate::db::DbPools;
use crate::from_sqlx;
use crate::records::files::contents::{NewContents, UploadedFileResult, add_blob, add_contents};
use crate::transfers::links::{LinkAttempt, spend_link};
use crate::tx::UserTx;

/// The link that an upload came through.
pub struct UploadLink {
    pub attempt: LinkAttempt,
    /// The same as when the link was made.
    pub target: Option<Uuid>,
}

/// Save an upload that came in one request. This uses up its link, if it has one.
pub async fn publish_upload(
    pools: &DbPools,
    keys: &Keys,
    caller: &Caller,
    new: NewContents,
    blob: BlobPutResult,
    link: Option<UploadLink>,
) -> Result<UploadedFileResult, ServiceError> {
    let keys = keys.clone();
    // The contents are stored already, so this gets more time than other work.
    pools
        .with_file_timeout()
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                if let Some(UploadLink { attempt, target }) = link {
                    spend_link(tx, target, attempt).await?;
                }
                publish_version(tx, new, blob, VersionUuid::now_v7(), &keys).await
            })
        })
        .await
}

/// As [`publish_upload`], for an upload in parts. It has reserved the ID of the `version`, and its lock keeps the
/// sweeper from deleting the contents while they are published. `None` if the upload has ended meanwhile.
pub async fn publish_multipart_upload(
    pools: &DbPools,
    keys: &Keys,
    caller: &Caller,
    new: NewContents,
    blob: BlobPutResult,
    version: VersionUuid,
) -> Result<Option<UploadedFileResult>, ServiceError> {
    // The contents are stored already, so this gets more time than other work.
    let mut tx = pools.with_file_timeout().begin_write_tx(caller).await?;
    let published = publish_in_tx(&mut tx, new, blob, version, keys).await;
    if let Ok(Some(_)) = published {
        tx.commit().await?;
    } else {
        // Not only when it is dropped, because the caller takes the same lock next.
        tx.rollback_or_log().await;
    }
    published
}

async fn publish_in_tx(
    tx: &mut UserTx,
    new: NewContents,
    blob: BlobPutResult,
    version: VersionUuid,
    keys: &Keys,
) -> Result<Option<UploadedFileResult>, ServiceError> {
    tx.lock(&upload_lock(version), 0).await?;
    let publishable: bool = sqlx::query_scalar("SELECT context.assert_upload_publishable($1, $2)")
        .bind(version.as_uuid())
        .bind(blob.blob_ref.to_uri())
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    if !publishable {
        return Ok(None);
    }
    let published = publish_version(tx, new, blob, version, keys).await?;
    // The emptied trash can have ended the upload since, and then the server deletes its object.
    let is_published: bool = sqlx::query_scalar("SELECT context.note_upload_published($1, $2)")
        .bind(version.as_uuid())
        .bind(published.version_id.as_uuid())
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    Ok(is_published.then_some(published))
}

async fn publish_version(
    tx: &mut UserTx,
    new: NewContents,
    blob: BlobPutResult,
    version: VersionUuid,
    keys: &Keys,
) -> Result<UploadedFileResult, ServiceError> {
    add_blob(tx, &blob).await?;
    add_contents(tx, new, version, blob.sha256_hex, blob.size_bytes, keys).await
}

/// The name of the lock for publishing or removing what an upload in parts stored. `myctx-admin` takes it too.
pub fn upload_lock(version: VersionUuid) -> String {
    format!("myctx:blob_upload:{version}")
}
