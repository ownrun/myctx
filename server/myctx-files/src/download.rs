use myctx_core::config::DbRole;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::AppError;
use sqlx::Row;
use uuid::Uuid;

use crate::{FilesState, TransferSlot};

/// Read legacy inline `vault.files.data` bytes via the dedicated `file` pool under RLS.
pub async fn load_legacy_inline_file_bytes(
    pools: &DbPools,
    tx_ctx: &TxContext,
    file_id: Uuid,
) -> Result<Option<Vec<u8>>, AppError> {
    pools
        .with_file_user_tx(tx_ctx, move |tx| {
            Box::pin(async move {
                sqlx::query_scalar::<_, Vec<u8>>(
                    "SELECT data FROM vault.files WHERE id = $1 AND archived_at IS NULL AND data IS NOT NULL",
                )
                .bind(file_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)
            })
        })
        .await
}

/// Only a superseded version of the given attachment may be read here.
pub async fn load_inline_file_version(
    pools: &DbPools,
    tx_ctx: &TxContext,
    file_id: Uuid,
    current: Uuid,
) -> Result<Option<Vec<u8>>, AppError> {
    pools
        .with_file_user_tx(tx_ctx, move |tx| {
            Box::pin(async move {
                sqlx::query_scalar::<_, Vec<u8>>(
                    "SELECT f.data FROM vault.files f JOIN vault.files h
                       ON coalesce(f.attachment_id,f.id)=coalesce(h.attachment_id,h.id)
                     WHERE f.id=$1 AND h.id=$2 AND f.superseded AND h.archived_at IS NULL
                       AND f.data IS NOT NULL AND context.has_scope('console:full')",
                )
                .bind(file_id)
                .bind(current)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)
            })
        })
        .await
}

pub async fn load_inline_file_preview(
    pools: &DbPools,
    tx_ctx: &TxContext,
    file_id: Uuid,
    limit: i32,
) -> Result<Option<(Vec<u8>, u64)>, AppError> {
    pools
        .with_file_user_tx(tx_ctx, move |tx| {
            Box::pin(async move {
                let row = sqlx::query_as::<_, (Vec<u8>, i64)>(
                    "SELECT substring(data FROM 1 FOR $2::integer) AS chunk,
                            octet_length(data)::bigint AS total_bytes
                     FROM vault.files
                     WHERE id = $1::uuid AND archived_at IS NULL AND data IS NOT NULL",
                )
                .bind(file_id)
                .bind(limit)
                .fetch_optional(&mut **tx)
                .await?;
                Ok(row.map(|(chunk, total)| (chunk, total.max(0) as u64)))
            })
        })
        .await
}

pub struct DownloadMetadata {
    pub filename: String,
    pub mime_type: String,
    pub external_uri: Option<String>,
    pub has_data: bool,
    pub size_bytes: Option<i64>,
    pub external_size_bytes: Option<i64>,
    pub checksum: String,
}

pub struct RedeemedFile {
    pub file_id: Uuid,
    pub db_role: DbRole,
    pub filename: String,
    pub mime_type: String,
    pub data: Option<Vec<u8>>,
    pub external_uri: Option<String>,
    pub external_size_bytes: Option<i64>,
    pub checksum: String,
    pub slot: TransferSlot,
}

impl FilesState {
    pub async fn active_file_exists(
        &self,
        tx_ctx: &TxContext,
        file_id: Uuid,
    ) -> Result<bool, AppError> {
        self.pools
            .with_user_tx(tx_ctx, move |tx| {
                Box::pin(async move {
                    Ok(sqlx::query_scalar(
                        "SELECT EXISTS(SELECT 1 FROM vault.active_files WHERE id = $1)",
                    )
                    .bind(file_id)
                    .fetch_one(&mut **tx)
                    .await?)
                })
            })
            .await
    }

    pub async fn download_metadata(
        &self,
        tx_ctx: &TxContext,
        file_id: Uuid,
    ) -> Result<Option<DownloadMetadata>, AppError> {
        self.pools
            .with_user_tx(tx_ctx, move |tx| {
                Box::pin(async move {
                    let row = sqlx::query(
                        "SELECT
                       filename,
                       mime_type,
                       external_uri,
                       (data IS NOT NULL) AS has_data,
                       size_bytes::BIGINT AS size_bytes,
                       external_size_bytes,
                       checksum
                     FROM vault.files
                     WHERE id = $1 AND archived_at IS NULL",
                    )
                    .bind(file_id)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    let Some(r) = row else {
                        return Ok(None);
                    };
                    Ok(Some(DownloadMetadata {
                        filename: r.try_get("filename")?,
                        mime_type: r.try_get("mime_type")?,
                        external_uri: r.try_get("external_uri")?,
                        has_data: r.try_get("has_data")?,
                        size_bytes: r.try_get("size_bytes")?,
                        external_size_bytes: r.try_get("external_size_bytes")?,
                        checksum: r.try_get("checksum")?,
                    }))
                })
            })
            .await
    }

    pub async fn redeem_secret_download(&self, tok: &str) -> Result<RedeemedFile, AppError> {
        let unavailable = || AppError::NotFound("Secret file unavailable.".into());
        if !self.config.server.allow_secrets || !self.caps.has_secret_download(tok) {
            return Err(unavailable());
        }
        // A busy gateway must leave the URL retryable. The atomic take below
        // rechecks expiry and resolves any race with another POST while waiting.
        let slot = self.transfers.acquire().await?;
        let cap = self
            .caps
            .take_secret_download(tok)
            .ok_or_else(unavailable)?;
        let approval = cap.approval.ok_or_else(unavailable)?;
        if !self.is_cap_user_active(cap.user_id, cap.issued_at).await {
            return Err(unavailable());
        }
        let mut ctx = TxContext::read_write(
            cap.user_id,
            cap.scopes,
            cap.actor,
            Some("Approved file download".into()),
            self.pools.file_statement_timeout_ms(),
        );
        ctx.secret_client = Some(approval.client);
        let file_id = cap.file_id;
        let row = self
            .pools
            .with_file_user_tx(&ctx, move |tx| {
                Box::pin(async move {
                    sqlx::query(
                "SELECT filename, mime_type, data, external_uri, external_size_bytes, checksum
                 FROM vault.redeem_secret_file($1,$2)",
                )
                    .bind(file_id)
                    .bind(approval.grant)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)
                })
            })
            .await?
            .ok_or_else(unavailable)?;

        Ok(RedeemedFile {
            file_id,
            db_role: cap.db_role,
            filename: row.try_get("filename")?,
            mime_type: row.try_get("mime_type")?,
            data: row.try_get("data")?,
            external_uri: row.try_get("external_uri")?,
            external_size_bytes: row.try_get("external_size_bytes")?,
            checksum: row.try_get("checksum")?,
            slot,
        })
    }
}
