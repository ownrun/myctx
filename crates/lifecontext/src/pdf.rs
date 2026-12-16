//! Optional isolated PDF extraction. No database transaction spans a network call.
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use lifecontext_blobs::BlobStore;
use lifecontext_core::db::{DbPools, TxContext};
use lifecontext_core::error::AppError;
use lifecontext_core::types::BlobRef;
use lifecontext_core::validated::{AuthScope, EffectiveScopes, UserId};
use lifecontext_files::routes::load_legacy_inline_file_bytes;
use lifecontext_store::PDF_EXTRACTOR_VERSION;
use reqwest::{Client, Url};
use tokio::io::AsyncReadExt;
use tokio::sync::watch;
use uuid::Uuid;

const MAX_BYTES: u64 = 25 * 1024 * 1024;
const MAX_TEXT: usize = 2 * 1024 * 1024;

pub struct Extractor {
    endpoint: Url,
    client: Client,
}

impl Extractor {
    pub fn configured() -> Result<Option<Self>> {
        let Some(endpoint) = std::env::var_os("LIFECONTEXT_PDF_EXTRACTOR_URL") else {
            return Ok(None);
        };
        let endpoint = Url::parse(endpoint.to_str().context("Invalid PDF extractor URL")?)?;
        ensure!(
            endpoint.scheme() == "http"
                && matches!(endpoint.host_str(), Some("127.0.0.1" | "[::1]" | "pdf"))
                && endpoint.username().is_empty()
                && endpoint.password().is_none()
                && endpoint.path() == "/extract"
                && endpoint.query().is_none()
                && endpoint.fragment().is_none(),
            "Use the local PDF sidecar or loopback /extract endpoint"
        );
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(120))
            .build()?;
        Ok(Some(Self { endpoint, client }))
    }

    async fn pages(&self, bytes: Vec<u8>) -> Result<Vec<String>> {
        ensure!(
            bytes.len() <= MAX_BYTES as usize && bytes.starts_with(b"%PDF-"),
            "Invalid PDF"
        );
        let mut response = self
            .client
            .post(self.endpoint.clone())
            .header("Content-Type", "application/pdf")
            .body(bytes)
            .send()
            .await?;
        ensure!(response.status().is_success(), "Extraction failed");
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                body.len() + chunk.len() <= MAX_TEXT * 2,
                "Extraction response too large"
            );
            body.extend_from_slice(&chunk);
        }
        let pages: Vec<String> = serde_json::from_slice(&body)?;
        ensure!(
            (1..=100).contains(&pages.len())
                && pages.iter().map(String::len).sum::<usize>() <= MAX_TEXT,
            "Invalid extracted pages"
        );
        Ok(pages)
    }

    async fn index_one(
        &self,
        pools: &DbPools,
        blobs: &dyn BlobStore,
        user: UserId,
        cursor: &mut Option<Uuid>,
    ) -> Result<bool> {
        let scopes = EffectiveScopes::from_scopes([AuthScope::VaultRead, AuthScope::VaultWrite])?;
        let ctx = TxContext::read_only(
            user,
            scopes.clone(),
            "pdf-worker".into(),
            pools.file_statement_timeout_ms(),
        );
        let after = *cursor;
        let candidate =
            pools
                .with_user_tx(&ctx, move |tx| {
                    Box::pin(async move {
                        sqlx::query_as::<_, (Uuid, String, bool, Option<String>, Option<i64>)>(
                "SELECT f.id, f.checksum, f.has_data, f.external_uri, f.external_size_bytes
                 FROM vault.active_files f
                 CROSS JOIN LATERAL context.vault_parent_item_meta(f.item_id, true) m
                 WHERE m.archived_at IS NULL AND f.mime_type = 'application/pdf'
                   AND ($1::uuid IS NULL OR f.id > $1)
                   AND (f.has_data OR f.external_uri LIKE 'blob:%' OR f.external_uri LIKE 'store:%')
                   AND COALESCE(f.size_bytes, f.external_size_bytes, 0) <= $2
                   AND NOT EXISTS (SELECT FROM vault.file_pages p WHERE p.file_id = f.id
                       AND p.checksum = f.checksum AND p.extractor = $3)
                 ORDER BY f.id LIMIT 1")
                .bind(after).bind(MAX_BYTES as i64).bind(PDF_EXTRACTOR_VERSION)
                .fetch_optional(&mut **tx).await.map_err(AppError::from_sqlx)
                    })
                })
                .await?;
        let Some((id, checksum, inline, uri, size)) = candidate else {
            *cursor = None;
            return Ok(false);
        };
        *cursor = Some(id);
        let bytes = if inline {
            load_legacy_inline_file_bytes(pools, &ctx, id)
                .await?
                .context("File changed")?
        } else {
            let key = uri
                .as_deref()
                .and_then(BlobRef::parse)
                .context("Not a stored blob")?;
            let len = size.and_then(|s| u64::try_from(s).ok());
            let source = blobs.open_verified_full(&key, len, Some(&checksum)).await?;
            ensure!(source.total_size <= MAX_BYTES, "PDF too large");
            let mut bytes = Vec::new();
            source
                .reader
                .take(MAX_BYTES + 1)
                .read_to_end(&mut bytes)
                .await?;
            ensure!(bytes.len() as u64 == source.total_size, "Incomplete PDF");
            bytes
        };
        let pages = self.pages(bytes).await?;
        let write = TxContext::read_write(
            user,
            scopes,
            "pdf-worker".into(),
            Some("Index PDF pages".into()),
            pools.file_statement_timeout_ms(),
        );
        pools
            .with_user_tx(&write, move |tx| {
                Box::pin(async move {
                    // Lock and recheck the same file, version, active parent and current write grant.
                    // The insert policy independently enforces the live checks for every page.
                    sqlx::query(
                        "WITH source AS (
                    SELECT f.id, f.checksum FROM vault.files f
                    CROSS JOIN LATERAL context.vault_parent_item_meta(f.item_id, true) m
                    WHERE f.id = $1 AND f.checksum = $2 AND f.archived_at IS NULL
                      AND m.archived_at IS NULL AND f.mime_type = 'application/pdf'
                    FOR SHARE OF f
                 )
                 INSERT INTO vault.file_pages(file_id, checksum, extractor, page_no, body)
                 SELECT s.id, s.checksum, $3, p.n::integer, p.body FROM source s
                 CROSS JOIN unnest($4::text[]) WITH ORDINALITY AS p(body,n)
                 ON CONFLICT DO NOTHING",
                    )
                    .bind(id)
                    .bind(checksum)
                    .bind(PDF_EXTRACTOR_VERSION)
                    .bind(pages)
                    .execute(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    Ok(())
                })
            })
            .await?;
        Ok(true)
    }

    pub async fn run(
        self,
        pools: DbPools,
        blobs: Arc<dyn BlobStore>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut cursors = HashMap::new();
        loop {
            let mut busy = false;
            let mut failed = false;
            match pools.list_enabled_users().await {
                Ok(users) => {
                    let mut current = HashMap::new();
                    for u in users {
                        let mut cursor = cursors.remove(&u.user_id).flatten();
                        tokio::select! {
                            _ = shutdown.changed() => return,
                            result = self.index_one(&pools, blobs.as_ref(), u.user_id, &mut cursor) => match result {
                                Ok(processed) => busy |= processed,
                                Err(_) => failed = true,
                            }
                        }
                        current.insert(u.user_id, cursor);
                    }
                    cursors = current;
                }
                Err(_) => failed = true,
            }
            if failed {
                tracing::warn!(
                    "PDF indexing incomplete. Check the extractor, supported limits and file availability."
                );
            }
            let delay = if busy {
                1
            } else if failed {
                60
            } else {
                30
            };
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tokio::time::sleep(Duration::from_secs(delay)) => {}
            }
        }
    }
}
