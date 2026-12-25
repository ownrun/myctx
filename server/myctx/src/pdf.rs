//! Isolated PDF extraction and bounded local text indexing. No database transaction spans a network call.
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use myctx_blobs::BlobStore;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::AppError;
use myctx_core::types::BlobRef;
use myctx_core::validated::{AuthScope, EffectiveScopes, FileUuid, UserId};
use myctx_files::download::load_legacy_inline_file_bytes;
use myctx_store::FILE_EXTRACTOR_VERSION;
use reqwest::{Client, StatusCode, Url};
use tokio::io::AsyncReadExt;
use tokio::sync::watch;
use uuid::Uuid;

const MAX_BYTES: u64 = 25 * 1024 * 1024;
const MAX_TEXT: usize = 2 * 1024 * 1024;

/// The PDF sidecar answers 422 for a damaged file, but also for a full disk or a timeout.
const RETRY_UNREADABLE: Duration = Duration::from_secs(24 * 60 * 60);

/// Files whose content could not be read, by ID and checksum.
/// Not stored as an empty page, because that would delete text imported from Paperless.
pub type UnreadableFiles = HashSet<(FileUuid, String)>;

type FileCandidate = (Uuid, String, bool, Option<String>, Option<i64>, String);

pub struct Extractor {
    endpoint: Option<Url>,
    allow_secrets: bool,
    client: Client,
}

impl Extractor {
    fn local_endpoint(endpoint: std::ffi::OsString) -> Result<Url> {
        let endpoint = Url::parse(endpoint.to_str().context("Invalid PDF extractor URL")?)?;
        anyhow::ensure!(
            endpoint.scheme() == "http"
                && matches!(endpoint.host_str(), Some("127.0.0.1" | "[::1]" | "pdf"))
                && endpoint.username().is_empty()
                && endpoint.password().is_none()
                && endpoint.path() == "/extract"
                && endpoint.query().is_none()
                && endpoint.fragment().is_none(),
            "Use the local PDF sidecar or loopback /extract endpoint"
        );
        Ok(endpoint)
    }

    pub fn configured(allow_secrets: bool, index_text: bool) -> Result<Option<Self>> {
        let endpoint = std::env::var_os("MYCTX_PDF_EXTRACTOR_URL")
            .map(Self::local_endpoint)
            .transpose()?;
        if endpoint.is_none() && !index_text {
            return Ok(None);
        }
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(120))
            .build()?;
        Ok(Some(Self {
            endpoint,
            allow_secrets,
            client,
        }))
    }

    /// `None` means that another try soon with the same content is pointless.
    async fn pages(&self, mime: &str, bytes: Vec<u8>) -> Result<Option<Vec<String>>> {
        if mime != "application/pdf" {
            // Index what the file preview shows for text in another encoding.
            let mut text = String::from_utf8_lossy(&bytes).into_owned();
            // A replacement character is longer than the byte it stands for.
            text.truncate(text.floor_char_boundary(MAX_TEXT));
            return Ok((!bytes.contains(&0)).then(|| vec![text]));
        }
        if bytes.len() > MAX_BYTES as usize || !bytes.starts_with(b"%PDF-") {
            return Ok(None);
        }
        let mut response = self
            .client
            .post(
                self.endpoint
                    .clone()
                    .context("PDF extraction is disabled")?,
            )
            .header("Content-Type", "application/pdf")
            .body(bytes)
            .send()
            .await?;
        if matches!(
            response.status(),
            StatusCode::PAYLOAD_TOO_LARGE | StatusCode::UNPROCESSABLE_ENTITY
        ) {
            return Ok(None);
        }
        anyhow::ensure!(response.status().is_success(), "Extraction failed");
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            anyhow::ensure!(
                body.len() + chunk.len() <= MAX_TEXT * 2,
                "Extraction response too large"
            );
            body.extend_from_slice(&chunk);
        }
        let pages: Vec<String> =
            serde_json::from_slice(&body).context("Invalid extracted pages")?;
        anyhow::ensure!(
            (1..=100).contains(&pages.len())
                && pages.iter().map(String::len).sum::<usize>() <= MAX_TEXT,
            "Invalid extracted pages"
        );
        Ok(Some(pages))
    }

    /// Index the next file after `cursor`. Returns false at the end of the list.
    pub async fn index_one(
        &self,
        pools: &DbPools,
        blobs: &dyn BlobStore,
        user: UserId,
        cursor: &mut Option<FileUuid>,
        unreadable: &mut UnreadableFiles,
    ) -> Result<bool> {
        let scopes = if self.allow_secrets {
            EffectiveScopes::console_full()
        } else {
            EffectiveScopes::from_scopes([
                AuthScope::ContextRead,
                AuthScope::VaultRead,
                AuthScope::VaultWrite,
            ])?
        }
        .for_background();
        let pdf = self.endpoint.is_some();
        let ctx = TxContext::read_only(
            user,
            scopes.clone(),
            "pdf-worker".into(),
            pools.file_statement_timeout_ms(),
        );
        let after = cursor.map(FileUuid::into_uuid);
        let (skip_ids, skip_checksums): (Vec<Uuid>, Vec<String>) = unreadable
            .iter()
            .map(|(id, checksum)| (id.into_uuid(), checksum.clone()))
            .unzip();
        let candidate = pools
            .with_user_tx(&ctx, move |tx| {
                Box::pin(async move {
                    sqlx::query_as::<_, FileCandidate>(
                    "SELECT f.id, f.checksum, f.has_data, f.external_uri, f.external_size_bytes, f.mime_type
                     FROM vault.active_files f
                     CROSS JOIN LATERAL context.vault_parent_document_meta(f.document_id, true) m
                     WHERE m.archived_at IS NULL
                       AND (($4 AND f.mime_type='application/pdf') OR (
                         (f.mime_type LIKE 'text/%' OR f.mime_type='application/json')
                         AND COALESCE(f.size_bytes,f.external_size_bytes,0)<=$5
                         AND ($4 OR EXISTS (SELECT FROM context.documents i WHERE i.id=f.document_id
                           AND context.file_embedding_access(i.space)>=2 AND NOT ('no-embed'=ANY(i.tags))))
                       ))
                       AND ($1::uuid IS NULL OR f.id > $1)
                       AND (f.has_data OR f.external_uri LIKE 'blob:%' OR f.external_uri LIKE 'store:%')
                       AND COALESCE(f.size_bytes, f.external_size_bytes, 0) <= $2
                       AND NOT EXISTS (SELECT FROM vault.file_pages p WHERE p.file_id = f.id
                           AND p.checksum = f.checksum AND p.extractor = $3)
                       AND NOT EXISTS (SELECT FROM unnest($6::uuid[], $7::text[]) AS skip(id, checksum)
                           WHERE skip.id = f.id AND skip.checksum = f.checksum)
                     ORDER BY f.id LIMIT 1",
                    )
                    .bind(after)
                    .bind(MAX_BYTES as i64)
                    .bind(FILE_EXTRACTOR_VERSION)
                    .bind(pdf)
                    .bind(MAX_TEXT as i64)
                    .bind(skip_ids)
                    .bind(skip_checksums)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)
                })
            })
            .await?;
        let Some((raw_id, checksum, inline, uri, size, mime)) = candidate else {
            *cursor = None;
            return Ok(false);
        };
        let id = FileUuid::from_non_nil(raw_id)?;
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
            anyhow::ensure!(source.total_size <= MAX_BYTES, "File too large");
            let mut bytes = Vec::new();
            source
                .reader
                .take(MAX_BYTES + 1)
                .read_to_end(&mut bytes)
                .await?;
            anyhow::ensure!(bytes.len() as u64 == source.total_size, "Incomplete file");
            bytes
        };
        let Some(pages) = self.pages(&mime, bytes).await? else {
            tracing::warn!(file_id = %id, "file text cannot be read; next try in a day or after a restart");
            unreadable.insert((id, checksum));
            return Ok(true);
        };
        let write = TxContext::read_write(
            user,
            scopes,
            "pdf-worker".into(),
            Some("Index file text".into()),
            pools.file_statement_timeout_ms(),
        );
        let inserted = pools
            .with_user_tx(&write, move |tx| {
                Box::pin(async move {
                    // Lock and recheck the same file, version, active parent and current write grant.
                    // The insert policy independently enforces the live checks for every page.
                    let result = sqlx::query(
                        "WITH source AS (
                    SELECT f.id, f.checksum FROM vault.files f
                    CROSS JOIN LATERAL context.vault_parent_document_meta(f.document_id, true) m
                    WHERE f.id = $1 AND f.checksum = $2 AND f.archived_at IS NULL
                      AND m.archived_at IS NULL AND f.mime_type = $5
                      AND ($6 OR EXISTS (SELECT FROM context.documents i WHERE i.id=f.document_id
                           AND context.file_embedding_access(i.space)>=2 AND NOT ('no-embed'=ANY(i.tags))))
                    FOR SHARE OF f
                 )
                 INSERT INTO vault.file_pages(file_id, checksum, extractor, page_no, body)
                 SELECT s.id, s.checksum, $3, p.n::integer, p.body FROM source s
                 CROSS JOIN unnest($4::text[]) WITH ORDINALITY AS p(body,n)
                 ON CONFLICT DO NOTHING",
                    )
                    .bind(id.as_uuid())
                    .bind(checksum)
                    .bind(FILE_EXTRACTOR_VERSION)
                    .bind(pages)
                    .bind(mime)
                    .bind(pdf)
                    .execute(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    Ok(result.rows_affected() > 0)
                })
            })
            .await?;
        if inserted {
            pools.wake_embeddings();
        }
        Ok(true)
    }

    pub async fn run(
        self,
        pools: DbPools,
        blobs: Arc<dyn BlobStore>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let mut cursors = HashMap::new();
        let mut unreadable = UnreadableFiles::new();
        let mut cleared = Instant::now();
        loop {
            if cleared.elapsed() >= RETRY_UNREADABLE {
                unreadable.clear();
                cleared = Instant::now();
            }
            let mut busy = false;
            let mut failed = false;
            match pools.list_enabled_users().await {
                Ok(users) => {
                    let mut current = HashMap::new();
                    for u in users {
                        let mut cursor = cursors.remove(&u.user_id).flatten();
                        tokio::select! {
                            _ = shutdown.changed() => return,
                            result = self.index_one(&pools, blobs.as_ref(), u.user_id, &mut cursor, &mut unreadable) => match result {
                                Ok(processed) => busy |= processed,
                                Err(err) => {
                                    failed = true;
                                    tracing::warn!(user_id = %u.user_id, file_id = ?cursor, error = %err, "file indexing failed");
                                }
                            }
                        }
                        current.insert(u.user_id, cursor);
                    }
                    cursors = current;
                }
                Err(err) => {
                    failed = true;
                    tracing::warn!(error = %err, "could not list users for file indexing");
                }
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
                _ = pools.wait_for_extraction_work(), if !busy && !failed => {},
                _ = tokio::time::sleep(Duration::from_secs(delay)) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;

    #[tokio::test]
    async fn text_is_bounded_utf8_and_never_needs_a_sidecar() -> Result<()> {
        let worker = Extractor {
            endpoint: None,
            allow_secrets: false,
            client: Client::new(),
        };
        let bytes = "résumé".as_bytes().to_vec();
        assert_eq!(
            worker.pages("text/plain", bytes).await?,
            Some(vec!["résumé".to_string()])
        );
        let latin1 = b"r\xe9sum\xe9 2026".to_vec();
        assert_eq!(
            worker.pages("text/plain", latin1).await?,
            Some(vec!["r\u{fffd}sum\u{fffd} 2026".to_string()])
        );
        assert_eq!(worker.pages("application/json", vec![0]).await?, None);
        let long = worker
            .pages("text/plain", vec![0xff; MAX_TEXT])
            .await?
            .context("long text")?;
        assert!((MAX_TEXT - 2..=MAX_TEXT).contains(&long[0].len()));
        assert_eq!(
            worker.pages("application/pdf", b"text".to_vec()).await?,
            None
        );
        Ok(())
    }

    #[tokio::test]
    async fn only_rejected_pdfs_are_unreadable() -> Result<()> {
        for (status, unreadable) in [("413", true), ("422", true), ("503", false)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let worker = Extractor {
                endpoint: Some(format!("http://{}/extract", listener.local_addr()?).parse()?),
                allow_secrets: false,
                client: Client::builder().no_proxy().build()?,
            };
            let sidecar = async {
                let (mut socket, _) = listener.accept().await?;
                let mut request = [0; 4096];
                let _ = socket.read(&mut request).await?;
                let response = format!("HTTP/1.1 {status} X\r\nContent-Length: 0\r\n\r\n");
                socket.write_all(response.as_bytes()).await
            };
            let (served, pages) =
                tokio::join!(sidecar, worker.pages("application/pdf", b"%PDF-".to_vec()));
            served?;
            assert_eq!(matches!(pages, Ok(None)), unreadable, "{status}");
            assert_eq!(pages.is_err(), !unreadable, "{status}");
        }
        Ok(())
    }
}
