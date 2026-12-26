use std::io::Cursor;

use jiff::Timestamp;
use myctx_core::RowEntityUuid as _;
use myctx_core::db::add_blob;
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::types::AuthUser;
use myctx_types::{
    BlobPutResult, ExternalKey, FileUuid, IMPORTED_OCR_VERSION, PaperlessDocId, SourceUuid,
    SpaceName,
};
use sqlx::Row as _;

use super::feed::{classify_email_status, resolve_email_statuses, truncate_preview_body};
use super::import::{
    CommonImportParams, ImportPreflight, OnDemandDocumentMeta, OnDemandDocumentUpsert,
    preflight_import, upsert_document_link_in_tx, upsert_on_demand_document_in_tx,
};
use super::types::{
    ImportEmailStatus, ImportLink, ImportOptions, ImportPaperlessOutcome, ImportPaperlessRequest,
    PaperlessPreviewOutcome, SyncAuditContext,
};
use super::{SourceSyncEngine, SyncActor};
use crate::crypto::PaperlessCredentials;
use crate::paperless::prepare_paperless_document_for_import;
use crate::store::{
    PaperlessSourceConfig, SourceAuditAction, SourceKind, SourceRecord,
    format_paperless_external_key, format_paperless_external_uri,
};

impl SourceSyncEngine {
    async fn load_enabled_paperless_source(
        &self,
        auth: &AuthUser,
        source_id: SourceUuid,
    ) -> Result<(SourceRecord, PaperlessSourceConfig, PaperlessCredentials), AppError> {
        let source = self
            .load_user_source_of_kind(
                auth,
                source_id,
                SourceKind::Paperless,
                "Paperless source not found.",
                "Source is not a Paperless-ngx connector.",
                Some(
                    "Paperless source is paused; enable it in Settings before accessing documents.",
                ),
            )
            .await?;
        let Some(pl_cfg) = source.paperless_config().cloned() else {
            return Err(AppError::tool(
                ErrorCode::InvalidInput,
                "Source is not a Paperless-ngx connector.",
            ));
        };
        let creds = self.paperless_credentials(&source)?;
        Ok((source, pl_cfg, creds))
    }

    /// Read-only preview of a single Paperless-ngx document (zero DB writes).
    pub async fn preview_paperless_document(
        &self,
        auth: &AuthUser,
        source_id: SourceUuid,
        doc_id: PaperlessDocId,
        max_body_chars: usize,
    ) -> Result<PaperlessPreviewOutcome, AppError> {
        let (source, pl_cfg, creds) = self.load_enabled_paperless_source(auth, source_id).await?;
        let doc = self
            .paperless
            .get_document(
                &pl_cfg,
                &creds,
                doc_id,
                &self.config.sources.allowed_private_hosts,
            )
            .await?;

        let external_key =
            ExternalKey::try_new(format_paperless_external_key(source.id, doc.doc_id))
                .map_err(|err| AppError::Internal(err.into()))?;
        let external_uri = format_paperless_external_uri(doc.doc_id);
        let keys = [external_key.as_str().to_owned()];
        let (existing_map, dismissed_set) = resolve_email_statuses(self, auth, &keys).await?;
        let (import_status, existing_document_id, existing_space) =
            classify_email_status(Some(external_key.as_str()), &existing_map, &dismissed_set);

        let limit_chars = max_body_chars.clamp(100, 50_000);
        let (content, content_total_chars, content_truncated) =
            truncate_preview_body(&doc.content, limit_chars);

        Ok(PaperlessPreviewOutcome {
            source_id: source.id,
            source_name: source.name,
            doc_id: doc.doc_id,
            title: doc.title,
            correspondent: doc.correspondent,
            document_type: doc.document_type,
            tags: doc.tags,
            created: doc.created,
            archive_serial_number: doc.archive_serial_number,
            original_file_name: doc.original_file_name,
            external_key,
            external_uri,
            default_save_pdf: pl_cfg.save_pdf,
            import_status,
            existing_document_id,
            existing_space,
            content,
            content_total_chars,
            content_truncated,
        })
    }

    /// Import a single Paperless-ngx document into `context.documents` under `SET LOCAL ROLE <auth.db_role>`,
    /// attaching a `vault.files` row (`external_uri = "paperless:doc/<id>"`, plus optional inline PDF
    /// bytes when `save_pdf == true`), optional `context.document_links` link, and auto-clearing any
    /// dismissed triage row in `ingest.email_triage`.
    pub async fn import_paperless_document(
        &self,
        auth: &AuthUser,
        req: ImportPaperlessRequest,
        audit: SyncAuditContext<'_>,
    ) -> Result<ImportPaperlessOutcome, AppError> {
        let ImportOptions {
            space,
            title,
            tags,
            link,
            reason,
        } = req.options;
        let common = CommonImportParams::new(auth, space, link, reason)?;

        let (source, pl_cfg, creds) = self
            .load_enabled_paperless_source(auth, req.source_id)
            .await?;
        let doc = self
            .paperless
            .get_document(
                &pl_cfg,
                &creds,
                req.doc_id,
                &self.config.sources.allowed_private_hosts,
            )
            .await?;

        let prepared = prepare_paperless_document_for_import(
            source.id,
            &source.name,
            &pl_cfg,
            &doc,
            title,
            &tags,
        )?;
        let effective_save_pdf = req.save_pdf.unwrap_or(pl_cfg.save_pdf);

        let preflight = preflight_import(
            self,
            auth,
            &prepared.external_key,
            &common,
            true,
            "document",
            None,
        )
        .await?;

        match preflight {
            ImportPreflight::Archived { id, space, title } => Ok(ImportPaperlessOutcome {
                outcome: ImportEmailStatus::ArchivedSkip,
                document_id: id,
                space,
                title,
                external_key: prepared.external_key,
                external_uri: prepared.external_uri,
                pdf_saved: false,
                attachments_saved: 0,
                link_added: false,
            }),
            ImportPreflight::Existing { id, space, title } => {
                let link_added = self
                    .upsert_document_link_if_requested(
                        auth,
                        id,
                        common.link_spec,
                        common.reason.into_inner(),
                    )
                    .await?;
                self.clear_dismissed_triage_keys(
                    &self.write_ctx(auth),
                    source.id,
                    std::slice::from_ref(&prepared.external_key),
                    "failed auto-clearing dismissed triage row on existing Paperless import",
                )
                .await;
                Ok(ImportPaperlessOutcome {
                    outcome: ImportEmailStatus::Existing,
                    document_id: id,
                    space,
                    title,
                    external_key: prepared.external_key,
                    external_uri: prepared.external_uri,
                    pdf_saved: false,
                    attachments_saved: 0,
                    link_added,
                })
            }
            ImportPreflight::ReadyToCreate { can_access_vault }
            | ImportPreflight::ReadyToUpdate {
                can_access_vault, ..
            } => {
                let (pdf, write_lock, filename) = if can_access_vault && effective_save_pdf {
                    let downloaded = self
                        .paperless
                        .download_document_pdf(
                            &pl_cfg,
                            &creds,
                            doc.doc_id,
                            &self.config.sources.allowed_private_hosts,
                        )
                        .await?;
                    // Hold the store lock until the commit below.
                    let write_lock = match &self.registry {
                        Some(registry) => registry.acquire_default_write_lock().await?,
                        None => None,
                    };
                    let pdf = self
                        .blobs
                        .put(
                            Box::pin(Cursor::new(downloaded.bytes)),
                            self.config.files.max_blob_bytes,
                        )
                        .await?;
                    (Some(pdf), write_lock, downloaded.filename)
                } else {
                    (None, None, prepared.filename)
                };

                let payload = OnDemandPaperlessInsert {
                    target_space: common.target_space,
                    title: prepared.title,
                    body: prepared.body,
                    ocr: prepared.ocr,
                    tags: prepared.tags,
                    starts_on: prepared.starts_on,
                    external_key: prepared.external_key,
                    external_uri: prepared.external_uri,
                    filename,
                    can_access_vault,
                    pdf,
                    link: common.link_spec,
                };

                let outcome = self
                    .run_write_tx(
                        SyncActor::User(auth),
                        common.reason.into_inner(),
                        move |tx| Box::pin(insert_on_demand_paperless_in_tx(tx, payload)),
                    )
                    .await?;
                drop(write_lock);

                if matches!(
                    outcome.outcome,
                    ImportEmailStatus::Created | ImportEmailStatus::Existing
                ) {
                    self.clear_dismissed_triage_keys(
                        &self.write_ctx(auth),
                        source.id,
                        std::slice::from_ref(&outcome.external_key),
                        "failed auto-clearing dismissed triage row after Paperless import",
                    )
                    .await;
                }

                if outcome.outcome == ImportEmailStatus::Created {
                    self.wake_after_import(outcome.attachments_saved > 0);
                    self.record_audit(
                        &self.write_ctx(auth),
                        auth.db_role.as_str(),
                        source.id,
                        SourceAuditAction::EmailImported,
                        audit,
                        serde_json::json!({
                            "kind": "paperless",
                            "document_id": outcome.document_id,
                            "space": outcome.space,
                            "doc_id": req.doc_id,
                            "pdf_saved": outcome.pdf_saved,
                            "attachments_saved": outcome.attachments_saved,
                            "link_added": outcome.link_added,
                        }),
                    )
                    .await;
                }

                Ok(outcome)
            }
        }
    }
}

struct OnDemandPaperlessInsert {
    ocr: String,
    target_space: SpaceName,
    title: String,
    body: String,
    tags: Vec<String>,
    starts_on: Option<Timestamp>,
    external_key: ExternalKey,
    external_uri: String,
    filename: String,
    can_access_vault: bool,
    pdf: Option<BlobPutResult>,
    link: Option<ImportLink>,
}

async fn insert_on_demand_paperless_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    payload: OnDemandPaperlessInsert,
) -> Result<ImportPaperlessOutcome, AppError> {
    let meta = OnDemandDocumentMeta {
        target_space: &payload.target_space,
        title: &payload.title,
        body: &payload.body,
        tags: &payload.tags,
        starts_on: payload.starts_on,
        external_key: &payload.external_key,
        link: payload.link.as_ref(),
        existing_document_label: "document",
        concurrent_conflict_msg: "Paperless document was concurrently imported in this space; retry to inspect the existing document.",
    };
    let (document_id, space, title) = match upsert_on_demand_document_in_tx(tx, &meta).await? {
        OnDemandDocumentUpsert::ArchivedSkip { id, space, title } => {
            return Ok(ImportPaperlessOutcome {
                outcome: ImportEmailStatus::ArchivedSkip,
                document_id: id,
                space,
                title,
                external_key: payload.external_key,
                external_uri: payload.external_uri,
                pdf_saved: false,
                attachments_saved: 0,
                link_added: false,
            });
        }
        OnDemandDocumentUpsert::Existing {
            id,
            space,
            title,
            link_added,
        } => {
            return Ok(ImportPaperlessOutcome {
                outcome: ImportEmailStatus::Existing,
                document_id: id,
                space,
                title,
                external_key: payload.external_key,
                external_uri: payload.external_uri,
                pdf_saved: false,
                attachments_saved: 0,
                link_added,
            });
        }
        OnDemandDocumentUpsert::Created { id, space, title } => (id, space, title),
    };

    let mut attachments_saved = 0u32;
    let mut pdf_saved = false;
    if payload.can_access_vault {
        if let Some(pdf) = &payload.pdf {
            add_blob(tx, pdf).await?;
        }
        let description = if payload.pdf.is_some() {
            "Paperless-ngx PDF copy"
        } else {
            "Paperless-ngx document reference"
        };
        let inserted = sqlx::query(
            "INSERT INTO vault.files (document_id, filename, description, mime_type, external_uri, checksum)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (document_id, external_uri)
               WHERE external_uri IS NOT NULL AND archived_at IS NULL
             DO NOTHING RETURNING id, checksum",
        )
        .bind(document_id.as_uuid())
        .bind(&payload.filename)
        .bind(description)
        .bind("application/pdf")
        .bind(&payload.external_uri)
        .bind(payload.pdf.as_ref().map_or("", |pdf| pdf.sha256_hex.as_str()))
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;
        if let Some(row) = inserted {
            let file: FileUuid = row.entity_uuid("id")?;
            let checksum: String = row.try_get("checksum").map_err(AppError::from_sqlx)?;
            if !payload.ocr.is_empty() {
                sqlx::query(
                    "INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
                             VALUES ($1,$2,$3,1,$4)",
                )
                .bind(file.as_uuid())
                .bind(checksum)
                .bind(IMPORTED_OCR_VERSION)
                .bind(payload.ocr)
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
            }
            attachments_saved = 1;
            pdf_saved = payload.pdf.is_some();
        }
    }

    let link_added = if let Some(ref link) = payload.link {
        upsert_document_link_in_tx(tx, document_id, link).await?
    } else {
        false
    };

    Ok(ImportPaperlessOutcome {
        outcome: ImportEmailStatus::Created,
        document_id,
        space,
        title,
        external_key: payload.external_key,
        external_uri: payload.external_uri,
        pdf_saved,
        attachments_saved,
        link_added,
    })
}
