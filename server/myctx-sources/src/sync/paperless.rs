use std::io::Cursor;

use jiff::Timestamp;
use myctx_caller::{AuthUser, ErrorCode, ServiceError};
use myctx_db::from_sqlx;
use myctx_db::tx::UserTx;
use myctx_transfers::upload::add_blob;
use myctx_types::{
    BlobPutResult, ExternalKey, IMPORTED_OCR_VERSION, PaperlessDocId, RecordPrefix, RecordUuid,
    SourceUuid, SpaceName, VersionUuid,
};
use sqlx::types::Uuid;

use super::SourceSyncEngine;
use super::feed::{classify_email_status, resolve_email_statuses, truncate_preview_body};
use super::import::{
    CommonImportParams, ImportPreflight, OnDemandDocumentMeta, OnDemandDocumentUpsert,
    preflight_import, upsert_document_link_in_tx, upsert_on_demand_document_in_tx,
};
use super::types::{
    ImportEmailStatus, ImportLink, ImportOptions, ImportPaperlessOutcome, ImportPaperlessRequest,
    PaperlessPreviewOutcome, SyncAuditContext,
};
use crate::crypto::PaperlessCredentials;
use crate::error::service_error;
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
    ) -> Result<(SourceRecord, PaperlessSourceConfig, PaperlessCredentials), ServiceError> {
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
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                "Source is not a Paperless-ngx connector.",
            ));
        };
        let creds: PaperlessCredentials = source.open_login(self.pools.keys())?;
        Ok((source, pl_cfg, creds))
    }

    /// Read-only preview of a single Paperless-ngx document. Writes only the log of an approved read.
    pub async fn preview_paperless_document(
        &self,
        auth: &AuthUser,
        source_id: SourceUuid,
        doc_id: PaperlessDocId,
        max_body_chars: usize,
    ) -> Result<PaperlessPreviewOutcome, ServiceError> {
        let (source, pl_cfg, creds) = self.load_enabled_paperless_source(auth, source_id).await?;
        let doc = self
            .paperless
            .get_document(&pl_cfg, &creds, doc_id, &self.options.allowed_private_hosts)
            .await
            .map_err(service_error)?;

        let external_key =
            ExternalKey::try_new(format_paperless_external_key(source.id, doc.doc_id))
                .map_err(|err| ServiceError::Internal(err.into()))?;
        let external_uri = format_paperless_external_uri(doc.doc_id);
        let keys = [external_key.as_str().to_owned()];
        // The text comes from the file.
        self.require_original(auth, keys.to_vec(), true).await?;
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

    /// Import a single Paperless-ngx document into `context.records` under `SET LOCAL ROLE <auth.db_role>`,
    /// attaching a `context.record_versions` row (`external_uri = "paperless:doc/<id>"`, plus optional inline PDF
    /// bytes when `save_pdf == true`), optional `context.record_links` link, and auto-clearing any
    /// dismissed triage row in `ingest.email_triage`.
    pub async fn import_paperless_document(
        &self,
        auth: &AuthUser,
        req: ImportPaperlessRequest,
        audit: SyncAuditContext<'_>,
    ) -> Result<ImportPaperlessOutcome, ServiceError> {
        let ImportOptions {
            space,
            prefix,
            title,
            tags,
            link,
            reason,
        } = req.options;
        let common = CommonImportParams::new(auth, space, prefix, link, reason)?;

        let (source, pl_cfg, creds) = self
            .load_enabled_paperless_source(auth, req.source_id)
            .await?;
        let doc = self
            .paperless
            .get_document(
                &pl_cfg,
                &creds,
                req.doc_id,
                &self.options.allowed_private_hosts,
            )
            .await
            .map_err(service_error)?;

        let prepared = prepare_paperless_document_for_import(
            source.id,
            &source.name,
            &pl_cfg,
            &doc,
            title,
            &tags,
        )
        .map_err(service_error)?;
        let effective_save_pdf = req.save_pdf.unwrap_or(pl_cfg.save_pdf);

        let preflight = preflight_import(
            self,
            auth,
            &prepared.external_key,
            &common,
            "document",
            None,
            vec![prepared.external_key.as_str().to_owned()],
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
                file_ids: Vec::new(),
                attachments_not_allowed: Vec::new(),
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
                    &auth.caller,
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
                    file_ids: Vec::new(),
                    attachments_not_allowed: Vec::new(),
                    link_added,
                })
            }
            ImportPreflight::ReadyToCreate { can_add_files }
            | ImportPreflight::ReadyToUpdate { can_add_files, .. } => {
                let (pdf, filename) = if can_add_files && effective_save_pdf {
                    let downloaded = self
                        .paperless
                        .download_document_pdf(
                            &pl_cfg,
                            &creds,
                            doc.doc_id,
                            &self.options.allowed_private_hosts,
                        )
                        .await
                        .map_err(service_error)?;
                    let pdf = self
                        .blobs
                        .put(
                            Box::pin(Cursor::new(downloaded.bytes)),
                            self.options.max_blob_bytes,
                        )
                        .await?;
                    (Some(pdf), downloaded.filename)
                } else {
                    (None, prepared.filename)
                };

                let payload = OnDemandPaperlessInsert {
                    target_space: common.target_space,
                    prefix: common.prefix,
                    title: prepared.title,
                    body: prepared.body,
                    ocr: prepared.ocr,
                    tags: prepared.tags,
                    starts_on: prepared.starts_on,
                    external_key: prepared.external_key,
                    external_uri: prepared.external_uri,
                    filename,
                    can_add_files,
                    pdf,
                    link: common.link_spec,
                };

                let outcome = self
                    .pools
                    .with_write_tx(
                        &auth.caller.with_reason(common.reason.into_inner()),
                        move |tx| Box::pin(insert_on_demand_paperless_in_tx(tx, payload)),
                    )
                    .await?;

                if matches!(
                    outcome.outcome,
                    ImportEmailStatus::Created | ImportEmailStatus::Existing
                ) {
                    self.clear_dismissed_triage_keys(
                        &auth.caller,
                        source.id,
                        std::slice::from_ref(&outcome.external_key),
                        "failed auto-clearing dismissed triage row after Paperless import",
                    )
                    .await;
                }

                if outcome.outcome == ImportEmailStatus::Created {
                    self.wake_after_import(!outcome.file_ids.is_empty());
                    self.record_audit(
                        &auth.caller,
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
                            "attachments_saved": outcome.file_ids.len(),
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
    prefix: RecordPrefix,
    title: String,
    body: String,
    tags: Vec<String>,
    starts_on: Option<Timestamp>,
    external_key: ExternalKey,
    external_uri: String,
    filename: String,
    can_add_files: bool,
    pdf: Option<BlobPutResult>,
    link: Option<ImportLink>,
}

async fn insert_on_demand_paperless_in_tx(
    tx: &mut UserTx,
    payload: OnDemandPaperlessInsert,
) -> Result<ImportPaperlessOutcome, ServiceError> {
    // Before the document, as in an upload. See `add_attachment_blobs`.
    if let Some(pdf) = payload.pdf.as_ref().filter(|_| payload.can_add_files) {
        add_blob(tx, pdf).await?;
    }
    let meta = OnDemandDocumentMeta {
        target_space: &payload.target_space,
        prefix: &payload.prefix,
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
                file_ids: Vec::new(),
                attachments_not_allowed: Vec::new(),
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
                file_ids: Vec::new(),
                attachments_not_allowed: Vec::new(),
                link_added,
            });
        }
        OnDemandDocumentUpsert::Created { id, space, title } => (id, space, title),
    };

    let mut file_ids = Vec::new();
    let mut pdf_saved = false;
    if payload.can_add_files {
        let description = if payload.pdf.is_some() {
            "Paperless-ngx PDF copy"
        } else {
            "Paperless-ngx document reference"
        };
        let checksum = payload.pdf.as_ref().map(|pdf| pdf.sha256_hex.as_str());
        let version = VersionUuid::now_v7();
        let file: Uuid = sqlx::query_scalar(
            "SELECT context.add_record('file', d.space, $2, $4, p_prefix => d.prefix, p_mime => 'application/pdf',
                      p_checksum => $3, p_uri => $5, p_version => $6, p_attach_to => d.id)
             FROM context.records d WHERE d.id = $1",
        )
        .bind(document_id.as_uuid())
        .bind(&payload.filename)
        .bind(checksum)
        .bind(description)
        .bind(&payload.external_uri)
        .bind(version.as_uuid())
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)?;
        // Page text belongs to stored contents, and a reference has none.
        if checksum.is_some() && !payload.ocr.is_empty() {
            sqlx::query(
                "INSERT INTO context.record_pages(version_id,record_id,extractor,page_no,body)
                 VALUES ($1,$2,$3,1,$4)",
            )
            .bind(version.as_uuid())
            .bind(file)
            .bind(IMPORTED_OCR_VERSION)
            .bind(payload.ocr)
            .execute(&mut **tx)
            .await
            .map_err(from_sqlx)?;
        }
        file_ids
            .push(RecordUuid::try_from(file).map_err(|err| ServiceError::Internal(err.into()))?);
        pdf_saved = payload.pdf.is_some();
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
        file_ids,
        attachments_not_allowed: if payload.can_add_files {
            Vec::new()
        } else {
            vec![payload.filename]
        },
        link_added,
    })
}
