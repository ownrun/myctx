use anyhow::anyhow;
use chrono::{DateTime, Utc};
use myctx_core::error::{AppError, McpErrorCode};
use myctx_core::types::{AuthUser, IMPORTED_OCR_VERSION};
use uuid::Uuid;

use super::SourceSyncEngine;
use super::feed::{classify_email_status, resolve_email_statuses, truncate_preview_body};
use super::import::{
    ImportPreflight, LinkSpec, OnDemandDocumentMeta, OnDemandDocumentUpsert,
    parse_common_import_params, preflight_import, upsert_document_link_in_tx,
    upsert_on_demand_document_in_tx,
};
use super::types::{
    ImportEmailStatus, ImportPaperlessOutcome, ImportPaperlessRequest, PaperlessPreviewOutcome,
    PaperlessTriageOutcome, SyncAuditContext,
};
use crate::crypto::PaperlessCredentials;
use crate::paperless::{PaperlessTestResult, prepare_paperless_document_for_import};
use crate::store::{
    PaperlessSourceConfig, SourceAuditAction, SourceAuditMeta, SourceKind, SourceRecord,
    dismiss_triage_key_with_audit, format_paperless_external_key, format_paperless_external_uri,
    undismiss_triage_key_with_audit, validate_paperless_doc_id,
};

impl SourceSyncEngine {
    /// Test Paperless-ngx API connectivity and return document count + tags.
    pub async fn test_paperless_connection(
        &self,
        cfg: &PaperlessSourceConfig,
        creds: &PaperlessCredentials,
    ) -> Result<PaperlessTestResult, AppError> {
        self.paperless
            .test_connection(cfg, creds, &self.config.sources.allowed_private_hosts)
            .await
    }

    async fn load_enabled_paperless_source(
        &self,
        auth: &AuthUser,
        source_id: Uuid,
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
                McpErrorCode::InvalidInput,
                "Source is not a Paperless-ngx connector.",
            ));
        };
        let binding = source
            .paperless_endpoint_binding()
            .ok_or_else(|| AppError::Internal(anyhow!("missing Paperless endpoint binding")))?;
        let creds = self
            .cipher
            .decrypt_paperless_for_endpoint(
                &binding,
                source.key_version,
                &source.credentials_enc,
                &source.credentials_nonce,
            )
            .map_err(|e| {
                tracing::error!(error = %e, source_id = %source.id, "failed decrypting Paperless credentials");
                AppError::Internal(anyhow!("Failed decrypting Paperless credentials."))
            })?;
        Ok((source, pl_cfg, creds))
    }

    /// Read-only preview of a single Paperless-ngx document (zero DB writes).
    pub async fn preview_paperless_document(
        &self,
        auth: &AuthUser,
        source_id: Uuid,
        doc_id: u64,
        max_body_chars: usize,
    ) -> Result<PaperlessPreviewOutcome, AppError> {
        validate_paperless_doc_id(doc_id)?;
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

        let external_key = format_paperless_external_key(source.id, doc.doc_id);
        let external_uri = format_paperless_external_uri(doc.doc_id);
        let keys = [external_key.clone()];
        let (existing_map, dismissed_set) = resolve_email_statuses(self, auth, &keys).await?;
        let (import_status, existing_document_id, existing_space) =
            classify_email_status(Some(&external_key), &existing_map, &dismissed_set);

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
        validate_paperless_doc_id(req.doc_id)?;
        let common = parse_common_import_params(
            auth,
            req.space.as_deref(),
            req.link_to_id,
            req.link_relation.as_deref(),
            req.link_note.as_deref(),
            &req.reason,
            "Imported Paperless document via web console",
        )?;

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
            req.title.as_deref(),
            &req.tags,
        );
        let effective_save_pdf = req.save_pdf.unwrap_or(pl_cfg.save_pdf);

        let preflight = preflight_import(
            self,
            auth,
            &prepared.external_key,
            &common.target_space,
            common.link_spec.as_ref().map(|l| l.to_id),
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
                    .upsert_document_link_if_requested(auth, id, common.link_spec, common.reason)
                    .await?;
                self.clear_dismissed_triage_keys(
                    auth.user_id,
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
                let (pdf_bytes, filename) = if can_access_vault && effective_save_pdf {
                    let downloaded = self
                        .paperless
                        .download_document_pdf(
                            &pl_cfg,
                            &creds,
                            doc.doc_id,
                            &self.config.sources.allowed_private_hosts,
                        )
                        .await?;
                    (Some(downloaded.bytes), downloaded.filename)
                } else {
                    (None, prepared.filename)
                };

                let has_inline_pdf = pdf_bytes.is_some();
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
                    pdf_bytes,
                    link: common.link_spec,
                };

                let outcome = self
                    .run_write_tx(
                        auth.user_id,
                        auth.scopes.clone(),
                        auth.actor.clone(),
                        auth.credential_id.clone(),
                        common.reason,
                        has_inline_pdf,
                        move |tx| Box::pin(insert_on_demand_paperless_in_tx(tx, payload)),
                    )
                    .await?;

                if matches!(
                    outcome.outcome,
                    ImportEmailStatus::Created | ImportEmailStatus::Existing
                ) {
                    self.clear_dismissed_triage_keys(
                        auth.user_id,
                        source.id,
                        std::slice::from_ref(&outcome.external_key),
                        "failed auto-clearing dismissed triage row after Paperless import",
                    )
                    .await;
                }

                if outcome.outcome == ImportEmailStatus::Created {
                    self.wake_after_import(outcome.attachments_saved > 0);
                    self.record_audit(
                        auth.user_id,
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

    /// Dismiss a Paperless-ngx document in `ingest.email_triage` and return its effective status.
    pub async fn dismiss_paperless_document(
        &self,
        auth: &AuthUser,
        source_id: Uuid,
        doc_id: u64,
        audit_meta: SourceAuditMeta<'_>,
    ) -> Result<PaperlessTriageOutcome, AppError> {
        self.mutate_paperless_triage(auth, source_id, doc_id, audit_meta, true)
            .await
    }

    /// Remove a dismissed Paperless-ngx document from `ingest.email_triage` and return its effective status.
    pub async fn undismiss_paperless_document(
        &self,
        auth: &AuthUser,
        source_id: Uuid,
        doc_id: u64,
        audit_meta: SourceAuditMeta<'_>,
    ) -> Result<PaperlessTriageOutcome, AppError> {
        self.mutate_paperless_triage(auth, source_id, doc_id, audit_meta, false)
            .await
    }

    async fn mutate_paperless_triage(
        &self,
        auth: &AuthUser,
        source_id: Uuid,
        doc_id: u64,
        audit_meta: SourceAuditMeta<'_>,
        dismiss: bool,
    ) -> Result<PaperlessTriageOutcome, AppError> {
        // Verify source ownership BEFORE validating doc_id so cross-user probes return uniform 404.
        let _src = self
            .load_user_source_of_kind(
                auth,
                source_id,
                SourceKind::Paperless,
                "Paperless source not found.",
                "Source is not a Paperless-ngx connector.",
                None,
            )
            .await?;
        validate_paperless_doc_id(doc_id)?;
        let external_key = format_paperless_external_key(source_id, doc_id);

        if dismiss {
            dismiss_triage_key_with_audit(
                self.pools.main_pool(),
                auth.user_id,
                auth.db_role.as_str(),
                source_id,
                &external_key,
                audit_meta,
            )
            .await?;
        } else {
            let _ = undismiss_triage_key_with_audit(
                self.pools.main_pool(),
                auth.user_id,
                auth.db_role.as_str(),
                source_id,
                &external_key,
                audit_meta,
            )
            .await?;
        }

        let import_status = self
            .resolve_single_email_status(auth, &external_key)
            .await?;

        Ok(PaperlessTriageOutcome {
            source_id,
            doc_id,
            external_key,
            import_status,
        })
    }
}

struct OnDemandPaperlessInsert {
    ocr: String,
    target_space: String,
    title: String,
    body: String,
    tags: Vec<String>,
    starts_on: Option<DateTime<Utc>>,
    external_key: String,
    external_uri: String,
    filename: String,
    can_access_vault: bool,
    pdf_bytes: Option<Vec<u8>>,
    link: Option<LinkSpec>,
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
        let description = if payload.pdf_bytes.is_some() {
            "Paperless-ngx PDF copy"
        } else {
            "Paperless-ngx document reference"
        };
        let inserted = sqlx::query_as::<_, (Uuid, String)>(
            "INSERT INTO vault.files (document_id, filename, description, mime_type, external_uri, data)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (document_id, external_uri)
               WHERE external_uri IS NOT NULL AND archived_at IS NULL
             DO NOTHING RETURNING id, checksum",
        )
        .bind(document_id)
        .bind(&payload.filename)
        .bind(description)
        .bind("application/pdf")
        .bind(&payload.external_uri)
        .bind(payload.pdf_bytes.as_deref())
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;
        if let Some((file, checksum)) = inserted {
            if !payload.ocr.is_empty() {
                sqlx::query(
                    "INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
                             VALUES ($1,$2,$3,1,$4)",
                )
                .bind(file)
                .bind(checksum)
                .bind(IMPORTED_OCR_VERSION)
                .bind(payload.ocr)
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
            }
            attachments_saved = 1;
            pdf_saved = payload.pdf_bytes.is_some();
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
