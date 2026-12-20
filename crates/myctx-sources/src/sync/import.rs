use std::collections::HashMap;
use std::io::Cursor;

use anyhow::anyhow;
use chrono::{DateTime, Utc};
use myctx_blobs::StoreLockGuard;
use myctx_core::db::{DbPools, TxContext, UploadTarget};
use myctx_core::error::{AppError, McpErrorCode};
use myctx_core::types::AuthUser;
use myctx_core::validated::{AuthScope, LinkRelation, SpaceName};
use sha2::{Digest as _, Sha256};
use sqlx::Row;
use uuid::Uuid;

use super::SourceSyncEngine;
use super::feed::cmp_opt_dates_oldest_first;
use super::types::{
    ImportEmailOutcome, ImportEmailRequest, ImportEmailStatus, ImportEmailThreadOutcome,
    ImportEmailThreadRequest, ImportThreadMessageRef, MAX_THREAD_IMPORT_MESSAGES,
    SourceImportStats, SourceImportedEmailSummary, SyncAuditContext,
};
use crate::email::{
    AttachmentSelection, ParseEmailWithSelectionError, ParsedEmail, PreparedEmailDocument,
    parse_rfc5322_with_selection, parse_thread_message_keys_from_header,
    prepare_email_document_for_import, prepare_email_thread_document_for_import,
};
use crate::imap::{ImapMessageFetchRef, normalize_imap_folder};
use crate::store::{SourceAuditAction, SourceAuditActor};

pub const MAX_INLINE_BYTEA_BYTES: u64 = 26_214_400;
const MAX_ATTACHMENT_INDICES: usize = 64;

impl SourceSyncEngine {
    /// Selectively import a single IMAP email into `context.documents` (+ optional safe PDF/image
    /// attachments into `vault.files` + optional `context.document_links` link) idempotently under
    /// `SET LOCAL ROLE <auth.db_role>`.
    ///
    /// - Never overwrites an already-imported active document (`outcome = Existing`, still applies
    ///   `link_to_id` idempotently when requested).
    /// - Never resurrects a soft-archived document (`outcome = ArchivedSkip`).
    /// - Verifies target space write access, optional link target, and vault privileges BEFORE
    ///   writing any bytes to `BlobStore::put` (zero orphan blobs).
    pub async fn import_source_email(
        &self,
        auth: &AuthUser,
        req: ImportEmailRequest,
    ) -> Result<ImportEmailOutcome, AppError> {
        self.import_source_email_with_audit(
            auth,
            req,
            SyncAuditContext {
                actor: SourceAuditActor::McpClient(&auth.actor),
                auth_key_id: None,
                session_jti: None,
            },
        )
        .await
    }

    /// Selectively import a single IMAP email with explicit caller attribution for `ingest.audit_log`.
    pub async fn import_source_email_with_audit(
        &self,
        auth: &AuthUser,
        req: ImportEmailRequest,
        audit: SyncAuditContext<'_>,
    ) -> Result<ImportEmailOutcome, AppError> {
        let folder = normalize_imap_folder(&req.folder)?;
        let common = parse_common_import_params(
            auth,
            req.space.as_deref(),
            req.link_to_id,
            req.link_relation.as_deref(),
            req.link_note.as_deref(),
            &req.reason,
            "Imported email via MCP",
        )?;
        let normalized_attachment_indices = req
            .attachment_indices
            .as_deref()
            .map(normalize_attachment_indices)
            .transpose()?;
        let effective_save_attachments = match normalized_attachment_indices.as_deref() {
            Some(indices) => !indices.is_empty(),
            None => req.save_attachments.unwrap_or(true),
        };

        let (source, imap_cfg, creds) = self.load_enabled_user_source(auth, req.source_id).await?;
        let fetched = self
            .transport
            .fetch_single_message(
                &imap_cfg,
                &creds,
                &folder,
                req.uid,
                req.uidvalidity,
                self.config.sources.max_message_bytes,
                &self.config.sources.allowed_private_hosts,
            )
            .await?;

        let save_attachments = req.save_attachments;
        let max_attachment_bytes = self.max_attachment_bytes();
        let raw_bytes = fetched.raw_rfc822;
        let parsed = tokio::task::spawn_blocking(move || {
            parse_email_for_import(
                &raw_bytes,
                save_attachments,
                normalized_attachment_indices.as_deref(),
                max_attachment_bytes,
            )
        })
        .await
        .map_err(|e| AppError::Internal(anyhow!("email parser task failed: {e}")))??;

        let prepared = prepare_email_document_for_import(
            source.id,
            &source.name,
            &creds.username,
            &fetched.folder,
            &imap_cfg,
            parsed,
            req.title.as_deref(),
            &req.tags,
        );

        let preflight = preflight_import(
            self,
            auth,
            &prepared.external_key,
            &common.target_space,
            common.link_spec.as_ref().map(|l| l.to_id),
            !prepared.attachments.is_empty(),
            "email",
            None,
        )
        .await?;

        match preflight {
            ImportPreflight::Archived { id, space, title } => Ok(ImportEmailOutcome {
                outcome: ImportEmailStatus::ArchivedSkip,
                document_id: id,
                space,
                title,
                external_key: prepared.external_key,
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
                    "failed auto-clearing dismissed triage row on existing email import",
                )
                .await;
                Ok(ImportEmailOutcome {
                    outcome: ImportEmailStatus::Existing,
                    document_id: id,
                    space,
                    title,
                    external_key: prepared.external_key,
                    attachments_saved: 0,
                    link_added,
                })
            }
            ImportPreflight::ReadyToCreate { can_access_vault }
            | ImportPreflight::ReadyToUpdate {
                can_access_vault, ..
            } => {
                // Stage attachments AFTER preflight succeeds (zero orphan blobs on denied/existing imports)
                let clear_key = prepared.external_key.clone();
                let outcome = self
                    .stage_and_insert_on_demand_email(
                        auth,
                        source.id,
                        common,
                        prepared,
                        can_access_vault && effective_save_attachments,
                        std::slice::from_ref(&clear_key),
                        "failed auto-clearing dismissed triage row after email import",
                    )
                    .await?;

                if outcome.outcome == ImportEmailStatus::Created {
                    self.record_audit(
                        auth.user_id,
                        auth.db_role.as_str(),
                        source.id,
                        SourceAuditAction::EmailImported,
                        audit,
                        serde_json::json!({
                            "document_id": outcome.document_id,
                            "space": outcome.space,
                            "folder": fetched.folder,
                            "uid": fetched.uid,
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

    /// Import an entire email conversation (`1..=25` unique messages) into ONE Markdown document in
    /// `context.documents` (+ deduplicated safe PDF/image attachments `<= 20` into `vault.files` +
    /// optional `context.document_links` link) idempotently under `SET LOCAL ROLE <auth.db_role>`.
    pub async fn import_source_email_thread(
        &self,
        auth: &AuthUser,
        req: ImportEmailThreadRequest,
    ) -> Result<ImportEmailThreadOutcome, AppError> {
        self.import_source_email_thread_with_audit(
            auth,
            req,
            SyncAuditContext {
                actor: SourceAuditActor::McpClient(&auth.actor),
                auth_key_id: None,
                session_jti: None,
            },
        )
        .await
    }

    /// Import an entire email conversation with explicit caller attribution for `ingest.audit_log`.
    pub async fn import_source_email_thread_with_audit(
        &self,
        auth: &AuthUser,
        req: ImportEmailThreadRequest,
        audit: SyncAuditContext<'_>,
    ) -> Result<ImportEmailThreadOutcome, AppError> {
        let fetch_refs = normalize_thread_import_refs(&req.messages)?;
        let common = parse_common_import_params(
            auth,
            req.space.as_deref(),
            req.link_to_id,
            req.link_relation.as_deref(),
            req.link_note.as_deref(),
            &req.reason,
            "Imported email thread",
        )?;
        let effective_save_attachments = req.save_attachments.unwrap_or(true);

        let (source, imap_cfg, creds) = self.load_enabled_user_source(auth, req.source_id).await?;
        let fetched_messages = self
            .transport
            .fetch_messages_by_uid(
                &imap_cfg,
                &creds,
                &fetch_refs,
                self.config.sources.max_message_bytes,
                &self.config.sources.allowed_private_hosts,
            )
            .await?;

        let max_attachment_bytes = self.max_attachment_bytes();
        let save_attachments = req.save_attachments;
        let mut sorted_messages: Vec<(String, u32, ParsedEmail)> =
            tokio::task::spawn_blocking(move || {
                let mut out = Vec::with_capacity(fetched_messages.len());
                for msg in fetched_messages {
                    let parsed = parse_email_for_import(
                        &msg.raw_rfc822,
                        save_attachments,
                        None,
                        max_attachment_bytes,
                    )?;
                    out.push((msg.folder, msg.uid, parsed));
                }
                Ok::<_, AppError>(out)
            })
            .await
            .map_err(|e| AppError::Internal(anyhow!("email parser task failed: {e}")))??;

        sorted_messages.sort_by(|(_, uid_a, a), (_, uid_b, b)| {
            cmp_opt_dates_oldest_first(a.date, b.date).then_with(|| uid_a.cmp(uid_b))
        });

        let mut prepared = prepare_email_thread_document_for_import(
            source.id,
            &source.name,
            &creds.username,
            &imap_cfg,
            sorted_messages,
            req.title.as_deref(),
            &req.tags,
        );

        let preflight = preflight_import(
            self,
            auth,
            &prepared.document.external_key,
            &common.target_space,
            common.link_spec.as_ref().map(|l| l.to_id),
            !prepared.document.attachments.is_empty(),
            "email thread",
            Some(prepared.member_external_keys.clone()),
        )
        .await?;

        let member_keys = prepared.member_external_keys;
        let message_count = prepared.message_count;

        match preflight {
            ImportPreflight::Archived { id, space, title } => Ok(ImportEmailThreadOutcome {
                outcome: ImportEmailStatus::ArchivedSkip,
                document_id: id,
                space,
                title,
                external_key: prepared.document.external_key,
                attachments_saved: 0,
                link_added: false,
                messages_imported: 0,
            }),
            ImportPreflight::Existing { id, space, title } => {
                let link_added = self
                    .upsert_document_link_if_requested(auth, id, common.link_spec, common.reason)
                    .await?;
                self.clear_dismissed_triage_keys(
                    auth.user_id,
                    source.id,
                    &member_keys,
                    "failed auto-clearing dismissed triage row after email thread import",
                )
                .await;
                Ok(ImportEmailThreadOutcome {
                    outcome: ImportEmailStatus::Existing,
                    document_id: id,
                    space,
                    title,
                    external_key: prepared.document.external_key,
                    attachments_saved: 0,
                    link_added,
                    messages_imported: 0,
                })
            }
            ImportPreflight::ReadyToUpdate {
                id,
                can_access_vault,
            } => {
                let (staged, has_inline_bytea, write_lock) = stage_attachments_for_import(
                    self,
                    &import_context(self, auth),
                    &mut prepared.document,
                    UploadTarget::Edit(id),
                    can_access_vault && effective_save_attachments,
                )
                .await?;
                let payload = ExistingThreadUpdate {
                    document_id: id,
                    title: prepared.document.title,
                    body: prepared.document.body,
                    tags: prepared.document.tags,
                    starts_on: prepared.document.starts_on,
                    external_key: prepared.document.external_key,
                    attachments: staged,
                    link: common.link_spec,
                    messages_imported: message_count,
                };
                let outcome = self
                    .run_write_tx(
                        auth.user_id,
                        auth.scopes.clone(),
                        auth.actor.clone(),
                        auth.credential_id.clone(),
                        common.reason,
                        has_inline_bytea,
                        move |tx| Box::pin(update_existing_thread_in_tx(tx, payload)),
                    )
                    .await?;
                drop(write_lock);
                self.wake_after_import(outcome.attachments_saved > 0);
                self.clear_dismissed_triage_keys(
                    auth.user_id,
                    source.id,
                    &member_keys,
                    "failed auto-clearing dismissed triage row after email thread import",
                )
                .await;
                self.record_audit(
                    auth.user_id,
                    auth.db_role.as_str(),
                    source.id,
                    SourceAuditAction::EmailImported,
                    audit,
                    serde_json::json!({
                        "kind": "email_thread",
                        "updated": true,
                        "document_id": outcome.document_id,
                        "space": outcome.space,
                        "messages_imported": outcome.messages_imported,
                        "attachments_saved": outcome.attachments_saved,
                        "link_added": outcome.link_added,
                    }),
                )
                .await;
                Ok(outcome)
            }
            ImportPreflight::ReadyToCreate { can_access_vault } => {
                let base_outcome = self
                    .stage_and_insert_on_demand_email(
                        auth,
                        source.id,
                        common,
                        prepared.document,
                        can_access_vault && effective_save_attachments,
                        &member_keys,
                        "failed auto-clearing dismissed triage row after email thread import",
                    )
                    .await?;

                let messages_imported = if base_outcome.outcome == ImportEmailStatus::Created {
                    message_count
                } else {
                    0
                };
                let outcome = ImportEmailThreadOutcome {
                    outcome: base_outcome.outcome,
                    document_id: base_outcome.document_id,
                    space: base_outcome.space,
                    title: base_outcome.title,
                    external_key: base_outcome.external_key,
                    attachments_saved: base_outcome.attachments_saved,
                    link_added: base_outcome.link_added,
                    messages_imported,
                };

                if outcome.outcome == ImportEmailStatus::Created {
                    self.record_audit(
                        auth.user_id,
                        auth.db_role.as_str(),
                        source.id,
                        SourceAuditAction::EmailImported,
                        audit,
                        serde_json::json!({
                            "kind": "email_thread",
                            "document_id": outcome.document_id,
                            "space": outcome.space,
                            "messages_imported": outcome.messages_imported,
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

    #[allow(clippy::too_many_arguments)]
    async fn stage_and_insert_on_demand_email(
        &self,
        auth: &AuthUser,
        source_id: Uuid,
        common: CommonImportParams,
        mut document: PreparedEmailDocument,
        should_stage: bool,
        clear_keys: &[String],
        clear_warn_ctx: &'static str,
    ) -> Result<ImportEmailOutcome, AppError> {
        let (staged, has_inline_bytea, write_lock) = stage_attachments_for_import(
            self,
            &import_context(self, auth),
            &mut document,
            UploadTarget::NewDocument,
            should_stage,
        )
        .await?;
        let payload = OnDemandEmailInsert {
            target_space: common.target_space,
            title: document.title,
            body: document.body,
            tags: document.tags,
            starts_on: document.starts_on,
            external_key: document.external_key,
            attachments: staged,
            link: common.link_spec,
        };
        let outcome = self
            .run_write_tx(
                auth.user_id,
                auth.scopes.clone(),
                auth.actor.clone(),
                auth.credential_id.clone(),
                common.reason,
                has_inline_bytea,
                move |tx| Box::pin(insert_on_demand_email_in_tx(tx, payload)),
            )
            .await?;
        drop(write_lock);
        if outcome.outcome == ImportEmailStatus::Created {
            self.wake_after_import(outcome.attachments_saved > 0);
        }

        if matches!(
            outcome.outcome,
            ImportEmailStatus::Created | ImportEmailStatus::Existing
        ) {
            self.clear_dismissed_triage_keys(auth.user_id, source_id, clear_keys, clear_warn_ctx)
                .await;
        }
        Ok(outcome)
    }
}

fn import_context(engine: &SourceSyncEngine, auth: &AuthUser) -> TxContext {
    TxContext::read_only(
        auth.user_id,
        auth.scopes.clone(),
        auth.actor.clone(),
        engine.pools.default_statement_timeout_ms(),
    )
    .with_credential_id(auth.credential_id.clone())
}

#[allow(clippy::too_many_arguments)]
pub async fn preflight_import(
    engine: &SourceSyncEngine,
    auth: &AuthUser,
    external_key: &str,
    target_space: &str,
    link_to_id: Option<Uuid>,
    check_vault: bool,
    document_label: &'static str,
    thread_member_keys: Option<Vec<String>>,
) -> Result<ImportPreflight, AppError> {
    let preflight_ctx = import_context(engine, auth);
    let pf_key = external_key.to_string();
    let pf_space = target_space.to_string();
    let pf_role = auth.db_role.as_str().to_string();
    engine.pools
        .with_user_tx(&preflight_ctx, move |tx| {
            Box::pin(async move {
                if let Some(existing) =
                    query_existing_document_in_tx(tx, &pf_key, thread_member_keys.is_some()).await?
                {
                    if existing.archived {
                        return Ok(ImportPreflight::Archived {
                            id: existing.id,
                            space: existing.space,
                            title: existing.title,
                        });
                    }
                    if let Some(to_id) = link_to_id {
                        verify_existing_document_link_in_tx(
                            tx,
                            existing.id,
                            existing.my_access,
                            to_id,
                            document_label,
                        )
                        .await?;
                    }
                    if let Some(member_keys) = thread_member_keys {
                        let covered = existing
                            .thread_header
                            .as_deref()
                            .map(parse_thread_message_keys_from_header)
                            .unwrap_or_default();
                        let has_new_members = !covered.is_empty()
                            && member_keys.iter().any(|k| !covered.contains(k));
                        if has_new_members {
                            if existing.my_access < 2 {
                                return Err(AppError::tool(
                                    McpErrorCode::WriteAccessDenied,
                                    "You have read-only access to the existing imported email thread and cannot update it with new replies.",
                                ));
                            }
                            // A sender can steer a new conversation onto an old thread key, so
                            // only merge when every reader of the record can read the destination.
                            if document_has_readers_outside_space_in_tx(tx, existing.id, &pf_space)
                                .await?
                            {
                                return Err(AppError::Conflict(format!(
                                    "This thread is already saved as \"{}\" in `{}`, and people who cannot read `{pf_space}` can read that record, so the new replies were not added. Confirm with the user, then import again with a destination all of them can read, or import the new messages one at a time.",
                                    existing.title, existing.space
                                )));
                            }
                            let can_access_vault = if check_vault {
                                check_vault_files_insert_privilege_in_tx(tx).await?
                            } else {
                                false
                            };
                            return Ok(ImportPreflight::ReadyToUpdate {
                                id: existing.id,
                                can_access_vault,
                            });
                        }
                    }
                    return Ok(ImportPreflight::Existing {
                        id: existing.id,
                        space: existing.space,
                        title: existing.title,
                    });
                }
                let can_access_vault = verify_new_document_preflight_in_tx(
                    tx,
                    &pf_space,
                    &pf_role,
                    link_to_id,
                    check_vault,
                )
                .await?;
                Ok(ImportPreflight::ReadyToCreate { can_access_vault })
            })
        })
        .await
}

pub async fn stage_attachments_for_import(
    engine: &SourceSyncEngine,
    ctx: &TxContext,
    document: &mut PreparedEmailDocument,
    target: UploadTarget,
    should_stage: bool,
) -> Result<(Vec<StagedAttachment>, bool, Option<StoreLockGuard>), AppError> {
    let attachments = std::mem::take(&mut document.attachments);
    if !should_stage || attachments.is_empty() {
        return Ok((Vec::new(), false, None));
    }
    let bytes = attachments.iter().map(|a| a.bytes.len() as u64).sum();
    let budget = engine.pools.upload_budget(ctx, target).await?;
    budget.check_content(&document.title, &document.body)?;
    budget.check_size(bytes)?;
    let inline_threshold = engine
        .config
        .files
        .inline_threshold_bytes
        .min(MAX_INLINE_BYTEA_BYTES);
    let mut staged = Vec::with_capacity(attachments.len());
    let mut has_inline_bytea = false;
    let mut write_lock: Option<StoreLockGuard> = None;
    for att in attachments {
        let len = att.bytes.len() as u64;
        if inline_threshold > 0 && len <= inline_threshold {
            has_inline_bytea = true;
            let checksum = hex::encode(Sha256::digest(&att.bytes));
            staged.push(StagedAttachment::Inline {
                filename: att.filename,
                mime_type: att.mime_type,
                bytes: att.bytes,
                checksum,
            });
        } else {
            // Hold shared `.maintenance.lock` on `LocalEncrypted` default stores before
            // `blobs.put` through the caller's PostgreSQL `vault.files` commit (RFC 0008 Section 5.5).
            if write_lock.is_none()
                && let Some(ref registry) = engine.registry
            {
                write_lock = registry.acquire_default_write_lock().await?;
            }
            // Content-addressed / encrypted blob fsync BEFORE Postgres `vault.files` commit.
            let put = engine
                .blobs
                .put(
                    Box::pin(Cursor::new(att.bytes)),
                    engine.config.files.max_blob_bytes,
                )
                .await?;
            let external_size_bytes = i64::try_from(put.size_bytes).map_err(|_| {
                AppError::PayloadTooLarge("Attachment size exceeds BIGINT maximum.".to_string())
            })?;
            staged.push(StagedAttachment::Blob {
                filename: att.filename,
                mime_type: att.mime_type,
                external_uri: put.blob_ref.to_uri(),
                external_size_bytes,
                checksum: put.sha256_hex,
            });
        }
    }
    Ok((staged, has_inline_bytea, write_lock))
}

pub enum StagedAttachment {
    Blob {
        filename: String,
        mime_type: &'static str,
        external_uri: String,
        external_size_bytes: i64,
        checksum: String,
    },
    Inline {
        filename: String,
        mime_type: &'static str,
        bytes: Vec<u8>,
        checksum: String,
    },
}

/// Query imported-document counts and up to 5 most recent active imported documents per source
/// across all caller-visible spaces (`email:<src32>:%` and `paperless:<src32>:%`), respecting full RLS.
pub async fn query_source_import_stats(
    pools: &DbPools,
    auth: &AuthUser,
    source_ids: &[Uuid],
) -> Result<HashMap<Uuid, SourceImportStats>, AppError> {
    if source_ids.is_empty() || !auth.scopes.has(AuthScope::ContextRead) {
        return Ok(HashMap::new());
    }

    let mut prefix_to_id: HashMap<String, Uuid> = HashMap::with_capacity(source_ids.len());
    let mut patterns: Vec<String> = Vec::with_capacity(source_ids.len() * 3);
    for &id in source_ids {
        let src32 = id.simple().to_string();
        if prefix_to_id.insert(src32.clone(), id).is_none() {
            patterns.push(format!("email:{src32}:%"));
            patterns.push(format!("thread:{src32}:%"));
            patterns.push(format!("paperless:{src32}:%"));
        }
    }

    let tx_ctx = TxContext::read_only(
        auth.user_id,
        auth.scopes.clone(),
        auth.actor.clone(),
        pools.default_statement_timeout_ms(),
    )
    .with_credential_id(auth.credential_id.clone());

    let (counts, recents) = pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let count_rows = sqlx::query(
                    "SELECT split_part(external_key, ':', 2) AS src32, COUNT(*)::BIGINT AS cnt
                     FROM context.active_documents
                     WHERE external_key LIKE ANY($1)
                     GROUP BY 1",
                )
                .bind(&patterns)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let mut counts: HashMap<String, i64> = HashMap::with_capacity(count_rows.len());
                for row in count_rows {
                    let src32: String = row.get("src32");
                    let cnt: i64 = row.get("cnt");
                    counts.insert(src32, cnt);
                }

                let recent_rows = sqlx::query(
                    "WITH ranked AS (
                       SELECT
                         split_part(i.external_key, ':', 2) AS src32,
                         i.id,
                         i.title,
                         i.space,
                         i.updated_at,
                         (
                           SELECT COUNT(*)::BIGINT
                           FROM context.document_links l
                           WHERE l.from_id = i.id OR l.to_id = i.id
                         ) AS link_count,
                         ROW_NUMBER() OVER (
                           PARTITION BY split_part(i.external_key, ':', 2)
                           ORDER BY i.updated_at DESC
                         ) AS rn
                       FROM context.active_documents i
                       WHERE i.external_key LIKE ANY($1)
                     )
                     SELECT src32, id, title, space, updated_at, link_count
                     FROM ranked
                     WHERE rn <= 5
                     ORDER BY src32, rn",
                )
                .bind(&patterns)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let mut recents: HashMap<String, Vec<SourceImportedEmailSummary>> = HashMap::new();
                for row in recent_rows {
                    let src32: String = row.get("src32");
                    recents
                        .entry(src32)
                        .or_default()
                        .push(SourceImportedEmailSummary {
                            id: row.get("id"),
                            title: row.get("title"),
                            space: row.get("space"),
                            updated_at: row.get("updated_at"),
                            link_count: row.get("link_count"),
                        });
                }

                Ok((counts, recents))
            })
        })
        .await?;

    let mut out: HashMap<Uuid, SourceImportStats> = HashMap::with_capacity(prefix_to_id.len());
    for (src32, id) in prefix_to_id {
        let imported_count = counts.get(&src32).copied().unwrap_or(0);
        let recent_imported = recents.get(&src32).cloned().unwrap_or_default();
        out.insert(
            id,
            SourceImportStats {
                imported_count,
                recent_imported,
            },
        );
    }
    Ok(out)
}

pub struct LinkSpec {
    pub to_id: Uuid,
    pub relation: String,
    pub note: String,
}

pub struct CommonImportParams {
    pub target_space: String,
    pub link_spec: Option<LinkSpec>,
    pub reason: String,
}

pub enum ImportPreflight {
    Archived {
        id: Uuid,
        space: String,
        title: String,
    },
    Existing {
        id: Uuid,
        space: String,
        title: String,
    },
    ReadyToUpdate {
        id: Uuid,
        can_access_vault: bool,
    },
    ReadyToCreate {
        can_access_vault: bool,
    },
}

struct ExistingDocumentRow {
    id: Uuid,
    space: String,
    title: String,
    archived: bool,
    my_access: i16,
    thread_header: Option<String>,
}

pub struct OnDemandDocumentMeta<'a> {
    pub target_space: &'a str,
    pub title: &'a str,
    pub body: &'a str,
    pub tags: &'a [String],
    pub starts_on: Option<DateTime<Utc>>,
    pub external_key: &'a str,
    pub link: Option<&'a LinkSpec>,
    pub existing_document_label: &'static str,
    pub concurrent_conflict_msg: &'static str,
}

pub enum OnDemandDocumentUpsert {
    ArchivedSkip {
        id: Uuid,
        space: String,
        title: String,
    },
    Existing {
        id: Uuid,
        space: String,
        title: String,
        link_added: bool,
    },
    Created {
        id: Uuid,
        space: String,
        title: String,
    },
}

pub fn parse_common_import_params(
    auth: &AuthUser,
    space: Option<&str>,
    link_to_id: Option<Uuid>,
    link_relation: Option<&str>,
    link_note: Option<&str>,
    reason: &str,
    default_reason: &str,
) -> Result<CommonImportParams, AppError> {
    let target_space = match space {
        Some(raw) => normalize_target_space(raw)?,
        None => auth.db_role.as_str().to_string(),
    };
    let link_spec = match link_to_id {
        Some(to_id) => {
            let relation = match link_relation {
                Some(r) => validate_link_relation(r)?,
                None => "related_to".to_string(),
            };
            let note = match link_note {
                Some(n) => {
                    let trimmed = n.trim();
                    if trimmed.chars().count() > 500 {
                        return Err(AppError::tool(
                            McpErrorCode::InvalidInput,
                            "Link note must be <= 500 characters.",
                        ));
                    }
                    trimmed.to_string()
                }
                None => String::new(),
            };
            Some(LinkSpec {
                to_id,
                relation,
                note,
            })
        }
        None => None,
    };
    let reason = if reason.trim().is_empty() {
        default_reason.to_string()
    } else {
        reason.trim().chars().take(200).collect()
    };
    Ok(CommonImportParams {
        target_space,
        link_spec,
        reason,
    })
}

// Not scoped by space on purpose: a record moved to a circle must still be found. Safe because
// only the source owner can set a source-shaped key (context.trg_documents_source_key_guard).
async fn query_existing_document_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    external_key: &str,
    include_thread_header: bool,
) -> Result<Option<ExistingDocumentRow>, AppError> {
    let row = sqlx::query(
        "SELECT
           id,
           space,
           title,
           (archived_at IS NOT NULL) AS archived,
           context.my_document_access(id) AS my_access,
           CASE WHEN $2 THEN left(body, 4096) ELSE NULL END AS thread_header
         FROM context.documents
         WHERE external_key = $1
         ORDER BY archived_at NULLS FIRST, updated_at DESC
         LIMIT 1",
    )
    .bind(external_key)
    .bind(include_thread_header)
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    Ok(row.map(|r| ExistingDocumentRow {
        id: r.get("id"),
        space: r.get("space"),
        title: r.get("title"),
        archived: r.get("archived"),
        my_access: r.get("my_access"),
        thread_header: r.get("thread_header"),
    }))
}

/// True when someone who cannot read `target_space` can read the document: a link to another
/// circle, or a direct grant to a user other than the caller who is not in `target_space`.
/// (auto_co_own adds circle owners as direct members, hence the circle_members exclusion.)
async fn document_has_readers_outside_space_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    document_id: Uuid,
    target_space: &str,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT EXISTS (
           SELECT 1 FROM context.document_circles ic
           WHERE ic.document_id = $1 AND ic.circle <> $2
         ) OR EXISTS (
           SELECT 1 FROM context.document_members im
           WHERE im.document_id = $1
             AND im.user_id <> context.acting_user_id()
             AND NOT EXISTS (
               SELECT 1 FROM context.circle_members cm
               WHERE cm.circle = $2 AND cm.user_id = im.user_id
             )
         )",
    )
    .bind(document_id)
    .bind(target_space)
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)
}

async fn verify_link_target_exists_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    to_id: Uuid,
) -> Result<(), AppError> {
    let target_ok = sqlx::query("SELECT 1 FROM context.documents WHERE id = $1")
        .bind(to_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;
    if target_ok.is_none() {
        return Err(AppError::tool(
            McpErrorCode::NotFound,
            "Link target document not found or not accessible.",
        ));
    }
    Ok(())
}

async fn verify_existing_document_link_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    document_id: Uuid,
    my_access: i16,
    to_id: Uuid,
    document_label: &'static str,
) -> Result<(), AppError> {
    if to_id == document_id {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Cannot link a document to itself.",
        ));
    }
    if my_access < 2 {
        return Err(AppError::tool(
            McpErrorCode::WriteAccessDenied,
            format!(
                "You have read-only access to the existing imported {document_label} and cannot add links from it."
            ),
        ));
    }
    verify_link_target_exists_in_tx(tx, to_id).await
}

async fn verify_new_document_preflight_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    target_space: &str,
    caller_role: &str,
    link_to_id: Option<Uuid>,
    check_vault: bool,
) -> Result<bool, AppError> {
    // Verify write permission in target space/circle BEFORE touching BlobStore.
    if target_space != caller_role {
        let circle_access: i16 = sqlx::query_scalar("SELECT context.my_circle_access($1)")
            .bind(target_space)
            .fetch_one(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?;
        if circle_access < 2 {
            return Err(AppError::tool(
                McpErrorCode::SpaceAccessDenied,
                "Target space does not exist or you do not have write access to it.",
            ));
        }
    }
    if let Some(to_id) = link_to_id {
        verify_link_target_exists_in_tx(tx, to_id).await?;
    }
    if check_vault {
        check_vault_files_insert_privilege_in_tx(tx).await
    } else {
        Ok(false)
    }
}

pub async fn apply_link_to_existing_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    document_id: Uuid,
    my_access: i16,
    link: Option<&LinkSpec>,
    document_label: &'static str,
) -> Result<bool, AppError> {
    let Some(link) = link else {
        return Ok(false);
    };
    if my_access < 2 {
        return Err(AppError::tool(
            McpErrorCode::WriteAccessDenied,
            format!(
                "You have read-only access to the existing imported {document_label} and cannot add links from it."
            ),
        ));
    }
    upsert_document_link_in_tx(tx, document_id, link).await
}

pub async fn upsert_on_demand_document_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    meta: &OnDemandDocumentMeta<'_>,
) -> Result<OnDemandDocumentUpsert, AppError> {
    // Re-check across all visible spaces inside the write tx to handle concurrent imports cleanly.
    if let Some(existing) = query_existing_document_in_tx(tx, meta.external_key, false).await? {
        if existing.archived {
            return Ok(OnDemandDocumentUpsert::ArchivedSkip {
                id: existing.id,
                space: existing.space,
                title: existing.title,
            });
        }
        let link_added = apply_link_to_existing_in_tx(
            tx,
            existing.id,
            existing.my_access,
            meta.link,
            meta.existing_document_label,
        )
        .await?;
        return Ok(OnDemandDocumentUpsert::Existing {
            id: existing.id,
            space: existing.space,
            title: existing.title,
            link_added,
        });
    }

    let inserted_row = sqlx::query(
        "INSERT INTO context.documents (space, title, body, tags, starts_on, external_key)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (space, external_key)
           WHERE external_key IS NOT NULL AND archived_at IS NULL
         DO NOTHING
         RETURNING id, space, title",
    )
    .bind(meta.target_space)
    .bind(meta.title)
    .bind(meta.body)
    .bind(meta.tags)
    .bind(meta.starts_on)
    .bind(meta.external_key)
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let Some(inserted_row) = inserted_row else {
        // Concurrent import or background sync won the unique active (space, external_key) race.
        // Re-select the winning visible active row and return idempotent `existing`.
        let winner = sqlx::query(
            "SELECT id, space, title, context.my_document_access(id) AS my_access
             FROM context.documents
             WHERE external_key = $1 AND archived_at IS NULL
             ORDER BY updated_at DESC
             LIMIT 1",
        )
        .bind(meta.external_key)
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;

        let Some(row) = winner else {
            return Err(AppError::Conflict(meta.concurrent_conflict_msg.to_string()));
        };
        let id: Uuid = row.get("id");
        let space: String = row.get("space");
        let title: String = row.get("title");
        let my_access: i16 = row.get("my_access");
        let link_added = apply_link_to_existing_in_tx(
            tx,
            id,
            my_access,
            meta.link,
            meta.existing_document_label,
        )
        .await?;
        return Ok(OnDemandDocumentUpsert::Existing {
            id,
            space,
            title,
            link_added,
        });
    };

    Ok(OnDemandDocumentUpsert::Created {
        id: inserted_row.get("id"),
        space: inserted_row.get("space"),
        title: inserted_row.get("title"),
    })
}

struct OnDemandEmailInsert {
    pub target_space: String,
    title: String,
    body: String,
    tags: Vec<String>,
    pub starts_on: Option<DateTime<Utc>>,
    external_key: String,
    attachments: Vec<StagedAttachment>,
    link: Option<LinkSpec>,
}

pub async fn upsert_document_link_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    from_id: Uuid,
    link: &LinkSpec,
) -> Result<bool, AppError> {
    if from_id == link.to_id {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Cannot link a document to itself.",
        ));
    }
    let existing_note: Option<String> = sqlx::query_scalar(
        "SELECT note FROM context.document_links WHERE from_id = $1 AND to_id = $2 AND relation = $3",
    )
    .bind(from_id)
    .bind(link.to_id)
    .bind(&link.relation)
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    sqlx::query(
        "INSERT INTO context.document_links (from_id, to_id, relation, note)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (from_id, to_id, relation) DO UPDATE SET note = EXCLUDED.note",
    )
    .bind(from_id)
    .bind(link.to_id)
    .bind(&link.relation)
    .bind(&link.note)
    .execute(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    Ok(existing_note.as_deref() != Some(link.note.as_str()))
}

async fn insert_on_demand_email_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    payload: OnDemandEmailInsert,
) -> Result<ImportEmailOutcome, AppError> {
    let meta = OnDemandDocumentMeta {
        target_space: &payload.target_space,
        title: &payload.title,
        body: &payload.body,
        tags: &payload.tags,
        starts_on: payload.starts_on,
        external_key: &payload.external_key,
        link: payload.link.as_ref(),
        existing_document_label: "email",
        concurrent_conflict_msg: "Email was concurrently imported in this space; retry to inspect the existing document.",
    };
    let (document_id, space, title) = match upsert_on_demand_document_in_tx(tx, &meta).await? {
        OnDemandDocumentUpsert::ArchivedSkip { id, space, title } => {
            return Ok(ImportEmailOutcome {
                outcome: ImportEmailStatus::ArchivedSkip,
                document_id: id,
                space,
                title,
                external_key: payload.external_key,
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
            return Ok(ImportEmailOutcome {
                outcome: ImportEmailStatus::Existing,
                document_id: id,
                space,
                title,
                external_key: payload.external_key,
                attachments_saved: 0,
                link_added,
            });
        }
        OnDemandDocumentUpsert::Created { id, space, title } => (id, space, title),
    };

    let attachments_saved =
        insert_staged_attachments_in_tx(tx, document_id, payload.attachments).await?;

    let link_added = if let Some(ref link) = payload.link {
        upsert_document_link_in_tx(tx, document_id, link).await?
    } else {
        false
    };

    Ok(ImportEmailOutcome {
        outcome: ImportEmailStatus::Created,
        document_id,
        space,
        title,
        external_key: payload.external_key,
        attachments_saved,
        link_added,
    })
}

struct ExistingThreadUpdate {
    document_id: Uuid,
    title: String,
    body: String,
    tags: Vec<String>,
    pub starts_on: Option<DateTime<Utc>>,
    external_key: String,
    attachments: Vec<StagedAttachment>,
    link: Option<LinkSpec>,
    messages_imported: usize,
}

pub async fn check_vault_files_insert_privilege_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> Result<bool, AppError> {
    let row = sqlx::query(
        "SELECT
           pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AS has_vault_schema,
           context.has_scope('vault:write') AS has_vault_write",
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    let has_vault_schema: bool = row.get("has_vault_schema");
    let has_vault_write: bool = row.get("has_vault_write");
    if has_vault_schema && has_vault_write {
        sqlx::query_scalar::<_, bool>(
            "SELECT pg_catalog.has_table_privilege(current_user, 'vault.files', 'INSERT')",
        )
        .fetch_one(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)
    } else {
        Ok(false)
    }
}

pub async fn insert_staged_attachments_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    document_id: Uuid,
    attachments: Vec<StagedAttachment>,
) -> Result<u32, AppError> {
    let mut attachments_saved = 0u32;
    for att in attachments {
        let rows_affected = match att {
            StagedAttachment::Blob {
                filename,
                mime_type,
                external_uri,
                external_size_bytes,
                checksum,
            } => sqlx::query(
                "INSERT INTO vault.files (document_id, filename, description, mime_type, external_uri, external_size_bytes, checksum)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (document_id, external_uri)
                   WHERE external_uri IS NOT NULL AND archived_at IS NULL
                 DO NOTHING",
            )
            .bind(document_id)
            .bind(&filename)
            .bind("Email attachment")
            .bind(mime_type)
            .bind(&external_uri)
            .bind(external_size_bytes)
            .bind(&checksum)
            .execute(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?
            .rows_affected(),
            StagedAttachment::Inline {
                filename,
                mime_type,
                bytes,
                checksum,
            } => sqlx::query(
                "INSERT INTO vault.files (document_id, filename, description, mime_type, data)
                 SELECT $1::uuid, $2::text, $3::text, $4::text, $5::bytea
                 WHERE NOT EXISTS (
                   SELECT 1
                   FROM vault.files
                   WHERE document_id = $1
                     AND checksum = $6
                     AND archived_at IS NULL
                 )",
            )
            .bind(document_id)
            .bind(&filename)
            .bind("Email attachment")
            .bind(mime_type)
            .bind(bytes.as_slice())
            .bind(&checksum)
            .execute(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?
            .rows_affected(),
        };
        if rows_affected > 0 {
            attachments_saved = attachments_saved.saturating_add(1);
        }
    }
    Ok(attachments_saved)
}

async fn update_existing_thread_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    payload: ExistingThreadUpdate,
) -> Result<ImportEmailThreadOutcome, AppError> {
    let row = sqlx::query(
        "UPDATE context.documents
         SET title = $2, body = $3, tags = $4, starts_on = $5
         WHERE id = $1 AND archived_at IS NULL
         RETURNING id, space, title",
    )
    .bind(payload.document_id)
    .bind(&payload.title)
    .bind(&payload.body)
    .bind(&payload.tags)
    .bind(payload.starts_on)
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let Some(row) = row else {
        return Err(AppError::Conflict(
            "Email thread was archived or modified concurrently; refresh and retry.".to_string(),
        ));
    };
    let document_id: Uuid = row.get("id");
    let space: String = row.get("space");
    let title: String = row.get("title");

    let attachments_saved =
        insert_staged_attachments_in_tx(tx, document_id, payload.attachments).await?;

    let link_added = if let Some(ref link) = payload.link {
        upsert_document_link_in_tx(tx, document_id, link).await?
    } else {
        false
    };

    Ok(ImportEmailThreadOutcome {
        outcome: ImportEmailStatus::Existing,
        document_id,
        space,
        title,
        external_key: payload.external_key,
        attachments_saved,
        link_added,
        messages_imported: payload.messages_imported,
    })
}

pub fn normalize_thread_import_refs(
    messages: &[ImportThreadMessageRef],
) -> Result<Vec<ImapMessageFetchRef>, AppError> {
    if messages.is_empty() || messages.len() > MAX_THREAD_IMPORT_MESSAGES {
        return Err(AppError::BadRequest(format!(
            "`messages` must contain between 1 and {MAX_THREAD_IMPORT_MESSAGES} email references."
        )));
    }

    let mut seen_pair: HashMap<(String, u32), u32> = HashMap::with_capacity(messages.len());
    let mut out = Vec::with_capacity(messages.len());
    for m in messages {
        let folder = normalize_imap_folder(&m.folder)?;
        if m.uid == 0 {
            return Err(AppError::BadRequest(
                "Each message `uid` must be >= 1.".to_string(),
            ));
        }
        if m.uidvalidity == 0 {
            return Err(AppError::BadRequest(
                "Each message `uidvalidity` must be >= 1.".to_string(),
            ));
        }
        let key = (folder.clone(), m.uid);
        if let Some(&prev_uv) = seen_pair.get(&key) {
            if prev_uv != m.uidvalidity {
                return Err(AppError::BadRequest(format!(
                    "Conflicting `uidvalidity` for folder {folder:?} UID {}.",
                    m.uid
                )));
            }
            continue;
        }
        seen_pair.insert(key, m.uidvalidity);
        out.push(ImapMessageFetchRef {
            folder,
            uid: m.uid,
            uidvalidity: m.uidvalidity,
        });
    }

    if out.is_empty() {
        return Err(AppError::BadRequest(format!(
            "`messages` must contain between 1 and {MAX_THREAD_IMPORT_MESSAGES} unique email references."
        )));
    }
    Ok(out)
}

pub fn normalize_target_space(raw: &str) -> Result<String, AppError> {
    SpaceName::try_new(raw)
        .map(SpaceName::into_inner)
        .map_err(AppError::from)
}

pub fn validate_link_relation(raw: &str) -> Result<String, AppError> {
    LinkRelation::try_new(raw)
        .map(LinkRelation::into_inner)
        .map_err(AppError::from)
}

pub fn normalize_attachment_indices(indices: &[usize]) -> Result<Vec<usize>, AppError> {
    if indices.len() > MAX_ATTACHMENT_INDICES {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("Too many attachment_indices: maximum is {MAX_ATTACHMENT_INDICES}."),
        ));
    }
    let mut out = indices.to_vec();
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

pub fn parse_email_for_import(
    raw_bytes: &[u8],
    save_attachments: Option<bool>,
    attachment_indices: Option<&[usize]>,
    max_attachment_bytes: u64,
) -> Result<ParsedEmail, AppError> {
    let normalized = attachment_indices
        .map(normalize_attachment_indices)
        .transpose()?;
    let selection = match normalized.as_deref() {
        Some(indices) => AttachmentSelection::Indices(indices),
        None if save_attachments.unwrap_or(true) => AttachmentSelection::All,
        None => AttachmentSelection::None,
    };
    match parse_rfc5322_with_selection(raw_bytes, selection, max_attachment_bytes) {
        Ok((parsed, _)) => Ok(parsed),
        Err(ParseEmailWithSelectionError::MalformedMessage) => Err(AppError::UnprocessableEntity(
            "Unable to parse RFC 5322 email message.".to_string(),
        )),
        Err(ParseEmailWithSelectionError::InvalidAttachmentIndex { index, count }) => {
            Err(AppError::tool(
                McpErrorCode::InvalidInput,
                format!("Invalid attachment index {index}: email has {count} attachment(s)."),
            ))
        }
    }
}
