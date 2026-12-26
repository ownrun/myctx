use std::collections::HashMap;
use std::io::Cursor;

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_blobs::StoreLockGuard;
use myctx_core::db::{DbPools, TxContext, UploadTarget};
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::types::AuthUser;
use myctx_core::{RowEntityUuid, RowTimestamp, RowValidated};
use myctx_types::{
    AuthScope, DocumentUuid, ExternalKey, ImapFolder, ImapUid, McpAuditReason, SourceUuid,
    SpaceName, Username,
};
use sha2::{Digest as _, Sha256};
use sqlx::Row;

use super::feed::cmp_opt_dates_oldest_first;
use super::types::{
    ImportEmailOutcome, ImportEmailRequest, ImportEmailStatus, ImportEmailThreadOutcome,
    ImportEmailThreadRequest, ImportLink, ImportOptions, SourceImportStats,
    SourceImportedEmailSummary, SyncAuditContext,
};
use super::{SourceSyncEngine, SyncActor};
use crate::email::{
    AttachmentSelection, EmailSource, ParseEmailWithSelectionError, ParsedEmail,
    PreparedEmailDocument, parse_rfc5322_with_selection, parse_thread_message_keys_from_header,
    prepare_email_document_for_import, prepare_email_thread_document_for_import,
};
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
        let ImportOptions {
            space,
            title,
            tags,
            link,
            reason,
        } = req.options;
        let common = CommonImportParams::new(auth, space, link, reason)?;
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
                &req.message,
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
        .map_err(|e| AppError::Internal(anyhow::anyhow!("email parser task failed: {e}")))??;

        let prepared = prepare_email_document_for_import(
            EmailSource {
                id: source.id,
                name: &source.name,
                account_username: &creds.username,
            },
            &fetched.folder,
            &imap_cfg,
            parsed,
            title,
            &tags,
        )?;

        let preflight = preflight_import(
            self,
            auth,
            &prepared.external_key,
            &common,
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
                    )
                    .await?;

                if outcome.outcome == ImportEmailStatus::Created {
                    self.record_audit(
                        &self.write_ctx(auth),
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
        let ImportOptions {
            space,
            title,
            tags,
            link,
            reason,
        } = req.options;
        let common = CommonImportParams::new(auth, space, link, reason)?;
        let effective_save_attachments = req.save_attachments.unwrap_or(true);

        let (source, imap_cfg, creds) = self.load_enabled_user_source(auth, req.source_id).await?;
        let fetched_messages = self
            .transport
            .fetch_messages_by_uid(
                &imap_cfg,
                &creds,
                req.messages.as_slice(),
                self.config.sources.max_message_bytes,
                &self.config.sources.allowed_private_hosts,
            )
            .await?;

        let max_attachment_bytes = self.max_attachment_bytes();
        let save_attachments = req.save_attachments;
        let mut sorted_messages: Vec<(ImapFolder, ImapUid, ParsedEmail)> =
            tokio::task::spawn_blocking(move || {
                let out = fetched_messages
                    .into_iter()
                    .map(|msg| {
                        let parsed = parse_email_for_import(
                            &msg.raw_rfc822,
                            save_attachments,
                            None,
                            max_attachment_bytes,
                        )?;
                        Ok((msg.folder, msg.uid, parsed))
                    })
                    .collect::<Result<Vec<_>, AppError>>()?;
                Ok::<_, AppError>(out)
            })
            .await
            .map_err(|e| AppError::Internal(anyhow::anyhow!("email parser task failed: {e}")))??;

        sorted_messages.sort_by(|(_, uid_a, a), (_, uid_b, b)| {
            cmp_opt_dates_oldest_first(a.date, b.date).then_with(|| uid_a.cmp(uid_b))
        });

        let mut prepared = prepare_email_thread_document_for_import(
            EmailSource {
                id: source.id,
                name: &source.name,
                account_username: &creds.username,
            },
            &imap_cfg,
            sorted_messages,
            title,
            &tags,
        )?;

        let preflight = preflight_import(
            self,
            auth,
            &prepared.document.external_key,
            &common,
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
                version,
                can_access_vault,
            } => {
                let (staged, has_inline_bytea, write_lock) = stage_attachments_for_import(
                    self,
                    &self.read_ctx(auth),
                    &mut prepared.document,
                    UploadTarget::Edit(id),
                    can_access_vault && effective_save_attachments,
                )
                .await?;
                let payload = ExistingThreadUpdate {
                    document_id: id,
                    version,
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
                        SyncActor::User(auth),
                        common.reason.into_inner(),
                        has_inline_bytea,
                        move |tx| Box::pin(update_existing_thread_in_tx(tx, payload)),
                    )
                    .await?;
                drop(write_lock);
                self.wake_after_import(outcome.attachments_saved > 0);
                self.clear_dismissed_triage_keys(
                    &self.write_ctx(auth),
                    source.id,
                    &member_keys,
                    "failed auto-clearing dismissed triage row after email thread import",
                )
                .await;
                self.record_audit(
                    &self.write_ctx(auth),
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
                        &self.write_ctx(auth),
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

    async fn stage_and_insert_on_demand_email<S: AsRef<str>>(
        &self,
        auth: &AuthUser,
        source_id: SourceUuid,
        common: CommonImportParams,
        mut document: PreparedEmailDocument,
        should_stage: bool,
        clear_keys: &[S],
    ) -> Result<ImportEmailOutcome, AppError> {
        let (staged, has_inline_bytea, write_lock) = stage_attachments_for_import(
            self,
            &self.read_ctx(auth),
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
                SyncActor::User(auth),
                common.reason.into_inner(),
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
            self.clear_dismissed_triage_keys(
                &self.write_ctx(auth),
                source_id,
                clear_keys,
                "failed auto-clearing dismissed triage row after email import",
            )
            .await;
        }
        Ok(outcome)
    }
}

pub async fn preflight_import(
    engine: &SourceSyncEngine,
    auth: &AuthUser,
    external_key: &ExternalKey,
    common: &CommonImportParams,
    check_vault: bool,
    document_label: &'static str,
    thread_member_keys: Option<Vec<String>>,
) -> Result<ImportPreflight, AppError> {
    let preflight_ctx = engine.read_ctx(auth);
    let pf_key = external_key.clone();
    let pf_space = common.target_space.clone();
    let link_to_id = common.link_spec.as_ref().map(|link| link.to_id);
    let pf_role = auth.db_role.clone();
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
                                    ErrorCode::WriteAccessDenied,
                                    "You have read-only access to the existing imported email thread and cannot update it with new replies.",
                                ));
                            }
                            // A sender can steer a new conversation onto an old thread key, so
                            // only merge when every reader of the record can read the destination.
                            if document_has_readers_outside_space_in_tx(tx, existing.id, &pf_space)
                                .await?
                            {
                                return Err(AppError::Conflict(format!(
                                    "This thread is already saved as \"{}\" in `{}`, and people who cannot read `{pf_space}` can read that record, so the new replies were not added. Confirm with the user, then import again with a destination all of them can read, or import the new messages one at a time with `folder`, `uid` and `uidvalidity`.",
                                    existing.title, existing.space
                                )));
                            }
                            // The update rebuilds the record from this request alone.
                            if covered.iter().any(|k| !member_keys.contains(k)) {
                                return Err(AppError::Conflict(format!(
                                    "This thread is already saved as \"{}\" in `{}`, and this request leaves out messages that record holds, so nothing was changed. Import the whole thread again, or import the new messages one at a time with `folder`, `uid` and `uidvalidity`.",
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
                                version: existing.version,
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
            let external_size_bytes = i64::try_from(put.size_bytes).map_err(|_out_of_range| {
                AppError::PayloadTooLarge("Attachment size exceeds BIGINT maximum.".to_string())
            })?;
            staged.push(StagedAttachment::Blob {
                filename: att.filename,
                mime_type: att.mime_type,
                external_uri: put.blob_ref.to_uri(),
                external_size_bytes,
                checksum: put.sha256_hex.into_inner(),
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
    source_ids: &[SourceUuid],
) -> Result<HashMap<SourceUuid, SourceImportStats>, AppError> {
    if source_ids.is_empty() || !auth.scopes.has(AuthScope::ContextRead) {
        return Ok(HashMap::new());
    }

    let mut prefix_to_id: HashMap<String, SourceUuid> = HashMap::with_capacity(source_ids.len());
    let mut patterns: Vec<String> = Vec::with_capacity(source_ids.len() * 3);
    source_ids.iter().for_each(|&id| {
        let src32 = id.as_uuid().simple().to_string();
        if prefix_to_id.insert(src32.clone(), id).is_none() {
            patterns.push(format!("email:{src32}:%"));
            patterns.push(format!("thread:{src32}:%"));
            patterns.push(format!("paperless:{src32}:%"));
        }
    });

    let tx_ctx = TxContext::read_only(
        auth.user_id,
        auth.scopes.clone(),
        auth.actor.clone(),
        pools.default_statement_timeout(),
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
                count_rows.into_iter().for_each(|row| {
                    let src32: String = row.get("src32");
                    let cnt: i64 = row.get("cnt");
                    counts.insert(src32, cnt);
                });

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
                recent_rows
                    .into_iter()
                    .try_for_each(|row| -> Result<(), AppError> {
                        let src32: String = row.get("src32");
                        recents
                            .entry(src32)
                            .or_default()
                            .push(SourceImportedEmailSummary {
                                id: row.entity_uuid("id")?,
                                title: row.get("title"),
                                space: row.validated("space")?,
                                updated_at: row.timestamp("updated_at"),
                                link_count: row.get("link_count"),
                            });
                        Ok(())
                    })?;

                Ok((counts, recents))
            })
        })
        .await?;

    let mut out: HashMap<SourceUuid, SourceImportStats> =
        HashMap::with_capacity(prefix_to_id.len());
    prefix_to_id.into_iter().for_each(|(src32, id)| {
        let imported_count = counts.get(&src32).copied().unwrap_or(0);
        let recent_imported = recents.get(&src32).cloned().unwrap_or_default();
        out.insert(
            id,
            SourceImportStats {
                imported_count,
                recent_imported,
            },
        );
    });
    Ok(out)
}

pub struct CommonImportParams {
    pub target_space: SpaceName,
    pub link_spec: Option<ImportLink>,
    pub reason: McpAuditReason,
}

pub enum ImportPreflight {
    Archived {
        id: DocumentUuid,
        space: SpaceName,
        title: String,
    },
    Existing {
        id: DocumentUuid,
        space: SpaceName,
        title: String,
    },
    ReadyToUpdate {
        id: DocumentUuid,
        version: i32,
        can_access_vault: bool,
    },
    ReadyToCreate {
        can_access_vault: bool,
    },
}

struct ExistingDocumentRow {
    id: DocumentUuid,
    version: i32,
    space: SpaceName,
    title: String,
    archived: bool,
    my_access: i16,
    thread_header: Option<String>,
}

pub struct OnDemandDocumentMeta<'a> {
    pub target_space: &'a SpaceName,
    pub title: &'a str,
    pub body: &'a str,
    pub tags: &'a [String],
    pub starts_on: Option<Timestamp>,
    pub external_key: &'a ExternalKey,
    pub link: Option<&'a ImportLink>,
    pub existing_document_label: &'static str,
    pub concurrent_conflict_msg: &'static str,
}

pub enum OnDemandDocumentUpsert {
    ArchivedSkip {
        id: DocumentUuid,
        space: SpaceName,
        title: String,
    },
    Existing {
        id: DocumentUuid,
        space: SpaceName,
        title: String,
        link_added: bool,
    },
    Created {
        id: DocumentUuid,
        space: SpaceName,
        title: String,
    },
}

impl CommonImportParams {
    pub fn new(
        auth: &AuthUser,
        space: Option<SpaceName>,
        link_spec: Option<ImportLink>,
        reason: McpAuditReason,
    ) -> Result<Self, AppError> {
        let target_space = match space {
            Some(space) => space,
            None => SpaceName::try_new(auth.db_role.as_str())
                .map_err(|err| AppError::Internal(err.into()))?,
        };
        Ok(Self {
            target_space,
            link_spec,
            reason,
        })
    }
}

// Not scoped by space on purpose: a record moved to a circle must still be found. Safe because
// only the source owner can set a source-shaped key (context.trg_documents_source_key_guard).
async fn query_existing_document_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    external_key: &ExternalKey,
    include_thread_header: bool,
) -> Result<Option<ExistingDocumentRow>, AppError> {
    let row = sqlx::query(
        "SELECT
           id,
           version,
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
    .bind(external_key.as_str())
    .bind(include_thread_header)
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    row.map(|r| {
        Ok(ExistingDocumentRow {
            id: r.entity_uuid("id")?,
            version: r.get("version"),
            space: r.validated("space")?,
            title: r.get("title"),
            archived: r.get("archived"),
            my_access: r.get("my_access"),
            thread_header: r.get("thread_header"),
        })
    })
    .transpose()
}

/// True when someone who cannot read `target_space` can read the document: a link to another
/// circle, or a direct grant to a user other than the caller who is not in `target_space`.
/// (auto_co_own adds circle owners as direct members, hence the circle_members exclusion.)
async fn document_has_readers_outside_space_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    document_id: DocumentUuid,
    target_space: &SpaceName,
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
    .bind(document_id.as_uuid())
    .bind(target_space.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)
}

async fn verify_link_target_exists_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    to_id: DocumentUuid,
) -> Result<(), AppError> {
    let target_ok = sqlx::query("SELECT 1 FROM context.documents WHERE id = $1")
        .bind(to_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;
    if target_ok.is_none() {
        return Err(AppError::tool(
            ErrorCode::NotFound,
            "Link target document not found or not accessible.",
        ));
    }
    Ok(())
}

async fn verify_existing_document_link_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    document_id: DocumentUuid,
    my_access: i16,
    to_id: DocumentUuid,
    document_label: &'static str,
) -> Result<(), AppError> {
    if to_id == document_id {
        return Err(AppError::tool(
            ErrorCode::InvalidInput,
            "Cannot link a document to itself.",
        ));
    }
    if my_access < 2 {
        return Err(AppError::tool(
            ErrorCode::WriteAccessDenied,
            format!(
                "You have read-only access to the existing imported {document_label} and cannot add links from it."
            ),
        ));
    }
    verify_link_target_exists_in_tx(tx, to_id).await
}

async fn verify_new_document_preflight_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    target_space: &SpaceName,
    caller_role: &Username,
    link_to_id: Option<DocumentUuid>,
    check_vault: bool,
) -> Result<bool, AppError> {
    // Verify write permission in target space/circle BEFORE touching BlobStore.
    if target_space.as_str() != caller_role.as_str() {
        let circle_access: i16 = sqlx::query_scalar("SELECT context.my_circle_access($1)")
            .bind(target_space.as_str())
            .fetch_one(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?;
        if circle_access < 2 {
            return Err(AppError::tool(
                ErrorCode::SpaceAccessDenied,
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
    document_id: DocumentUuid,
    my_access: i16,
    link: Option<&ImportLink>,
    document_label: &'static str,
) -> Result<bool, AppError> {
    let Some(link) = link else {
        return Ok(false);
    };
    if my_access < 2 {
        return Err(AppError::tool(
            ErrorCode::WriteAccessDenied,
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
    .bind(meta.target_space.as_str())
    .bind(meta.title)
    .bind(meta.body)
    .bind(meta.tags)
    .bind(meta.starts_on.map(ToSqlx::to_sqlx))
    .bind(meta.external_key.as_str())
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
        .bind(meta.external_key.as_str())
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;

        let Some(row) = winner else {
            return Err(AppError::Conflict(meta.concurrent_conflict_msg.to_string()));
        };
        let id: DocumentUuid = row.entity_uuid("id")?;
        let space: SpaceName = row.validated("space")?;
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
        id: inserted_row.entity_uuid("id")?,
        space: inserted_row.validated("space")?,
        title: inserted_row.get("title"),
    })
}

struct OnDemandEmailInsert {
    pub target_space: SpaceName,
    title: String,
    body: String,
    tags: Vec<String>,
    pub starts_on: Option<Timestamp>,
    external_key: ExternalKey,
    attachments: Vec<StagedAttachment>,
    link: Option<ImportLink>,
}

pub async fn upsert_document_link_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    from_id: DocumentUuid,
    link: &ImportLink,
) -> Result<bool, AppError> {
    if from_id == link.to_id {
        return Err(AppError::tool(
            ErrorCode::InvalidInput,
            "Cannot link a document to itself.",
        ));
    }
    let existing_note: Option<String> = sqlx::query_scalar(
        "SELECT note FROM context.document_links WHERE from_id = $1 AND to_id = $2 AND relation = $3",
    )
    .bind(from_id.as_uuid())
    .bind(link.to_id.as_uuid())
    .bind(link.relation.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    sqlx::query(
        "INSERT INTO context.document_links (from_id, to_id, relation, note)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (from_id, to_id, relation) DO UPDATE SET note = EXCLUDED.note",
    )
    .bind(from_id.as_uuid())
    .bind(link.to_id.as_uuid())
    .bind(link.relation.as_str())
    .bind(link.note.as_str())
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
    document_id: DocumentUuid,
    version: i32,
    title: String,
    body: String,
    tags: Vec<String>,
    pub starts_on: Option<Timestamp>,
    external_key: ExternalKey,
    attachments: Vec<StagedAttachment>,
    link: Option<ImportLink>,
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
    document_id: DocumentUuid,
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
            .bind(document_id.as_uuid())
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
            .bind(document_id.as_uuid())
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
         WHERE id = $1 AND archived_at IS NULL AND version = $6
         RETURNING id, space, title",
    )
    .bind(payload.document_id.as_uuid())
    .bind(&payload.title)
    .bind(&payload.body)
    .bind(&payload.tags)
    .bind(payload.starts_on.map(ToSqlx::to_sqlx))
    .bind(payload.version)
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let Some(row) = row else {
        return Err(AppError::Conflict(
            "Email thread was archived or modified concurrently; refresh and retry.".to_string(),
        ));
    };
    let document_id: DocumentUuid = row.entity_uuid("id")?;
    let space: SpaceName = row.validated("space")?;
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

pub fn normalize_attachment_indices(indices: &[usize]) -> Result<Vec<usize>, AppError> {
    if indices.len() > MAX_ATTACHMENT_INDICES {
        return Err(AppError::tool(
            ErrorCode::InvalidInput,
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
                ErrorCode::InvalidInput,
                format!("Invalid attachment index {index}: email has {count} attachment(s)."),
            ))
        }
    }
}
