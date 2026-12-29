use std::collections::{HashMap, HashSet};
use std::io::Cursor;

use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use myctx_caller::{AuthUser, Caller, ErrorCode, ServiceError};
use myctx_db::tx::UserTx;
use myctx_db::{Keys, RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};
use myctx_email::{
    AttachmentSelection, ParseEmailWithSelectionError, ParsedEmail, parse_rfc5322_with_selection,
};
use myctx_plugin_imap::{
    EmailSource, PreparedEmailDocument, prepare_email_document_for_import,
    prepare_email_thread_document_for_import,
};
use myctx_records::quotas::{UploadTarget, upload_budget};
use myctx_transfers::upload::add_blob;
use myctx_types::{
    AuditReason, AuthScope, BlobPutResult, EffectiveScopes, ExternalKey, ImapFolder, ImapUid,
    RecordLevel, RecordPrefix, RecordUuid, SealedValue, SourceUuid, SpaceName, UserId,
};
use sqlx::Row;
use sqlx::types::Uuid;

use super::feed::cmp_opt_dates_oldest_first;
use super::types::{
    ImportEmailOutcome, ImportEmailRequest, ImportEmailStatus, ImportEmailThreadOutcome,
    ImportEmailThreadRequest, ImportLink, ImportOptions, SourceImportStats,
    SourceImportedEmailSummary, SyncAuditContext,
};
use super::{SYNC_ACTOR, SourceSyncEngine};
use crate::Connections;
use crate::error::service_error;
use crate::store::{SourceAuditAction, SourceAuditActor};

const MAX_ATTACHMENT_INDICES: usize = 64;

impl SourceSyncEngine {
    /// Selectively import a single IMAP email into `context.records` (+ optional safe PDF/image
    /// attachments into `context.record_versions` + optional `context.record_links` link) idempotently under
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
    ) -> Result<ImportEmailOutcome, ServiceError> {
        self.import_source_email_with_audit(
            auth,
            req,
            SyncAuditContext {
                actor: SourceAuditActor::McpClient(auth.caller.actor()),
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
    ) -> Result<ImportEmailOutcome, ServiceError> {
        let ImportOptions {
            space,
            prefix,
            title,
            tags,
            link,
            reason,
        } = req.options;
        let common = CommonImportParams::new(auth, space, prefix, link, reason)?;
        let normalized_attachment_indices = req
            .attachment_indices
            .as_deref()
            .map(normalize_attachment_indices)
            .transpose()?;

        let (source, imap_cfg, creds) = self.load_enabled_user_source(auth, req.source_id).await?;
        let fetched = self
            .transport
            .fetch_single_message(
                &imap_cfg,
                &creds,
                &req.message,
                self.options.max_message_bytes,
                &self.options.allowed_private_hosts,
            )
            .await
            .map_err(service_error)?;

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
        .map_err(|e| ServiceError::Internal(anyhow::anyhow!("email parser task failed: {e}")))??;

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
            "email",
            None,
            prepared.saved_keys.clone(),
        )
        .await?;

        match preflight {
            ImportPreflight::Archived { id, space, title } => Ok(ImportEmailOutcome {
                outcome: ImportEmailStatus::ArchivedSkip,
                document_id: id,
                space,
                title,
                external_key: prepared.external_key,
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
                    "failed auto-clearing dismissed triage row on existing email import",
                )
                .await;
                Ok(ImportEmailOutcome {
                    outcome: ImportEmailStatus::Existing,
                    document_id: id,
                    space,
                    title,
                    external_key: prepared.external_key,
                    file_ids: Vec::new(),
                    attachments_not_allowed: Vec::new(),
                    link_added,
                })
            }
            ImportPreflight::ReadyToCreate { can_add_files }
            | ImportPreflight::ReadyToUpdate { can_add_files, .. } => {
                // Stage attachments AFTER preflight succeeds (zero orphan blobs on denied/existing imports)
                let clear_key = prepared.external_key.clone();
                let outcome = self
                    .stage_and_insert_on_demand_email(
                        auth,
                        source.id,
                        common,
                        prepared,
                        can_add_files,
                        std::slice::from_ref(&clear_key),
                    )
                    .await?;

                if outcome.outcome == ImportEmailStatus::Created {
                    self.record_audit(
                        &auth.caller,
                        auth.db_role.as_str(),
                        source.id,
                        SourceAuditAction::EmailImported,
                        audit,
                        serde_json::json!({
                            "document_id": outcome.document_id,
                            "space": outcome.space,
                            "folder": fetched.folder,
                            "uid": fetched.uid,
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

    /// Import an entire email conversation (`1..=25` unique messages) into ONE Markdown document in
    /// `context.records` (+ deduplicated safe PDF/image attachments `<= 20` into `context.record_versions` +
    /// optional `context.record_links` link) idempotently under `SET LOCAL ROLE <auth.db_role>`.
    pub async fn import_source_email_thread(
        &self,
        auth: &AuthUser,
        req: ImportEmailThreadRequest,
    ) -> Result<ImportEmailThreadOutcome, ServiceError> {
        self.import_source_email_thread_with_audit(
            auth,
            req,
            SyncAuditContext {
                actor: SourceAuditActor::McpClient(auth.caller.actor()),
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
    ) -> Result<ImportEmailThreadOutcome, ServiceError> {
        let ImportOptions {
            space,
            prefix,
            title,
            tags,
            link,
            reason,
        } = req.options;
        let common = CommonImportParams::new(auth, space, prefix, link, reason)?;

        let (source, imap_cfg, creds) = self.load_enabled_user_source(auth, req.source_id).await?;
        let fetched_messages = self
            .transport
            .fetch_messages_by_uid(
                &imap_cfg,
                &creds,
                req.messages.as_slice(),
                self.options.max_message_bytes,
                &self.options.allowed_private_hosts,
            )
            .await
            .map_err(service_error)?;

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
                    .collect::<Result<Vec<_>, ServiceError>>()?;
                Ok::<_, ServiceError>(out)
            })
            .await
            .map_err(|e| {
                ServiceError::Internal(anyhow::anyhow!("email parser task failed: {e}"))
            })??;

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
            "email thread",
            Some(prepared.member_external_keys.clone()),
            prepared.document.saved_keys.clone(),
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
                file_ids: Vec::new(),
                attachments_not_allowed: Vec::new(),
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
                    &auth.caller,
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
                    file_ids: Vec::new(),
                    attachments_not_allowed: Vec::new(),
                    link_added,
                    messages_imported: 0,
                })
            }
            ImportPreflight::ReadyToUpdate {
                id,
                revision,
                can_add_files,
            } => {
                let attachments_not_allowed = refused(can_add_files, &prepared.document);
                let staged = stage_attachments_for_import(
                    self,
                    &auth.caller,
                    &mut prepared.document,
                    UploadTarget::Edit(id),
                    can_add_files,
                )
                .await?;
                let payload = ExistingThreadUpdate {
                    document_id: id,
                    revision,
                    title: prepared.document.title,
                    body: prepared.document.body,
                    tags: prepared.document.tags,
                    starts_on: prepared.document.starts_on,
                    external_key: prepared.document.external_key,
                    attachments: staged,
                    attachments_not_allowed,
                    link: common.link_spec,
                    messages_imported: message_count,
                    keys: self.pools.keys().clone(),
                };
                let outcome = self
                    .pools
                    .with_write_tx(
                        &auth.caller.with_reason(common.reason.into_inner()),
                        move |tx| Box::pin(update_existing_thread_in_tx(tx, payload)),
                    )
                    .await?;
                self.wake_after_import(!outcome.file_ids.is_empty());
                self.clear_dismissed_triage_keys(
                    &auth.caller,
                    source.id,
                    &member_keys,
                    "failed auto-clearing dismissed triage row after email thread import",
                )
                .await;
                self.record_audit(
                    &auth.caller,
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
                        "attachments_saved": outcome.file_ids.len(),
                        "link_added": outcome.link_added,
                    }),
                )
                .await;
                Ok(outcome)
            }
            ImportPreflight::ReadyToCreate { can_add_files } => {
                let base_outcome = self
                    .stage_and_insert_on_demand_email(
                        auth,
                        source.id,
                        common,
                        prepared.document,
                        can_add_files,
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
                    file_ids: base_outcome.file_ids,
                    attachments_not_allowed: base_outcome.attachments_not_allowed,
                    link_added: base_outcome.link_added,
                    messages_imported,
                };

                if outcome.outcome == ImportEmailStatus::Created {
                    self.record_audit(
                        &auth.caller,
                        auth.db_role.as_str(),
                        source.id,
                        SourceAuditAction::EmailImported,
                        audit,
                        serde_json::json!({
                            "kind": "email_thread",
                            "document_id": outcome.document_id,
                            "space": outcome.space,
                            "messages_imported": outcome.messages_imported,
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

    async fn stage_and_insert_on_demand_email<S: AsRef<str>>(
        &self,
        auth: &AuthUser,
        source_id: SourceUuid,
        common: CommonImportParams,
        mut document: PreparedEmailDocument,
        can_add_files: bool,
        clear_keys: &[S],
    ) -> Result<ImportEmailOutcome, ServiceError> {
        let attachments_not_allowed = refused(can_add_files, &document);
        let staged = stage_attachments_for_import(
            self,
            &auth.caller,
            &mut document,
            UploadTarget::NewDocument,
            can_add_files,
        )
        .await?;
        let payload = OnDemandEmailInsert {
            target_space: common.target_space,
            prefix: common.prefix,
            title: document.title,
            body: document.body,
            tags: document.tags,
            starts_on: document.starts_on,
            external_key: document.external_key,
            attachments: staged,
            attachments_not_allowed,
            link: common.link_spec,
            keys: self.pools.keys().clone(),
        };
        let outcome = self
            .pools
            .with_write_tx(
                &auth.caller.with_reason(common.reason.into_inner()),
                move |tx| Box::pin(insert_on_demand_email_in_tx(tx, payload)),
            )
            .await?;
        if outcome.outcome == ImportEmailStatus::Created {
            self.wake_after_import(!outcome.file_ids.is_empty());
        }

        if matches!(
            outcome.outcome,
            ImportEmailStatus::Created | ImportEmailStatus::Existing
        ) {
            self.clear_dismissed_triage_keys(
                &auth.caller,
                source_id,
                clear_keys,
                "failed auto-clearing dismissed triage row after email import",
            )
            .await;
        }
        Ok(outcome)
    }
}

/// Extract the covered individual member `external_key`s recorded in an imported thread
/// document's Markdown header (`- **Message-Keys:** ...`).
pub(super) fn parse_thread_message_keys_from_header(header_snippet: &str) -> HashSet<String> {
    let mut seen = HashSet::new();
    header_snippet
        .lines()
        .find_map(|line| line.trim().strip_prefix("- **Message-Keys:**"))
        .into_iter()
        .flat_map(|rest| rest.split([',', ' ', '\t']))
        .map(|raw_token| raw_token.trim().trim_matches('`').trim())
        .filter(|token| token.starts_with("email:") && token.len() == 63 && seen.insert(*token))
        .take(64)
        .map(str::to_string)
        .collect()
}

/// The attachments that an import leaves out because the caller may not add files there.
fn refused(can_add_files: bool, document: &PreparedEmailDocument) -> Vec<String> {
    if can_add_files {
        Vec::new()
    } else {
        document
            .attachments
            .iter()
            .map(|attachment| attachment.filename.clone())
            .collect()
    }
}

impl SourceSyncEngine {
    /// Only an assistant has to ask, so only then look for more keys.
    pub(super) async fn keys_to_ask_for(
        &self,
        auth: &AuthUser,
        saved_keys: Vec<String>,
    ) -> Result<Vec<String>, ServiceError> {
        if auth.caller.scopes().is_console_full() {
            return Ok(saved_keys);
        }
        self.with_conversations(auth.caller.user_id(), saved_keys)
            .await
    }

    /// Add the keys of the conversations of the person whose text lists one of these messages, if they or their files
    /// are sensitive. The headers of a message do not always name its conversation. This reads as the person, because
    /// an assistant must not read these texts, and only the keys leave this function.
    pub(super) async fn with_conversations(
        &self,
        person: UserId,
        mut saved_keys: Vec<String>,
    ) -> Result<Vec<String>, ServiceError> {
        // A key is `email:<source>:<message>`.
        let Some(source) = saved_keys
            .iter()
            .find_map(|key| Some(key.strip_prefix("email:")?.split_once(':')?.0))
        else {
            return Ok(saved_keys);
        };
        let source = source.to_owned();
        let scopes = EffectiveScopes::from_scopes([AuthScope::ContextRead])
            .map_err(|err| ServiceError::Internal(err.into()))?
            .for_background();
        #[expect(
            clippy::disallowed_methods,
            reason = "looks for the conversation in all records of the owner, also for an assistant"
        )]
        let caller = Caller::new(person, scopes, SYNC_ACTOR);
        let rows = self
            .pools
            .with_read_tx(&caller, move |tx| {
                Box::pin(async move {
                    // Check the access of all records at once, and not of each one.
                    sqlx::query("SELECT set_config('myctx.keyword_search', 'on', true)")
                        .execute(&mut **tx)
                        .await
                        .map_err(from_sqlx)?;
                    sqlx::query(
                        "SELECT r.id, r.external_key, t.body, t.sealed
                         FROM context.sensitive_conversations($1::uuid) c (id)
                         JOIN context.records r USING (id)
                         JOIN context.record_texts t ON t.record_id = r.id",
                    )
                    .bind(source)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(from_sqlx)
                })
            })
            .await?;
        let found = rows
            .iter()
            .map(|row| {
                let text = self.pools.keys().text(row.entity_uuid("id")?, row)?;
                let members = parse_thread_message_keys_from_header(&text.unwrap_or_default());
                Ok(saved_keys
                    .iter()
                    .any(|key| members.contains(key))
                    .then(|| row.get("external_key")))
            })
            .collect::<Result<Vec<Option<String>>, ServiceError>>()?;
        saved_keys.extend(found.into_iter().flatten());
        Ok(saved_keys)
    }
}

/// The original of a sensitive record needs the same approval as the record, and each approved read is logged.
/// A person passes, and so does an assistant that asks for something else. `files` also asks for the sensitive files
/// on the record, for a caller that gets their contents. `checked` is a record that the caller may read and that keeps
/// its files, so neither counts.
pub(super) async fn require_original_in_tx(
    tx: &mut UserTx,
    saved_keys: &[String],
    files: bool,
    checked: Option<RecordUuid>,
) -> Result<(), ServiceError> {
    let rows = sqlx::query(
        "SELECT s.record_id, s.closed FROM context.sensitive_imports($1, $2, $3) s
         WHERE NOT EXISTS (SELECT FROM context.read_approved(s.record_id))",
    )
    .bind(saved_keys)
    .bind(files)
    .bind(checked.map(|id| id.as_uuid()))
    .fetch_all(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    if rows.iter().any(|row| row.get("closed")) {
        return Err(ServiceError::tool(
            ErrorCode::DocumentArchived,
            "It is saved as a sensitive record that is archived or deleted. The person has to restore that first.",
        ));
    }
    let refused = rows
        .iter()
        .map(|row| row.entity_uuid("record_id"))
        .collect::<Result<Vec<RecordUuid>, _>>()?;
    if refused.is_empty() {
        Ok(())
    } else {
        Err(ServiceError::approval_required(&refused, RecordLevel::Read))
    }
}

pub async fn preflight_import(
    engine: &SourceSyncEngine,
    auth: &AuthUser,
    external_key: &ExternalKey,
    common: &CommonImportParams,
    document_label: &'static str,
    thread_member_keys: Option<Vec<String>>,
    saved_keys: Vec<String>,
) -> Result<ImportPreflight, ServiceError> {
    let saved_keys = engine.keys_to_ask_for(auth, saved_keys).await?;
    // An approved read of a sensitive record is logged.
    let pf_key = external_key.clone();
    let pf_space = common.target_space.clone();
    let link_to_id = common.link_spec.as_ref().map(|link| link.to_id);
    let keys = engine.pools.keys().clone();
    engine.pools
        .with_write_tx(&auth.caller, move |tx| {
            Box::pin(async move {
                if let Some(existing) =
                    query_existing_document_in_tx(tx, &pf_key, thread_member_keys.is_some().then_some(&keys)).await?
                {
                    if existing.archived {
                        return Ok(ImportPreflight::Archived {
                            id: existing.id,
                            space: existing.space,
                            title: existing.title,
                        });
                    }
                    if let Some(to_id) = link_to_id {
                        existing.check_edit(document_label)?;
                        if to_id == existing.id {
                            return Err(ServiceError::tool(
                                ErrorCode::InvalidInput,
                                "Cannot link a document to itself.",
                            ));
                        }
                        verify_link_target_exists_in_tx(tx, to_id).await?;
                    }
                    if let Some(member_keys) = thread_member_keys {
                        // Without the text nobody knows which messages are new.
                        let Some(header) = existing.thread_header.as_deref() else {
                            return Err(ServiceError::approval_required(
                                &[existing.id],
                                RecordLevel::Edit,
                            ));
                        };
                        let covered = parse_thread_message_keys_from_header(header);
                        if covered.is_empty() {
                            return Err(ServiceError::Conflict(format!(
                                "This thread is already saved as \"{}\" in `{}`, but the line `Message-Keys` with the list of its messages is gone from the text. Without it nobody knows which replies are new, so nothing was changed. Restore an earlier version of the document that has the line, or import the new messages one at a time with `folder`, `uid` and `uidvalidity`.",
                                existing.title, existing.space
                            )));
                        }
                        let has_new_members = member_keys.iter().any(|k| !covered.contains(k));
                        if has_new_members {
                            existing.check_edit(document_label)?;
                            // A sender can steer a new conversation onto an old thread key, so
                            // only merge when every reader of the record can read the destination.
                            if document_has_readers_outside_space_in_tx(tx, existing.id, &pf_space)
                                .await?
                            {
                                return Err(ServiceError::Conflict(format!(
                                    "This thread is already saved as \"{}\" in `{}`, and people who cannot read `{pf_space}` can read that record, so the new replies were not added. Confirm with the user, then import again with a destination all of them can read, or import the new messages one at a time with `folder`, `uid` and `uidvalidity`.",
                                    existing.title, existing.space
                                )));
                            }
                            // The update rebuilds the record from this request alone.
                            if covered.iter().any(|k| !member_keys.contains(k)) {
                                return Err(ServiceError::Conflict(format!(
                                    "This thread is already saved as \"{}\" in `{}`, and this request leaves out messages that record holds, so nothing was changed. Import the whole thread again, or import the new messages one at a time with `folder`, `uid` and `uidvalidity`.",
                                    existing.title, existing.space
                                )));
                            }
                            // Another record can have the same key, such as one in the trash.
                            require_original_in_tx(tx, &saved_keys, true, Some(existing.id))
                                .await?;
                            let can_add_files = may_add_files(tx, &existing.space).await?;
                            return Ok(ImportPreflight::ReadyToUpdate {
                                id: existing.id,
                                revision: existing.revision,
                                can_add_files,
                            });
                        }
                    }
                    return Ok(ImportPreflight::Existing {
                        id: existing.id,
                        space: existing.space,
                        title: existing.title,
                    });
                }
                require_original_in_tx(tx, &saved_keys, true, None).await?;
                // Ask before anything is stored.
                sqlx::query("SELECT context.check_may_add('document', $1, false)")
                    .bind(pf_space.as_str())
                    .execute(&mut **tx)
                    .await
                    .map_err(from_sqlx)?;
                if let Some(to_id) = link_to_id {
                    verify_link_target_exists_in_tx(tx, to_id).await?;
                }
                let can_add_files = may_add_files(tx, &pf_space).await?;
                Ok(ImportPreflight::ReadyToCreate { can_add_files })
            })
        })
        .await
}

pub async fn stage_attachments_for_import(
    engine: &SourceSyncEngine,
    caller: &Caller,
    document: &mut PreparedEmailDocument,
    target: UploadTarget,
    can_add_files: bool,
) -> Result<Vec<StagedAttachment>, ServiceError> {
    let attachments = std::mem::take(&mut document.attachments);
    if !can_add_files || attachments.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = attachments.iter().map(|a| a.bytes.len() as u64).sum();
    let budget = upload_budget(&engine.records, caller, target).await?;
    budget.check_content(&document.title, &document.body)?;
    budget.check_size(bytes)?;
    let mut staged = Vec::with_capacity(attachments.len());
    for att in attachments {
        let blob = engine
            .blobs
            .put(
                Box::pin(Cursor::new(att.bytes)),
                engine.options.max_blob_bytes,
            )
            .await?;
        staged.push(StagedAttachment {
            filename: att.filename,
            mime_type: att.mime_type,
            blob,
        });
    }
    Ok(staged)
}

pub struct StagedAttachment {
    filename: String,
    mime_type: &'static str,
    blob: BlobPutResult,
}

/// Query imported-document counts and up to 5 most recent active imported documents per source
/// across all caller-visible spaces (`email:<src32>:%` and `paperless:<src32>:%`), respecting full RLS.
pub async fn query_source_import_stats(
    Connections { pools }: &Connections,
    auth: &AuthUser,
    source_ids: &[SourceUuid],
) -> Result<HashMap<SourceUuid, SourceImportStats>, ServiceError> {
    if source_ids.is_empty() || !auth.caller.scopes().has(AuthScope::ContextRead) {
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

    let (counts, recents) = pools
        .with_read_tx(&auth.caller, move |tx| {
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
                .map_err(from_sqlx)?;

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
                           FROM context.record_links l
                           WHERE (l.from_id = i.id OR l.to_id = i.id) AND l.relation <> 'attachment'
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
                .map_err(from_sqlx)?;

                let mut recents: HashMap<String, Vec<SourceImportedEmailSummary>> = HashMap::new();
                recent_rows
                    .into_iter()
                    .try_for_each(|row| -> Result<(), ServiceError> {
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
    pub prefix: RecordPrefix,
    pub link_spec: Option<ImportLink>,
    pub reason: AuditReason,
}

pub enum ImportPreflight {
    Archived {
        id: RecordUuid,
        space: SpaceName,
        title: String,
    },
    Existing {
        id: RecordUuid,
        space: SpaceName,
        title: String,
    },
    ReadyToUpdate {
        id: RecordUuid,
        revision: i32,
        can_add_files: bool,
    },
    ReadyToCreate {
        can_add_files: bool,
    },
}

struct ExistingDocumentRow {
    id: RecordUuid,
    revision: i32,
    space: SpaceName,
    title: String,
    archived: bool,
    my_access: i16,
    may_edit: bool,
    /// The start of the text of a thread, or `None` if the caller may not read it.
    thread_header: Option<String>,
}

impl ExistingDocumentRow {
    fn check_edit(&self, document_label: &str) -> Result<(), ServiceError> {
        if self.my_access < 2 {
            return Err(ServiceError::tool(
                ErrorCode::WriteAccessDenied,
                format!(
                    "You have read-only access to the existing imported {document_label} and cannot change it."
                ),
            ));
        }
        if !self.may_edit {
            return Err(ServiceError::approval_required(
                &[self.id],
                RecordLevel::Edit,
            ));
        }
        Ok(())
    }
}

pub struct OnDemandDocumentMeta<'a> {
    pub target_space: &'a SpaceName,
    pub prefix: &'a RecordPrefix,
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
        id: RecordUuid,
        space: SpaceName,
        title: String,
    },
    Existing {
        id: RecordUuid,
        space: SpaceName,
        title: String,
        link_added: bool,
    },
    Created {
        id: RecordUuid,
        space: SpaceName,
        title: String,
    },
}

impl CommonImportParams {
    pub fn new(
        auth: &AuthUser,
        space: Option<SpaceName>,
        prefix: RecordPrefix,
        link_spec: Option<ImportLink>,
        reason: AuditReason,
    ) -> Result<Self, ServiceError> {
        let target_space = match space {
            Some(space) => space,
            None => SpaceName::try_new(auth.db_role.as_str())
                .map_err(|err| ServiceError::Internal(err.into()))?,
        };
        Ok(Self {
            target_space,
            prefix,
            link_spec,
            reason,
        })
    }
}

// Not scoped by space on purpose: a record moved to a circle must still be found. Safe because
// only the source owner can set a source-shaped key (context.trg_records_source_key_guard).
async fn query_existing_document_in_tx(
    tx: &mut UserTx,
    external_key: &ExternalKey,
    thread_header_with: Option<&Keys>,
) -> Result<Option<ExistingDocumentRow>, ServiceError> {
    let row = sqlx::query(
        "SELECT
           r.id,
           r.revision,
           r.space,
           r.title,
           (r.archived_at IS NOT NULL) AS archived,
           context.my_record_access(r.id) AS my_access,
           context.may_edit(r.id) AS may_edit,
           CASE WHEN $2 THEN left(t.body, 4096) END AS body,
           CASE WHEN $2 THEN t.sealed END AS sealed
         FROM context.records r LEFT JOIN context.record_texts t ON t.record_id = r.id
         WHERE r.external_key = $1
         ORDER BY r.archived_at NULLS FIRST, r.updated_at DESC
         LIMIT 1",
    )
    .bind(external_key.as_str())
    .bind(thread_header_with.is_some())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?;

    let Some(row) = row else {
        return Ok(None);
    };
    let id: RecordUuid = row.entity_uuid("id")?;
    let mut thread_header = None;
    if let Some(keys) = thread_header_with {
        thread_header = keys.text(id, &row)?;
    }
    if let (Some(keys), None) = (thread_header_with, &thread_header) {
        let approved =
            sqlx::query("SELECT left(body, 4096) AS body, sealed FROM context.read_approved($1)")
                .bind(id.as_uuid())
                .fetch_optional(&mut **tx)
                .await
                .map_err(from_sqlx)?;
        if let Some(approved) = approved {
            thread_header = keys.text(id, &approved)?;
        }
    }
    Ok(Some(ExistingDocumentRow {
        id,
        revision: row.get("revision"),
        space: row.validated("space")?,
        title: row.get("title"),
        archived: row.get("archived"),
        my_access: row.get("my_access"),
        may_edit: row.get("may_edit"),
        thread_header,
    }))
}

/// True when someone who cannot read `target_space` can read the document: a link to another
/// circle, or a direct grant to a user other than the caller who is not in `target_space`.
/// (auto_co_own adds circle owners as direct members, hence the circle_members exclusion.)
async fn document_has_readers_outside_space_in_tx(
    tx: &mut UserTx,
    document_id: RecordUuid,
    target_space: &SpaceName,
) -> Result<bool, ServiceError> {
    sqlx::query_scalar(
        "SELECT EXISTS (
           SELECT 1 FROM context.record_circles ic
           WHERE ic.record_id = $1 AND ic.circle <> $2
         ) OR EXISTS (
           SELECT 1 FROM context.record_members im
           WHERE im.record_id = $1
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
    .map_err(from_sqlx)
}

async fn verify_link_target_exists_in_tx(
    tx: &mut UserTx,
    to_id: RecordUuid,
) -> Result<(), ServiceError> {
    let target_ok = sqlx::query("SELECT 1 FROM context.records WHERE id = $1")
        .bind(to_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    if target_ok.is_none() {
        return Err(ServiceError::tool(
            ErrorCode::NotFound,
            "Link target document not found or not accessible.",
        ));
    }
    Ok(())
}

async fn existing_with_link(
    tx: &mut UserTx,
    existing: ExistingDocumentRow,
    meta: &OnDemandDocumentMeta<'_>,
) -> Result<OnDemandDocumentUpsert, ServiceError> {
    let link_added = match meta.link {
        Some(link) => {
            existing.check_edit(meta.existing_document_label)?;
            upsert_document_link_in_tx(tx, existing.id, link).await?
        }
        None => false,
    };
    Ok(OnDemandDocumentUpsert::Existing {
        id: existing.id,
        space: existing.space,
        title: existing.title,
        link_added,
    })
}

pub async fn upsert_on_demand_document_in_tx(
    tx: &mut UserTx,
    meta: &OnDemandDocumentMeta<'_>,
) -> Result<OnDemandDocumentUpsert, ServiceError> {
    // Re-check across all visible spaces inside the write tx to handle concurrent imports cleanly.
    if let Some(existing) = query_existing_document_in_tx(tx, meta.external_key, None).await? {
        if existing.archived {
            return Ok(OnDemandDocumentUpsert::ArchivedSkip {
                id: existing.id,
                space: existing.space,
                title: existing.title,
            });
        }
        return existing_with_link(tx, existing, meta).await;
    }

    let inserted: Option<Uuid> = sqlx::query_scalar(
        "SELECT context.add_record('document', $1, $2, $3, $4, p_starts => $5, p_key => $6, p_prefix => $7)",
    )
    .bind(meta.target_space.as_str())
    .bind(meta.title)
    .bind(meta.body)
    .bind(meta.tags)
    .bind(meta.starts_on.map(ToSqlx::to_sqlx))
    .bind(meta.external_key.as_str())
    .bind(meta.prefix.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)?;

    let Some(inserted) = inserted else {
        // A concurrent import or the background sync was first. Use its document.
        return match query_existing_document_in_tx(tx, meta.external_key, None).await? {
            Some(existing) if !existing.archived => existing_with_link(tx, existing, meta).await,
            _ => Err(ServiceError::Conflict(
                meta.concurrent_conflict_msg.to_string(),
            )),
        };
    };

    Ok(OnDemandDocumentUpsert::Created {
        id: RecordUuid::try_from(inserted).map_err(|err| ServiceError::Internal(err.into()))?,
        space: meta.target_space.clone(),
        title: meta.title.to_owned(),
    })
}

struct OnDemandEmailInsert {
    pub target_space: SpaceName,
    prefix: RecordPrefix,
    title: String,
    body: String,
    tags: Vec<String>,
    pub starts_on: Option<Timestamp>,
    external_key: ExternalKey,
    attachments: Vec<StagedAttachment>,
    attachments_not_allowed: Vec<String>,
    link: Option<ImportLink>,
    keys: Keys,
}

pub async fn upsert_document_link_in_tx(
    tx: &mut UserTx,
    from_id: RecordUuid,
    link: &ImportLink,
) -> Result<bool, ServiceError> {
    if from_id == link.to_id {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "Cannot link a document to itself.",
        ));
    }
    let existing_note: Option<String> = sqlx::query_scalar(
        "SELECT note FROM context.record_links WHERE from_id = $1 AND to_id = $2 AND relation = $3",
    )
    .bind(from_id.as_uuid())
    .bind(link.to_id.as_uuid())
    .bind(link.relation.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?;

    sqlx::query(
        "INSERT INTO context.record_links (from_id, to_id, relation, note)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (from_id, to_id, relation) DO UPDATE SET note = EXCLUDED.note",
    )
    .bind(from_id.as_uuid())
    .bind(link.to_id.as_uuid())
    .bind(link.relation.as_str())
    .bind(link.note.as_str())
    .execute(&mut **tx)
    .await
    .map_err(from_sqlx)?;

    Ok(existing_note.as_deref() != Some(link.note.as_str()))
}

async fn insert_on_demand_email_in_tx(
    tx: &mut UserTx,
    payload: OnDemandEmailInsert,
) -> Result<ImportEmailOutcome, ServiceError> {
    add_attachment_blobs(tx, &payload.attachments).await?;
    let meta = OnDemandDocumentMeta {
        target_space: &payload.target_space,
        prefix: &payload.prefix,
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
            return Ok(ImportEmailOutcome {
                outcome: ImportEmailStatus::Existing,
                document_id: id,
                space,
                title,
                external_key: payload.external_key,
                file_ids: Vec::new(),
                attachments_not_allowed: Vec::new(),
                link_added,
            });
        }
        OnDemandDocumentUpsert::Created { id, space, title } => (id, space, title),
    };

    let file_ids =
        insert_staged_attachments_in_tx(tx, document_id, payload.attachments, &payload.keys)
            .await?;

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
        file_ids,
        attachments_not_allowed: payload.attachments_not_allowed,
        link_added,
    })
}

struct ExistingThreadUpdate {
    document_id: RecordUuid,
    revision: i32,
    title: String,
    body: String,
    tags: Vec<String>,
    pub starts_on: Option<Timestamp>,
    external_key: ExternalKey,
    attachments: Vec<StagedAttachment>,
    attachments_not_allowed: Vec<String>,
    link: Option<ImportLink>,
    messages_imported: usize,
    keys: Keys,
}

/// Whether the caller may add the attachments of an imported document to the space where it is.
pub async fn may_add_files(tx: &mut UserTx, space: &SpaceName) -> Result<bool, ServiceError> {
    sqlx::query_scalar("SELECT context.may_add('file', $1, true)")
        .bind(space.as_str())
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)
}

/// Record the contents of the attachments. This comes before the document, as in an upload. Otherwise the two can
/// wait for each other, because a saved document holds the counters of the quota.
pub async fn add_attachment_blobs(
    tx: &mut UserTx,
    attachments: &[StagedAttachment],
) -> Result<(), ServiceError> {
    // Two imports with the same attachments must lock them in the same order.
    let mut blobs: Vec<_> = attachments.iter().map(|att| &att.blob).collect();
    blobs.sort_by(|a, b| a.sha256_hex.as_str().cmp(b.sha256_hex.as_str()));
    for blob in blobs {
        add_blob(tx, blob).await?;
    }
    Ok(())
}

async fn is_sensitive(tx: &mut UserTx, document: RecordUuid) -> Result<Option<bool>, ServiceError> {
    sqlx::query_scalar(
        "SELECT sensitive FROM context.records WHERE id = $1 AND archived_at IS NULL",
    )
    .bind(document.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)
}

/// Attach files whose contents [`add_attachment_blobs`] has recorded. The transaction has added or saved the document,
/// so nobody else can change it until the end.
pub async fn insert_staged_attachments_in_tx(
    tx: &mut UserTx,
    document_id: RecordUuid,
    attachments: Vec<StagedAttachment>,
    keys: &Keys,
) -> Result<Vec<RecordUuid>, ServiceError> {
    let mut file_ids = Vec::with_capacity(attachments.len());
    // The document may be an older one that was moved or made sensitive since.
    let sensitive = is_sensitive(tx, document_id).await?.unwrap_or(false);
    for att in attachments {
        const DESCRIPTION: &str = "Email attachment";
        let id = RecordUuid::now_v7();
        let (description, sealed) = keys.stored_text(id, sensitive, DESCRIPTION)?;
        let file: Option<Uuid> = sqlx::query_scalar(
            "SELECT context.add_record('file', d.space, $2, $5, p_prefix => d.prefix, p_sensitive => $8, p_mime => $3,
                      p_checksum => $4, p_attach_to => d.id, p_id => $6, p_sealed => $7)
             FROM context.records d WHERE d.id = $1 AND NOT context.has_contents(d.id, $4)",
        )
        .bind(document_id.as_uuid())
        .bind(&att.filename)
        .bind(att.mime_type)
        .bind(att.blob.sha256_hex.as_str())
        .bind(description)
        .bind(id.as_uuid())
        .bind(sealed.as_ref().map(SealedValue::as_bytes))
        .bind(sensitive)
        .fetch_optional(&mut **tx)
        .await
        .map_err(from_sqlx)?;
        if let Some(file) = file {
            file_ids.push(
                RecordUuid::try_from(file).map_err(|err| ServiceError::Internal(err.into()))?,
            );
        }
    }
    Ok(file_ids)
}

async fn update_existing_thread_in_tx(
    tx: &mut UserTx,
    payload: ExistingThreadUpdate,
) -> Result<ImportEmailThreadOutcome, ServiceError> {
    add_attachment_blobs(tx, &payload.attachments).await?;
    let conflict = || {
        ServiceError::Conflict(
            "Email thread was archived or modified concurrently; refresh and retry.".to_string(),
        )
    };
    // If this changes before the save, the revision does not fit any more.
    let sensitive = is_sensitive(tx, payload.document_id)
        .await?
        .ok_or_else(conflict)?;
    let (body, sealed) = payload
        .keys
        .stored_text(payload.document_id, sensitive, &payload.body)?;
    // The end date and the prefix stay as they are.
    let row = sqlx::query(
        "SELECT r.id, r.space, context.save_record(r.id, $6, $5, r.ends_on, $2, $3, $4, p_sealed => $7) AS revision
         FROM context.records r WHERE r.id = $1 AND r.archived_at IS NULL",
    )
    .bind(payload.document_id.as_uuid())
    .bind(&payload.title)
    .bind(body)
    .bind(&payload.tags)
    .bind(payload.starts_on.map(ToSqlx::to_sqlx))
    .bind(payload.revision)
    .bind(sealed.as_ref().map(SealedValue::as_bytes))
    .fetch_optional(&mut **tx)
    .await
    .map_err(from_sqlx)?;

    let row = row.ok_or_else(conflict)?;
    let document_id: RecordUuid = row.entity_uuid("id")?;
    let space: SpaceName = row.validated("space")?;
    let title = payload.title;

    let file_ids =
        insert_staged_attachments_in_tx(tx, document_id, payload.attachments, &payload.keys)
            .await?;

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
        file_ids,
        attachments_not_allowed: payload.attachments_not_allowed,
        link_added,
        messages_imported: payload.messages_imported,
    })
}

pub fn normalize_attachment_indices(indices: &[usize]) -> Result<Vec<usize>, ServiceError> {
    if indices.len() > MAX_ATTACHMENT_INDICES {
        return Err(ServiceError::tool(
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
) -> Result<ParsedEmail, ServiceError> {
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
        Err(ParseEmailWithSelectionError::MalformedMessage) => {
            Err(ServiceError::UnprocessableEntity(
                "Unable to parse RFC 5322 email message.".to_string(),
            ))
        }
        Err(ParseEmailWithSelectionError::InvalidAttachmentIndex { index, count }) => {
            Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                format!("Invalid attachment index {index}: email has {count} attachment(s)."),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use anyhow::Context as _;
    use myctx_db::db::DbPools;
    use myctx_schema_tests::isolated;
    use myctx_types::{BlobRef, Sha256Hex};

    use super::*;

    #[test]
    fn saved_messages_are_read_from_their_line_only() {
        let key = |n: u8| format!("email:{}", format!("{n:x}").repeat(57));
        let text = format!(
            "# Lease\n- **Message-Keys:** `{}`, `{}`, `email:short`\n\n{}\n",
            key(1),
            key(2),
            key(3)
        );
        let saved = parse_thread_message_keys_from_header(&text);
        assert_eq!(saved, HashSet::from([key(1), key(2)]));
        assert!(parse_thread_message_keys_from_header("# Lease").is_empty());
    }

    /// Both record the contents first. The document of a mail holds the counters of the quota, which the upload
    /// needs next.
    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL 18"]
    async fn an_import_and_an_upload_of_the_same_contents_do_not_deadlock() -> anyhow::Result<()> {
        isolated(async |db| {
            db.prepare().await?;
            let mom = db.create_user("mom").await?;
            let dad = db.create_user("dad").await?;
            let source: Uuid = sqlx::query_scalar(
                "INSERT INTO ingest.sources (owner_user_id, name, kind, config, login)
                 VALUES ($1, 'Mail', 'imap', '{}', '\\x02' || decode(repeat('00', 48), 'hex')) RETURNING id",
            )
            .bind(dad)
            .fetch_one(&db.admin)
            .await?;
            let checksum = Sha256Hex::try_new("a".repeat(64))?;
            let blob = BlobPutResult {
                blob_ref: BlobRef::LocalSha256(checksum.clone()),
                sha256_hex: checksum,
                size_bytes: 5,
                stored_size_bytes: None,
            };
            let mail = OnDemandEmailInsert {
                target_space: SpaceName::try_new("dad")?,
                prefix: RecordPrefix::default(),
                title: "Invoice".into(),
                body: "Paid".into(),
                tags: Vec::new(),
                starts_on: None,
                external_key: ExternalKey::try_new(format!("email:{}:{}", source.simple(), "0".repeat(24)))?,
                attachments: vec![StagedAttachment {
                    filename: "scan.pdf".into(),
                    mime_type: "application/pdf",
                    blob: blob.clone(),
                }],
                attachments_not_allowed: Vec::new(),
                link: None,
                keys: Keys::default(),
            };

            let timeout = Duration::from_secs(30);
            let pools = DbPools::from_pools(db.admin.clone(), db.admin.clone(), timeout, timeout);
            let begin = async |user: Uuid| -> anyhow::Result<UserTx> {
                let scopes = EffectiveScopes::console_full().for_background();
                #[expect(clippy::disallowed_methods, reason = "a caller of the test")]
                let caller = Caller::new(UserId::from_non_nil(user)?, scopes, "test");
                Ok(pools.begin_write_tx(&caller).await?)
            };
            let mut upload = begin(mom).await?;
            add_blob(&mut upload, &blob).await?;
            let mut import = begin(dad).await?;
            let (uploaded, imported) = tokio::time::timeout(Duration::from_secs(20), async {
                tokio::join!(
                    async {
                        let waits = "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname = current_database()
                                     AND cardinality(pg_blocking_pids(pid)) > 0)";
                        while !sqlx::query_scalar::<_, bool>(waits)
                            .fetch_one(&db.admin)
                            .await? {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                        sqlx::query("SELECT context.add_record('file', 'mom', 'scan.pdf', p_mime => 'application/pdf',
                                       p_checksum => repeat('a', 64))")
                            .execute(&mut *upload)
                            .await?;
                        upload.commit().await?;
                        anyhow::Ok(())
                    },
                    async {
                        let done = insert_on_demand_email_in_tx(&mut import, mail).await?;
                        import.commit().await?;
                        anyhow::Ok(done.file_ids.len())
                    }
                )
            })
            .await
            .context("the import never waited for the upload")?;
            uploaded?;
            assert_eq!(imported?, 1);
            Ok(())
        })
        .await
    }
}
