use std::collections::{HashMap, HashSet};
use std::io::Cursor;

use jiff::Timestamp;
use myctx_access::approvals::use_approval;
use myctx_access::sharing::has_readers_outside;
use myctx_caller::{AuthUser, Caller, ErrorCode, ServiceError};
use myctx_db::tx::UserTx;
use myctx_db::{Keys, RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};
use myctx_plugin_api::{Asked, Content, Draft, DraftFile, ItemRef, PluginError, Wish};
use myctx_records::imports::{
    ImportLink, ImportUpdate, ImportedFile, NewImport, SavedImport, UpdatedImport, add_import,
    attach_import, check_may_import, find_import, may_add_files, update_import,
};
use myctx_records::quotas::{UploadTarget, upload_budget};
use myctx_transfers::upload::add_blob;
use myctx_types::{
    AuthScope, BlobPutResult, EffectiveScopes, ExternalKey, MAX_THREAD_IMPORT_MESSAGES, PluginItem,
    PluginKind, PluginUuid, RecordLevel, RecordPrefix, RecordUuid, SpaceName, UserId,
};
use sqlx::Row;

use super::item::open_item;
use super::types::{
    ImportEmailStatus, ImportOptions, ImportOutcome, ImportRequest, Original, PluginImportStats,
    PluginImportedEmailSummary, SyncAuditContext,
};
use super::{PluginSyncEngine, SYNC_ACTOR};
use crate::Connections;
use crate::error::service_error;
use crate::store::{PluginAuditAction, refuse_deleted_in_tx};

impl PluginSyncEngine {
    /// Import one item, or one conversation, as one document with its files.
    ///
    /// - It never overwrites a saved document. Only a conversation gets its new messages.
    /// - It never brings back an archived document.
    /// - It asks for all rights before it stores a file, so a refused import leaves nothing behind.
    pub async fn import_item(
        &self,
        auth: &AuthUser,
        request: ImportRequest,
        audit: SyncAuditContext<'_>,
    ) -> Result<ImportOutcome, ServiceError> {
        let ImportOptions {
            space,
            prefix,
            title,
            tags,
            link,
            reason,
        } = request.options;
        let space = match space {
            Some(space) => space,
            None => SpaceName::try_new(auth.db_role.as_str())
                .map_err(|err| ServiceError::Internal(err.into()))?,
        };
        let (plugin_id, asked) = open_request(&request.items)?;
        if matches!(asked, Asked::Conversation(_)) && request.only_files.is_some() {
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                "`attachment_indices` is only for a single mail.",
            ));
        }
        let (plugin, system, login) = self.open_plugin(auth, plugin_id).await?;
        let kind = plugin.kind;
        let connection = self.connection(&plugin, &login);
        let wish = Wish {
            title,
            tags,
            files: request.files,
            only_files: request.only_files,
        };
        let draft = match system.fetch(&connection, &asked, &wish).await {
            Ok(draft) => draft,
            Err(err) => {
                // The reason can describe a mail, such as how many attachments it has. An assistant hears it only if
                // it may open the mail.
                if !auth.caller.scopes().is_console_full() {
                    let mut seen = HashSet::new();
                    for item in request
                        .items
                        .iter()
                        .filter(|item| seen.insert(item.as_str()))
                    {
                        self.preview_item(auth, item, 0).await?;
                    }
                }
                return Err(service_error(err));
            }
        };
        let keys: Vec<ExternalKey> = draft.messages.iter().map(|m| m.key.clone()).collect();
        let (label, is_conversation) = (draft.label, draft.is_conversation);
        let mut noted = draft.noted.clone();

        let preflight = self
            .preflight_import(auth, plugin.id, &draft, &space, link.as_ref())
            .await?;
        let updates = matches!(preflight, ImportPreflight::ReadyToUpdate { .. });
        let outcome = match preflight {
            ImportPreflight::Archived(saved) => {
                return Ok(import_outcome(
                    kind,
                    ImportEmailStatus::ArchivedSkip,
                    saved,
                    &draft,
                ));
            }
            ImportPreflight::Existing(saved) => {
                let link_added = self
                    .upsert_document_link_if_requested(auth, saved.id, link, reason.into_inner())
                    .await?;
                self.clear_dismissed_triage_keys(&auth.caller, plugin.id, &keys, label)
                    .await;
                return Ok(ImportOutcome {
                    link_added,
                    ..import_outcome(kind, ImportEmailStatus::Existing, saved, &draft)
                });
            }
            ImportPreflight::ReadyToUpdate {
                id,
                revision,
                can_add_files,
            } => {
                let staged = self
                    .stage(
                        &auth.caller,
                        kind,
                        draft,
                        UploadTarget::Edit(id),
                        can_add_files,
                    )
                    .await?;
                let keys = self.pools.keys().clone();
                self.pools
                    .with_write_tx(&auth.caller.with_reason(reason.into_inner()), move |tx| {
                        Box::pin(update_conversation_in_tx(
                            tx, id, revision, staged, link, keys,
                        ))
                    })
                    .await?
            }
            ImportPreflight::ReadyToCreate { can_add_files } => {
                let staged = self
                    .stage(
                        &auth.caller,
                        kind,
                        draft,
                        UploadTarget::NewDocument,
                        can_add_files,
                    )
                    .await?;
                let new = NewDocument {
                    space,
                    prefix,
                    staged,
                    link,
                    imported_twice: system.wording().imported_twice,
                };
                let keys = self.pools.keys().clone();
                self.pools
                    .with_write_tx(&auth.caller.with_reason(reason.into_inner()), move |tx| {
                        Box::pin(insert_document_in_tx(tx, new, keys))
                    })
                    .await?
            }
        };
        if outcome.outcome == ImportEmailStatus::ArchivedSkip {
            return Ok(outcome);
        }
        self.clear_dismissed_triage_keys(&auth.caller, plugin.id, &keys, label)
            .await;
        if outcome.outcome != ImportEmailStatus::Created && !updates {
            // Another import was faster.
            return Ok(outcome);
        }

        self.wake_after_import(!outcome.file_ids.is_empty());
        noted.extend([
            (
                "document_id".to_owned(),
                outcome.document_id.to_string().into(),
            ),
            ("space".to_owned(), outcome.space.as_str().into()),
            (
                "attachments_saved".to_owned(),
                outcome.file_ids.len().into(),
            ),
            ("link_added".to_owned(), outcome.link_added.into()),
        ]);
        if updates {
            noted.insert("updated".to_owned(), true.into());
        }
        if is_conversation {
            noted.insert("messages_imported".to_owned(), keys.len().into());
        }
        if let Some(original) = &outcome.original {
            noted.insert("pdf_saved".to_owned(), original.file_saved.into());
        }
        self.record_audit(
            &auth.caller,
            auth.db_role.as_str(),
            plugin.id,
            PluginAuditAction::EmailImported,
            audit,
            noted.into(),
        )
        .await;
        Ok(outcome)
    }

    /// Store the files of a draft. The caller asked for all rights before.
    pub(super) async fn stage(
        &self,
        caller: &Caller,
        kind: PluginKind,
        draft: Draft<'_>,
        target: UploadTarget,
        can_add_files: bool,
    ) -> Result<StagedDraft, ServiceError> {
        let (files, not_allowed) = if can_add_files {
            (draft.files, Vec::new())
        } else {
            let names = draft.files.into_iter().map(|file| file.filename);
            (Vec::new(), names.collect())
        };
        let sizes: Vec<u64> = files
            .iter()
            .filter_map(|file| match &file.content {
                Content::Bytes(bytes) => Some(bytes.len() as u64),
                // Nobody knows the size before it is here. The database checks it when the file is saved.
                Content::Download(_) | Content::Elsewhere => None,
            })
            .collect();
        if !sizes.is_empty() {
            let budget = upload_budget(&self.records, caller, target).await?;
            budget.check_content(&draft.title, &draft.body)?;
            budget.check_size(sizes.iter().sum())?;
        }
        let mut staged = Vec::with_capacity(files.len());
        for file in files {
            staged.push(self.stage_file(file).await?);
        }
        Ok(StagedDraft {
            kind,
            title: draft.title,
            body: draft.body,
            tags: draft.tags,
            starts_on: draft.starts_on,
            external_key: draft.external_key,
            external_uri: draft.external_uri,
            label: draft.label,
            messages: draft.is_conversation.then_some(draft.messages.len()),
            files: staged,
            not_allowed,
        })
    }

    async fn stage_file(&self, file: DraftFile<'_>) -> Result<StagedFile, ServiceError> {
        let mut filename = file.filename;
        let bytes = match file.content {
            Content::Bytes(bytes) => Some(bytes),
            Content::Download(download) => {
                let (name, bytes) = download.await.map_err(service_error)?;
                filename = name;
                Some(bytes)
            }
            Content::Elsewhere => None,
        };
        let blob = match bytes {
            Some(bytes) => Some(
                self.blobs
                    .put(Box::pin(Cursor::new(bytes)), self.options.max_blob_bytes)
                    .await?,
            ),
            None => None,
        };
        Ok(StagedFile {
            filename,
            mime_type: file.mime_type,
            description: file.description,
            text: file.text,
            blob,
        })
    }
}

/// The plugin and the items that one import asks for.
fn open_request(items: &[PluginItem]) -> Result<(PluginUuid, Asked), ServiceError> {
    let invalid = |text: String| ServiceError::tool(ErrorCode::InvalidInput, text);
    let mut seen = HashSet::new();
    let items: Vec<_> = items
        .iter()
        .filter(|item| seen.insert(item.as_str()))
        .collect();
    if items.len() > MAX_THREAD_IMPORT_MESSAGES {
        return Err(invalid(format!(
            "One import takes at most {MAX_THREAD_IMPORT_MESSAGES} mails."
        )));
    }
    let opened = items
        .into_iter()
        .map(open_item)
        .collect::<Result<Vec<_>, _>>()?;
    let Some(&(plugin, _)) = opened.first() else {
        return Err(invalid("`items` is empty.".to_owned()));
    };
    if opened.iter().any(|(id, _)| *id != plugin) {
        return Err(invalid(
            "All `items` of one import must be mails of one conversation.".to_owned(),
        ));
    }
    let mut items: Vec<ItemRef> = opened.into_iter().map(|(_, item)| item).collect();
    let asked = match items.pop() {
        Some(only) if items.is_empty() => Asked::One(only),
        last => {
            items.extend(last);
            Asked::Conversation(items)
        }
    };
    Ok((plugin, asked))
}

/// The answer about a document that was saved before.
fn import_outcome(
    kind: PluginKind,
    outcome: ImportEmailStatus,
    saved: SavedImport,
    draft: &Draft<'_>,
) -> ImportOutcome {
    ImportOutcome {
        kind,
        outcome,
        document_id: saved.id,
        space: saved.space,
        title: saved.title,
        external_key: draft.external_key.clone(),
        file_ids: Vec::new(),
        attachments_not_allowed: Vec::new(),
        link_added: false,
        messages_imported: draft.is_conversation.then_some(0),
        original: draft.external_uri.clone().map(|external_uri| Original {
            external_uri,
            file_saved: false,
        }),
    }
}

/// The import keys of the messages in a saved conversation. Its text lists them in the line `- **Message-Keys:** ...`.
/// If the text was cut in this line, the last key can be a part of one, so it does not count.
pub(super) fn parse_thread_message_keys_from_header(text: &str, cut: bool) -> HashSet<String> {
    const BETWEEN_KEYS: [char; 3] = [',', ' ', '\t'];
    let mut seen = HashSet::new();
    text.split_inclusive('\n')
        .find_map(|line| {
            let keys = line.trim().strip_prefix("- **Message-Keys:**")?;
            if cut && !line.ends_with('\n') {
                Some(keys.rsplit_once(BETWEEN_KEYS)?.0)
            } else {
                Some(keys)
            }
        })
        .into_iter()
        .flat_map(|keys| keys.split(BETWEEN_KEYS))
        .map(|raw_token| raw_token.trim().trim_matches('`').trim())
        .filter(|token| {
            ExternalKey::try_new(*token).is_ok_and(|key| key.is_import()) && seen.insert(*token)
        })
        .take(64)
        .map(str::to_string)
        .collect()
}

impl PluginSyncEngine {
    /// Only an assistant has to ask, so only then look for more keys.
    pub(super) async fn keys_to_ask_for(
        &self,
        auth: &AuthUser,
        saved_keys: Vec<String>,
        conversations_of: Option<PluginUuid>,
    ) -> Result<Vec<String>, ServiceError> {
        match conversations_of {
            Some(plugin) if !auth.caller.scopes().is_console_full() => {
                self.with_conversations(auth.caller.user_id(), plugin, saved_keys)
                    .await
            }
            _ => Ok(saved_keys),
        }
    }

    /// Add the keys of the conversations of the person whose text lists one of these messages, if they or their files
    /// are sensitive, also in the trash. The headers of a message do not always name its conversation. This reads as the
    /// person, because an assistant must not read these texts, and only the keys leave this function.
    pub(super) async fn with_conversations(
        &self,
        person: UserId,
        plugin: PluginUuid,
        mut saved_keys: Vec<String>,
    ) -> Result<Vec<String>, ServiceError> {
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
                    sqlx::query("SELECT * FROM context.sensitive_conversations($1)")
                        .bind(plugin.as_uuid())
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
                let members =
                    parse_thread_message_keys_from_header(&text.unwrap_or_default(), false);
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
    let sensitive = sqlx::query("SELECT record_id FROM context.sensitive_imports($1, $2, $3)")
        .bind(saved_keys)
        .bind(files)
        .bind(checked.map(|id| id.as_uuid()))
        .fetch_all(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    let mut refused = Vec::new();
    for row in &sensitive {
        let id: RecordUuid = row.entity_uuid("record_id")?;
        if !use_approval(tx, id).await? {
            refused.push(id);
        }
    }
    if refused.is_empty() {
        return Ok(());
    }
    // An assistant cannot ask for a record that it does not find, and does not hear of it.
    let ids: Vec<_> = refused.iter().map(|id| id.as_uuid()).collect();
    let found: i64 = sqlx::query_scalar("SELECT count(*) FROM context.records WHERE id = ANY($1)")
        .bind(ids)
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)?;
    if usize::try_from(found).is_ok_and(|found| found < refused.len()) {
        return Err(service_error(PluginError::NotFound));
    }
    Err(ServiceError::approval_required(&refused, RecordLevel::Read))
}

impl PluginSyncEngine {
    /// The future does not borrow the draft, because the downloads in it cannot be shared between threads.
    fn preflight_import<'a>(
        &'a self,
        auth: &'a AuthUser,
        plugin: PluginUuid,
        draft: &Draft<'_>,
        space: &SpaceName,
        link: Option<&ImportLink>,
    ) -> impl Future<Output = Result<ImportPreflight, ServiceError>> + Send + use<'a> {
        let saved_keys = draft.saved_keys.clone();
        let conversations_of = draft.in_conversations.then_some(plugin);
        let member_keys = draft.is_conversation.then(|| {
            let keys = draft.messages.iter().map(|m| m.key.as_str().to_owned());
            keys.collect::<Vec<String>>()
        });
        let label = draft.label;
        let is_assistant = !auth.caller.scopes().is_console_full();
        let external_key = draft.external_key.clone();
        let space = space.clone();
        let link = link.cloned();
        let keys = self.pools.keys().clone();
        async move {
            let saved_keys = self
                .keys_to_ask_for(auth, saved_keys, conversations_of)
                .await?;
            // An approved read of a sensitive record is logged.
            self.pools
        .with_write_tx(&auth.caller, move |tx| {
            Box::pin(async move {
                if is_assistant {
                    refuse_deleted_in_tx(tx, &saved_keys).await?;
                }
                if let Some(existing) =
                    find_import(tx, &external_key, member_keys.is_some().then_some(&keys)).await?
                {
                    if existing.archived {
                        return Ok(ImportPreflight::Archived(existing));
                    }
                    if let Some(link) = &link {
                        check_edit(&existing, label)?;
                        link.check(tx, Some(existing.id)).await?;
                    }
                    if let Some(member_keys) = member_keys {
                        // Without the text nobody knows which messages are new.
                        let Some(text) = existing.text.as_deref() else {
                            return Err(ServiceError::approval_required(
                                &[existing.id],
                                RecordLevel::Edit,
                            ));
                        };
                        let covered = parse_thread_message_keys_from_header(text, false);
                        if covered.is_empty() {
                            return Err(ServiceError::Conflict(format!(
                                "This thread is already saved as \"{}\" in `{}`, but the line `Message-Keys` with the list of its messages is gone from the text. Without it nobody knows which replies are new, so nothing was changed. Restore an earlier version of the document that has the line, or import each new message alone.",
                                existing.title, existing.space
                            )));
                        }
                        let has_new_members = member_keys.iter().any(|k| !covered.contains(k));
                        if has_new_members {
                            check_edit(&existing, label)?;
                            // A sender can steer a new conversation onto an old thread key, so
                            // only merge when every reader of the record can read the destination.
                            if has_readers_outside(tx, existing.id, &space)
                                .await?
                            {
                                return Err(ServiceError::Conflict(format!(
                                    "This thread is already saved as \"{}\" in `{}`, and people who cannot read `{space}` can read that record, so the new replies were not added. Confirm with the user, then import again with a destination all of them can read, or import each new message alone.",
                                    existing.title, existing.space
                                )));
                            }
                            // The update rebuilds the record from this request alone.
                            if covered.iter().any(|k| !member_keys.contains(k)) {
                                return Err(ServiceError::Conflict(format!(
                                    "This thread is already saved as \"{}\" in `{}`, and this request leaves out messages that record holds, so nothing was changed. Import the whole thread again, or import each new message alone.",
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
                    return Ok(ImportPreflight::Existing(existing));
                }
                require_original_in_tx(tx, &saved_keys, true, None).await?;
                // Ask before anything is stored.
                check_may_import(tx, &space).await?;
                if let Some(link) = &link {
                    link.check(tx, None).await?;
                }
                let can_add_files = may_add_files(tx, &space).await?;
                Ok(ImportPreflight::ReadyToCreate { can_add_files })
            })
        })
        .await
        }
    }
}

/// A draft whose files are stored, for the transaction that saves it.
pub(super) struct StagedDraft {
    pub kind: PluginKind,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
    pub starts_on: Option<Timestamp>,
    pub external_key: ExternalKey,
    pub external_uri: Option<String>,
    pub label: &'static str,
    /// How many messages a conversation has.
    pub messages: Option<usize>,
    pub files: Vec<StagedFile>,
    pub not_allowed: Vec<String>,
}

pub(super) struct StagedFile {
    filename: String,
    mime_type: &'static str,
    description: &'static str,
    text: String,
    /// `None` if the file stays in the other system.
    blob: Option<BlobPutResult>,
}

/// Query imported-document counts and up to 5 most recent active imported documents per plugin
/// across all caller-visible spaces, respecting full RLS.
pub async fn query_plugin_import_stats(
    Connections { pools, systems }: &Connections,
    auth: &AuthUser,
    plugin_ids: &[PluginUuid],
) -> Result<HashMap<PluginUuid, PluginImportStats>, ServiceError> {
    if plugin_ids.is_empty() || !auth.caller.scopes().has(AuthScope::ContextRead) {
        return Ok(HashMap::new());
    }

    let mut prefix_to_id: HashMap<String, PluginUuid> = HashMap::with_capacity(plugin_ids.len());
    let mut patterns: Vec<String> = Vec::new();
    plugin_ids.iter().for_each(|&id| {
        let src32 = id.as_uuid().simple().to_string();
        if prefix_to_id.insert(src32.clone(), id).is_none() {
            patterns.extend(
                systems
                    .key_prefixes()
                    .map(|prefix| format!("{prefix}:{src32}:%")),
            );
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

                let mut recents: HashMap<String, Vec<PluginImportedEmailSummary>> = HashMap::new();
                recent_rows
                    .into_iter()
                    .try_for_each(|row| -> Result<(), ServiceError> {
                        let src32: String = row.get("src32");
                        recents
                            .entry(src32)
                            .or_default()
                            .push(PluginImportedEmailSummary {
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

    let mut out: HashMap<PluginUuid, PluginImportStats> =
        HashMap::with_capacity(prefix_to_id.len());
    prefix_to_id.into_iter().for_each(|(src32, id)| {
        let imported_count = counts.get(&src32).copied().unwrap_or(0);
        let recent_imported = recents.get(&src32).cloned().unwrap_or_default();
        out.insert(
            id,
            PluginImportStats {
                imported_count,
                recent_imported,
            },
        );
    });
    Ok(out)
}

enum ImportPreflight {
    Archived(SavedImport),
    Existing(SavedImport),
    ReadyToUpdate {
        id: RecordUuid,
        revision: i32,
        can_add_files: bool,
    },
    ReadyToCreate {
        can_add_files: bool,
    },
}

fn check_edit(existing: &SavedImport, label: &str) -> Result<(), ServiceError> {
    if !existing.may_write {
        return Err(ServiceError::tool(
            ErrorCode::WriteAccessDenied,
            format!(
                "You have read-only access to the existing imported {label} and cannot change it."
            ),
        ));
    }
    if !existing.may_edit {
        return Err(ServiceError::approval_required(
            &[existing.id],
            RecordLevel::Edit,
        ));
    }
    Ok(())
}

struct NewDocument {
    space: SpaceName,
    prefix: RecordPrefix,
    staged: StagedDraft,
    link: Option<ImportLink>,
    /// What a person hears if another import was faster, but its document cannot be used.
    imported_twice: &'static str,
}

/// Use a document that another import saved since the preflight. Nobody compared the messages of a conversation with
/// it, so that has to start again.
async fn use_existing(
    tx: &mut UserTx,
    existing: SavedImport,
    staged: StagedDraft,
    link: Option<ImportLink>,
    imported_twice: &str,
) -> Result<ImportOutcome, ServiceError> {
    if staged.messages.is_some() && !existing.archived {
        return Err(ServiceError::Conflict(imported_twice.to_owned()));
    }
    let outcome = if existing.archived {
        ImportEmailStatus::ArchivedSkip
    } else {
        ImportEmailStatus::Existing
    };
    let link_added = match link.filter(|_| !existing.archived) {
        Some(link) => {
            check_edit(&existing, staged.label)?;
            link.save(tx, existing.id).await?
        }
        None => false,
    };
    Ok(ImportOutcome {
        kind: staged.kind,
        outcome,
        document_id: existing.id,
        space: existing.space,
        title: existing.title,
        external_key: staged.external_key,
        file_ids: Vec::new(),
        attachments_not_allowed: Vec::new(),
        link_added,
        messages_imported: staged.messages.map(|_| 0),
        original: staged.external_uri.map(|external_uri| Original {
            external_uri,
            file_saved: false,
        }),
    })
}

async fn insert_document_in_tx(
    tx: &mut UserTx,
    new: NewDocument,
    keys: Keys,
) -> Result<ImportOutcome, ServiceError> {
    let NewDocument {
        space,
        prefix,
        staged,
        link,
        imported_twice,
    } = new;
    add_file_contents(tx, &staged.files).await?;
    // Look again in all spaces, because another import may have been faster.
    if let Some(existing) = find_import(tx, &staged.external_key, None).await? {
        return use_existing(tx, existing, staged, link, imported_twice).await;
    }
    let Some(document_id) = add_import(tx, &staged.document(&space, &prefix)).await? else {
        // Another import or the sync was faster. Use its document.
        return match find_import(tx, &staged.external_key, None).await? {
            Some(existing) if !existing.archived => {
                use_existing(tx, existing, staged, link, imported_twice).await
            }
            _ => Err(ServiceError::Conflict(imported_twice.to_string())),
        };
    };
    save_files_and_link(
        tx,
        ImportEmailStatus::Created,
        document_id,
        UpdatedImport {
            space,
            sensitive: false,
        },
        staged,
        link,
        &keys,
    )
    .await
}

async fn update_conversation_in_tx(
    tx: &mut UserTx,
    id: RecordUuid,
    revision: i32,
    staged: StagedDraft,
    link: Option<ImportLink>,
    keys: Keys,
) -> Result<ImportOutcome, ServiceError> {
    add_file_contents(tx, &staged.files).await?;
    let update = ImportUpdate {
        id,
        revision,
        title: &staged.title,
        body: &staged.body,
        tags: &staged.tags,
        starts_on: staged.starts_on,
    };
    let saved = update_import(tx, &update, &keys).await?.ok_or_else(|| {
        ServiceError::Conflict(
            "Email thread was archived or modified concurrently; refresh and retry.".to_string(),
        )
    })?;
    save_files_and_link(
        tx,
        ImportEmailStatus::Existing,
        id,
        saved,
        staged,
        link,
        &keys,
    )
    .await
}

async fn save_files_and_link(
    tx: &mut UserTx,
    outcome: ImportEmailStatus,
    document_id: RecordUuid,
    saved: UpdatedImport,
    staged: StagedDraft,
    link: Option<ImportLink>,
    keys: &Keys,
) -> Result<ImportOutcome, ServiceError> {
    let file_ids = staged
        .attach_files(tx, document_id, saved.sensitive, keys)
        .await?;
    let link_added = match link {
        Some(link) => link.save(tx, document_id).await?,
        None => false,
    };
    let file_saved = staged.files.iter().any(|file| file.blob.is_some());
    Ok(ImportOutcome {
        kind: staged.kind,
        outcome,
        document_id,
        space: saved.space,
        title: staged.title,
        external_key: staged.external_key,
        file_ids,
        attachments_not_allowed: staged.not_allowed,
        link_added,
        messages_imported: staged.messages,
        original: staged.external_uri.map(|external_uri| Original {
            external_uri,
            file_saved,
        }),
    })
}

/// Record the contents of the files. This comes before the document, as in an upload. Otherwise the two can wait for
/// each other, because a saved document holds the counters of the quota.
pub(super) async fn add_file_contents(
    tx: &mut UserTx,
    files: &[StagedFile],
) -> Result<(), ServiceError> {
    // Two imports with the same files must lock them in the same order.
    let mut blobs: Vec<_> = files.iter().filter_map(|file| file.blob.as_ref()).collect();
    blobs.sort_by(|a, b| a.sha256_hex.as_str().cmp(b.sha256_hex.as_str()));
    for blob in blobs {
        add_blob(tx, blob).await?;
    }
    Ok(())
}

impl StagedDraft {
    pub fn document<'a>(&'a self, space: &'a SpaceName, prefix: &'a RecordPrefix) -> NewImport<'a> {
        NewImport {
            space,
            prefix,
            title: &self.title,
            body: &self.body,
            tags: &self.tags,
            starts_on: self.starts_on,
            external_key: &self.external_key,
        }
    }

    /// Attach the files whose contents [`add_file_contents`] has recorded.
    pub async fn attach_files(
        &self,
        tx: &mut UserTx,
        document_id: RecordUuid,
        sensitive: bool,
        keys: &Keys,
    ) -> Result<Vec<RecordUuid>, ServiceError> {
        let mut file_ids = Vec::with_capacity(self.files.len());
        for file in &self.files {
            let file = ImportedFile {
                filename: &file.filename,
                mime_type: file.mime_type,
                description: file.description,
                checksum: file.blob.as_ref().map(|blob| &blob.sha256_hex),
                external_uri: self.external_uri.as_deref(),
                text: &file.text,
            };
            file_ids.extend(attach_import(tx, document_id, sensitive, &file, keys).await?);
        }
        Ok(file_ids)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use anyhow::Context as _;
    use myctx_db::db::DbPools;
    use myctx_schema_tests::isolated;
    use myctx_types::{BlobRef, Sha256Hex};
    use sqlx::types::Uuid;

    use super::super::item::name_item;
    use super::*;

    #[test]
    fn an_import_takes_the_items_of_one_plugin() -> anyhow::Result<()> {
        let item = |plugin: u128, number: usize| -> anyhow::Result<PluginItem> {
            let plugin = PluginUuid::from_non_nil(Uuid::from_u128(plugin))?;
            Ok(name_item(plugin, &ItemRef::of(&number)?)?)
        };
        // How many items the import asks for, and whether they are a conversation.
        let asks = |items: &[PluginItem]| {
            open_request(items).ok().map(|(_, asked)| match asked {
                Asked::One(_) => (1, false),
                Asked::Conversation(items) => (items.len(), true),
            })
        };
        let many = |count: usize| -> anyhow::Result<Vec<_>> {
            (0..count).map(|number| item(1, number)).collect()
        };
        let most = MAX_THREAD_IMPORT_MESSAGES;
        [
            ("none", vec![], None),
            ("one", vec![item(1, 1)?], Some((1, false))),
            (
                "one twice",
                vec![item(1, 1)?, item(1, 1)?],
                Some((1, false)),
            ),
            ("several", many(3)?, Some((3, true))),
            ("the most", many(most)?, Some((most, true))),
            ("too many", many(most + 1)?, None),
            ("two plugins", vec![item(1, 1)?, item(2, 1)?], None),
        ]
        .into_iter()
        .for_each(|(name, items, expected)| assert_eq!(asks(&items), expected, "{name}"));
        Ok(())
    }

    #[test]
    fn saved_messages_are_read_from_their_line_only() {
        let key = |n: u8| format!("email:{}:{}", "a".repeat(32), format!("{n:x}").repeat(24));
        let text = format!(
            "# Lease\n- **Message-Keys:** `{}`, `{}`, `email:short`\n\n{}\n",
            key(1),
            key(2),
            key(3)
        );
        let saved = parse_thread_message_keys_from_header(&text, true);
        assert_eq!(saved, HashSet::from([key(1), key(2)]));
        assert!(parse_thread_message_keys_from_header("# Lease", false).is_empty());
    }

    /// The feed reads only the start of a long text.
    #[test]
    fn a_key_at_the_end_of_a_cut_text_does_not_count() {
        let key = |n: u8| format!("email:{}:{}", "a".repeat(32), format!("{n:x}").repeat(24));
        let text = format!("- **Message-Keys:** `{}`, `{}`", key(1), key(2));
        [1, 2, 20, 26].into_iter().for_each(|missing| {
            let cut = &text[..text.len() - missing];
            let saved = parse_thread_message_keys_from_header(cut, true);
            assert_eq!(saved, HashSet::from([key(1)]), "{cut}");
        });
        let first = &text[..text.len() - key(2).len() - 10];
        assert!(parse_thread_message_keys_from_header(first, true).is_empty());
        let whole = parse_thread_message_keys_from_header(&text, false);
        assert_eq!(whole, HashSet::from([key(1), key(2)]));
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
            let plugin: Uuid = sqlx::query_scalar(
                "INSERT INTO ingest.plugins (owner_user_id, name, kind, config, login)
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
            let mail = |messages| anyhow::Ok(NewDocument {
                space: SpaceName::try_new("dad")?,
                prefix: RecordPrefix::default(),
                staged: StagedDraft {
                    kind: PluginKind::Imap,
                    title: "Invoice".into(),
                    body: "Paid".into(),
                    tags: Vec::new(),
                    starts_on: None,
                    external_key: ExternalKey::try_new(format!(
                        "email:{}:{}",
                        plugin.simple(),
                        "0".repeat(24)
                    ))?,
                    external_uri: None,
                    label: "email",
                    messages,
                    files: vec![StagedFile {
                        filename: "scan.pdf".into(),
                        mime_type: "application/pdf",
                        description: "Email attachment",
                        text: String::new(),
                        blob: Some(blob.clone()),
                    }],
                    not_allowed: Vec::new(),
                },
                link: None,
                imported_twice: "Try again.",
            });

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
                        let done = insert_document_in_tx(&mut import, mail(None)?, Keys::default()).await?;
                        import.commit().await?;
                        anyhow::Ok(done.file_ids.len())
                    }
                )
            })
            .await
            .context("the import never waited for the upload")?;
            uploaded?;
            assert_eq!(imported?, 1);

            // Nobody compared the messages of a conversation with a document that is new since the first look.
            let again = insert_document_in_tx(&mut begin(dad).await?, mail(None)?, Keys::default()).await?;
            assert_eq!(again.outcome, ImportEmailStatus::Existing);
            let replies = insert_document_in_tx(&mut begin(dad).await?, mail(Some(2))?, Keys::default()).await;
            assert!(matches!(replies, Err(ServiceError::Conflict(text)) if text == "Try again."));
            Ok(())
        })
        .await
    }
}
