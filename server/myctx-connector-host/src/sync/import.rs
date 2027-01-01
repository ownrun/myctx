use std::collections::{HashMap, HashSet};
use std::io::Cursor;

use jiff::Timestamp;
use myctx_caller::{AuthUser, Caller, ErrorCode, ServiceError};
use myctx_connector_api::{
    Asked, ConnectorError, Content, Draft, DraftFile, DraftMessage, ItemRef, Wish,
};
use myctx_database::access::approvals::use_approval;
use myctx_database::access::sharing::has_readers_outside;
use myctx_database::connected_accounts::audit::ConnectedAccountAuditAction;
use myctx_database::connected_accounts::triage::deleted_imports_in_tx;
use myctx_database::records::files::contents::add_blob;
use myctx_database::records::imports::{
    ImportLink, ImportUpdate, ImportedFile, ImportedMessage, NewImport, SavedImport, UpdatedImport,
    add_import, attach_import, check_may_import, find_import, has_new_messages, may_add_files,
    remember_import, saved_messages, update_import,
};
use myctx_database::records::quotas::{UploadTarget, upload_budget};
use myctx_database::tx::UserTx;
use myctx_database::{RowEntityUuid, RowTimestamp, RowValidated, from_sqlx};
use myctx_hidden_text::mark_hidden;
use myctx_sealing::Keys;
use myctx_transfers::Staged;
use myctx_types::{
    AuthScope, ConnectedAccountItem, ConnectedAccountUuid, ConnectorKind, ExternalKey,
    MAX_THREAD_IMPORT_MESSAGES, RecordLevel, RecordPrefix, RecordText, RecordUuid, SpaceName,
};
use sqlx::Row;

use crate::Connections;
use crate::error::service_error;
use crate::sync::item::open_item;
use crate::sync::types::{
    ConnectedAccountImportStats, ConnectedAccountImportedEmailSummary, ImportEmailStatus,
    ImportOptions, ImportOutcome, ImportRequest, Original, SyncAuditContext,
};
use crate::sync::{ConnectedAccountSyncEngine, items_of};

impl ConnectedAccountSyncEngine {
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
        let (connected_account_id, asked) = open_request(&request.items)?;
        if matches!(asked, Asked::Conversation(_)) && request.only_files.is_some() {
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                "`attachment_indices` is only for a single mail.",
            ));
        }
        let (connected_account, system, login) = self
            .open_connected_account(auth, connected_account_id)
            .await?;
        let items = items_of(system)?;
        let kind = connected_account.kind;
        let connection = self.connection(&connected_account, &login);
        let wish = Wish {
            title,
            tags,
            files: request.files,
            only_files: request.only_files,
        };
        let draft = match items.fetch(&connection, &asked, &wish).await {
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
            .preflight_import(auth, &draft, &space, link.as_ref())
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
                self.clear_dismissed_triage_keys(&auth.caller, connected_account.id, &keys, label)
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
                let keys = self.keys.clone();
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
                };
                let keys = self.keys.clone();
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
        self.clear_dismissed_triage_keys(&auth.caller, connected_account.id, &keys, label)
            .await;
        if outcome.outcome != ImportEmailStatus::Created && !updates {
            // Another import was faster.
            return Ok(outcome);
        }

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
            connected_account.id,
            ConnectedAccountAuditAction::EmailImported,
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
        kind: ConnectorKind,
        draft: Draft<'_>,
        target: UploadTarget,
        can_add_files: bool,
    ) -> Result<StagedDraft, ServiceError> {
        // Nobody can correct a mail or a scan, so it is not refused.
        let title = mark_hidden(&draft.title);
        let body = RecordText::try_new(mark_hidden(&draft.body).into())?;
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
            let budget = upload_budget(&self.database, caller, target).await?;
            budget.check_content(&title, body.as_ref().expose())?;
            budget.check_size(sizes.iter().sum())?;
        }
        let mut staged = Vec::with_capacity(files.len());
        for file in files {
            staged.push(self.stage_file(file).await?);
        }
        Ok(StagedDraft {
            kind,
            title,
            body,
            tags: draft.tags,
            starts_on: draft.starts_on,
            external_key: draft.external_key,
            external_uri: draft.external_uri,
            label: draft.label,
            messages: draft.messages,
            is_conversation: draft.is_conversation,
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
                self.store
                    .stage(Box::pin(Cursor::new(bytes)), self.options.max_blob_bytes)
                    .await?,
            ),
            None => None,
        };
        Ok(StagedFile {
            filename,
            mime_type: file.mime_type,
            description: file.description,
            messages: file.messages,
            text: mark_hidden(&file.text),
            blob,
        })
    }
}

/// The connected account and the items that one import asks for.
fn open_request(
    items: &[ConnectedAccountItem],
) -> Result<(ConnectedAccountUuid, Asked), ServiceError> {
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
    let Some(&(connected_account, _)) = opened.first() else {
        return Err(invalid("`items` is empty.".to_owned()));
    };
    if opened.iter().any(|(id, _)| *id != connected_account) {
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
    Ok((connected_account, asked))
}

/// The answer about a document that was saved before.
fn import_outcome(
    kind: ConnectorKind,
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

/// For an assistant, an item whose record is in the trash is an item that never existed.
pub(super) async fn refuse_deleted_in_tx(
    tx: &mut UserTx,
    external_keys: &[String],
) -> Result<(), ServiceError> {
    if deleted_imports_in_tx(tx, external_keys).await?.is_empty() {
        Ok(())
    } else {
        Err(service_error(ConnectorError::NotFound))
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
        return Err(service_error(ConnectorError::NotFound));
    }
    Err(ServiceError::approval_required(&refused, RecordLevel::Read))
}

impl ConnectedAccountSyncEngine {
    /// The future does not borrow the draft, because the downloads in it cannot be shared between threads.
    fn preflight_import<'a>(
        &'a self,
        auth: &'a AuthUser,
        draft: &Draft<'_>,
        space: &SpaceName,
        link: Option<&ImportLink>,
    ) -> impl Future<Output = Result<ImportPreflight, ServiceError>> + Send + use<'a> {
        let saved_keys = draft.saved_keys.clone();
        let member_keys = draft.is_conversation.then(|| {
            let keys = draft.messages.iter().map(|m| m.key.as_str().to_owned());
            keys.collect::<Vec<String>>()
        });
        let label = draft.label;
        let is_assistant = !auth.caller.scopes().is_console_full();
        let external_key = draft.external_key.clone();
        let space = space.clone();
        let link = link.cloned();
        async move {
            // An approved read of a sensitive record is logged.
            self.pools
        .with_write_tx(&auth.caller, move |tx| {
            Box::pin(async move {
                if is_assistant {
                    refuse_deleted_in_tx(tx, &saved_keys).await?;
                }
                if let Some(existing) = find_import(tx, &external_key).await? {
                    if !existing.own_key && member_keys.is_none() {
                        // An assistant does not hear which mails a sensitive conversation has. The import of a
                        // conversation goes on as if the document still had its key.
                        require_original_in_tx(tx, &saved_keys, true, None).await?;
                    }
                    if existing.archived {
                        return Ok(ImportPreflight::Archived(existing));
                    }
                    if let Some(link) = &link {
                        check_edit(&existing, label)?;
                        link.check(tx, Some(existing.id)).await?;
                    }
                    if let Some(member_keys) = member_keys
                        && has_new_messages(tx, existing.id, &member_keys).await?
                    {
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
                        let saved = saved_messages(tx, existing.id).await?;
                        if saved.is_empty() {
                            return Err(ServiceError::Conflict(format!(
                                "This thread is already saved as \"{}\" in `{}`, but an earlier version of myctx saved it, and the line `Message-Keys` with the list of its messages was gone from the text. Without it nobody knows which replies are new, so nothing was changed. Import each new message alone.",
                                existing.title, existing.space
                            )));
                        }
                        // The update rebuilds the record from this request alone.
                        if saved.iter().any(|k| !member_keys.contains(k)) {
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
    pub kind: ConnectorKind,
    pub title: String,
    pub body: RecordText,
    pub tags: Vec<String>,
    pub starts_on: Option<Timestamp>,
    pub external_key: ExternalKey,
    pub external_uri: Option<String>,
    pub label: &'static str,
    pub messages: Vec<DraftMessage>,
    pub is_conversation: bool,
    pub files: Vec<StagedFile>,
    pub not_allowed: Vec<String>,
}

pub(super) struct StagedFile {
    filename: String,
    mime_type: &'static str,
    description: &'static str,
    /// The places in [`StagedDraft::messages`].
    messages: Vec<usize>,
    text: String,
    /// `None` if the file stays in the other system.
    blob: Option<Staged>,
}

/// Query imported-document counts and up to 5 most recent active imported documents per connected account
/// across all caller-visible spaces, respecting full RLS.
pub async fn query_connected_account_import_stats(
    Connections { pools, systems, .. }: &Connections,
    auth: &AuthUser,
    connected_account_ids: &[ConnectedAccountUuid],
) -> Result<HashMap<ConnectedAccountUuid, ConnectedAccountImportStats>, ServiceError> {
    if connected_account_ids.is_empty() || !auth.caller.scopes().has(AuthScope::ContextRead) {
        return Ok(HashMap::new());
    }

    let mut prefix_to_id: HashMap<String, ConnectedAccountUuid> =
        HashMap::with_capacity(connected_account_ids.len());
    let mut patterns: Vec<String> = Vec::new();
    connected_account_ids.iter().for_each(|&id| {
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

                let mut recents: HashMap<String, Vec<ConnectedAccountImportedEmailSummary>> =
                    HashMap::new();
                recent_rows
                    .into_iter()
                    .try_for_each(|row| -> Result<(), ServiceError> {
                        let src32: String = row.get("src32");
                        recents.entry(src32).or_default().push(
                            ConnectedAccountImportedEmailSummary {
                                id: row.entity_uuid("id")?,
                                title: row.get("title"),
                                space: row.validated("space")?,
                                updated_at: row.timestamp("updated_at"),
                                link_count: row.get("link_count"),
                            },
                        );
                        Ok(())
                    })?;

                Ok((counts, recents))
            })
        })
        .await?;

    let mut out: HashMap<ConnectedAccountUuid, ConnectedAccountImportStats> =
        HashMap::with_capacity(prefix_to_id.len());
    prefix_to_id.into_iter().for_each(|(src32, id)| {
        let imported_count = counts.get(&src32).copied().unwrap_or(0);
        let recent_imported = recents.get(&src32).cloned().unwrap_or_default();
        out.insert(
            id,
            ConnectedAccountImportStats {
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
}

/// Another import was faster, but its document cannot be used.
fn imported_twice(label: &str) -> ServiceError {
    ServiceError::Conflict(format!(
        "Another import just saved this {label}. Try again."
    ))
}

/// Use a document that another import saved since the preflight. Nobody compared the messages of a conversation with
/// it, so that has to start again.
async fn use_existing(
    tx: &mut UserTx,
    existing: SavedImport,
    staged: StagedDraft,
    link: Option<ImportLink>,
) -> Result<ImportOutcome, ServiceError> {
    if staged.is_conversation && !existing.archived {
        return Err(imported_twice(staged.label));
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
        messages_imported: staged.is_conversation.then_some(0),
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
    } = new;
    add_file_contents(tx, &staged.files).await?;
    // Look again in all spaces, because another import may have been faster.
    if let Some(existing) = find_import(tx, &staged.external_key).await? {
        return use_existing(tx, existing, staged, link).await;
    }
    let Some(document_id) = add_import(tx, &staged.document(&space, &prefix)).await? else {
        // Another import or the sync was faster. Use its document.
        return match find_import(tx, &staged.external_key).await? {
            Some(existing) if !existing.archived => use_existing(tx, existing, staged, link).await,
            _ => Err(imported_twice(staged.label)),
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
        messages_imported: staged.is_conversation.then_some(staged.messages.len()),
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
    blobs.sort_by(|a, b| a.sha256_hex().as_str().cmp(b.sha256_hex().as_str()));
    for blob in blobs {
        add_blob(tx, blob.stored()).await?;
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

    /// Attach the files whose contents [`add_file_contents`] has recorded, and remember where all came from.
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
                checksum: file.blob.as_ref().map(Staged::sha256_hex),
                external_uri: self.external_uri.as_deref(),
                text: &file.text,
            };
            file_ids.extend(attach_import(tx, document_id, sensitive, &file, keys).await?);
        }
        let messages: Vec<_> = self
            .messages
            .iter()
            .map(|message| ImportedMessage {
                key: &message.key,
                sender: message.sender.as_deref(),
                sent_at: message.date,
            })
            .collect();
        let files: Vec<_> = self
            .files
            .iter()
            .flat_map(|file| {
                let contents = file.blob.as_ref().map(Staged::sha256_hex);
                let messages = file.messages.iter();
                let messages = messages.filter_map(|place| self.messages.get(*place));
                messages.map(move |message| (contents, &message.key))
            })
            .collect();
        remember_import(tx, document_id, sensitive, &messages, &files, keys).await?;
        Ok(file_ids)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use anyhow::Context as _;
    use myctx_blobs::LocalPlaintextBlobStore;
    use myctx_database::db::DbPools;
    use myctx_test_basics::TestTempDir;
    use myctx_test_database::isolated;
    use myctx_transfers::FileStore;
    use myctx_types::{EffectiveScopes, UserId};
    use sqlx::types::Uuid;

    use super::*;
    use crate::sync::item::name_item;

    #[test]
    fn an_import_takes_the_items_of_one_connected_account() -> anyhow::Result<()> {
        let item =
            |connected_account: u128, number: usize| -> anyhow::Result<ConnectedAccountItem> {
                let connected_account =
                    ConnectedAccountUuid::from_non_nil(Uuid::from_u128(connected_account))?;
                Ok(name_item(connected_account, &ItemRef::of(&number)?)?)
            };
        // How many items the import asks for, and whether they are a conversation.
        let asks = |items: &[ConnectedAccountItem]| {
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
            (
                "two connected accounts",
                vec![item(1, 1)?, item(2, 1)?],
                None,
            ),
        ]
        .into_iter()
        .for_each(|(name, items, expected)| assert_eq!(asks(&items), expected, "{name}"));
        Ok(())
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
            let connected_account: Uuid = sqlx::query_scalar(
                "INSERT INTO ingest.connected_accounts (owner_user_id, name, kind, config, login)
                 VALUES ($1, 'Mail', 'imap', '{}', '\\x02' || decode(repeat('00', 48), 'hex')) RETURNING id",
            )
            .bind(dad)
            .fetch_one(&db.admin)
            .await?;
            let folder = TestTempDir::uncreated("same-contents");
            let store = LocalPlaintextBlobStore::open(folder.path().to_path_buf())?;
            let store = FileStore::new(Arc::new(store));
            let stage = async || store.stage(Box::pin(&b"scan"[..]), 4).await;
            let uploaded_scan = stage().await?;
            let (scan, again_scan, reply_scan) = (stage().await?, stage().await?, stage().await?);
            let key = ExternalKey::try_new(format!("email:{}:{}", connected_account.simple(), "0".repeat(24)))?;
            let mail = |is_conversation, scan| anyhow::Ok(NewDocument {
                space: SpaceName::try_new("dad")?,
                prefix: RecordPrefix::default(),
                staged: StagedDraft {
                    kind: ConnectorKind::Imap,
                    title: "Invoice".into(),
                    body: "Paid".parse()?,
                    tags: Vec::new(),
                    starts_on: None,
                    external_key: key.clone(),
                    external_uri: None,
                    label: "email",
                    messages: vec![DraftMessage {
                        key: key.clone(),
                        sender: Some("Lee <lee@example.com>".into()),
                        date: None,
                    }],
                    is_conversation,
                    files: vec![StagedFile {
                        filename: "scan.pdf".into(),
                        mime_type: "application/pdf",
                        description: "Email attachment",
                        messages: vec![0],
                        text: String::new(),
                        blob: Some(scan),
                    }],
                    not_allowed: Vec::new(),
                },
                link: None,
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
            add_blob(&mut upload, uploaded_scan.stored()).await?;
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
                                       p_checksum => $1)")
                            .bind(uploaded_scan.sha256_hex().as_str())
                            .execute(&mut *upload)
                            .await?;
                        upload.commit().await?;
                        anyhow::Ok(())
                    },
                    async {
                        let done = insert_document_in_tx(&mut import, mail(false, scan)?, Keys::default()).await?;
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
            let again = insert_document_in_tx(&mut begin(dad).await?, mail(false, again_scan)?, Keys::default()).await?;
            assert_eq!(again.outcome, ImportEmailStatus::Existing);
            let replies = insert_document_in_tx(&mut begin(dad).await?, mail(true, reply_scan)?, Keys::default()).await;
            assert!(matches!(replies, Err(ServiceError::Conflict(text)) if text == "Another import just saved this email. Try again."));
            Ok(())
        })
        .await
    }
}
