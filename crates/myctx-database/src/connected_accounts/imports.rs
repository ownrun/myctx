//! Saves what came from another system as a document with its files.

use jiff::Timestamp;
use jiff_sqlx::ToSqlx as _;
use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_sealing::Keys;
use myctx_types::{
    BlobPutResult, ExternalKey, RecordLevel, RecordPrefix, RecordText, RecordUuid, SpaceName,
    SyncPart,
};
use serde_json::Value;

use crate::access::sharing::has_readers_outside;
use crate::connected_accounts::originals::{
    OriginalError, refuse_deleted_in_tx, require_original_in_tx,
};
use crate::connected_accounts::syncs::AccountRevision;
use crate::db::DbPools;
use crate::records::files::contents::add_blob;
use crate::records::imports::{
    ImportLink, ImportUpdate, ImportedFile, ImportedMessage, NewImport, SavedImport, UpdatedImport,
    add_import, attach_import, check_may_import, find_import, has_new_messages, may_add_files,
    remember_import, saved_messages, update_import,
};
use crate::tx::UserTx;
use crate::{Database, from_sqlx};

/// What somebody wants to import, before its files are stored.
pub struct WantedImport<'a> {
    pub external_key: &'a ExternalKey,
    /// What a person calls it, such as `email`.
    pub label: &'a str,
    /// All import keys under which a part of it can be saved already.
    pub saved_keys: &'a [String],
    /// Only for a conversation: the keys of its messages.
    pub member_keys: Option<Vec<String>>,
    pub space: &'a SpaceName,
    pub link: Option<&'a ImportLink>,
}

pub enum ImportPreflight {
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

/// Ask for all rights that an import needs, so that a refused one stores no file.
pub async fn preflight_import(
    Database { pools, .. }: &Database,
    caller: &Caller,
    wanted: WantedImport<'_>,
) -> Result<ImportPreflight, OriginalError> {
    // An approved read of a sensitive record is logged.
    let mut tx = pools.begin_write_tx(caller).await?;
    let is_assistant = !caller.scopes().is_console_full();
    let preflight = preflight_in_tx(&mut tx, is_assistant, wanted).await?;
    tx.commit().await?;
    Ok(preflight)
}

async fn preflight_in_tx(
    tx: &mut UserTx,
    is_assistant: bool,
    wanted: WantedImport<'_>,
) -> Result<ImportPreflight, OriginalError> {
    let WantedImport {
        external_key,
        label,
        saved_keys,
        member_keys,
        space,
        link,
    } = wanted;
    if is_assistant {
        refuse_deleted_in_tx(tx, saved_keys).await?;
    }
    let Some(existing) = find_import(tx, external_key).await? else {
        require_original_in_tx(tx, saved_keys, true, None).await?;
        // Ask before anything is stored.
        check_may_import(tx, space).await?;
        if let Some(link) = link {
            link.check(tx, None).await?;
        }
        let can_add_files = may_add_files(tx, space).await?;
        return Ok(ImportPreflight::ReadyToCreate { can_add_files });
    };
    if !existing.own_key && member_keys.is_none() {
        // An assistant does not hear which mails a sensitive conversation has. The import of a conversation goes on as
        // if the document still had its key.
        require_original_in_tx(tx, saved_keys, true, None).await?;
    }
    if existing.archived {
        return Ok(ImportPreflight::Archived(existing));
    }
    if let Some(link) = link {
        check_edit(&existing, label)?;
        link.check(tx, Some(existing.id)).await?;
    }
    let Some(member_keys) = member_keys else {
        return Ok(ImportPreflight::Existing(existing));
    };
    if !has_new_messages(tx, existing.id, &member_keys).await? {
        return Ok(ImportPreflight::Existing(existing));
    }
    check_edit(&existing, label)?;
    refuse_readers_outside(tx, existing.id, (&existing.title, &existing.space), space).await?;
    let saved = saved_messages(tx, existing.id).await?;
    if saved.is_empty() {
        return Err(ServiceError::Conflict(format!(
            "This thread is already saved as \"{}\" in `{}`, but an earlier version of myctx saved it, and the line `Message-Keys` with the list of its messages was gone from the text. Without it nobody knows which replies are new, so nothing was changed. Import each new message alone.",
            existing.title, existing.space
        ))
        .into());
    }
    // The update rebuilds the record from this request alone.
    if saved.iter().any(|k| !member_keys.contains(k)) {
        return Err(ServiceError::Conflict(format!(
            "This thread is already saved as \"{}\" in `{}`, and this request leaves out messages that record holds, so nothing was changed. Import the whole thread again, or import each new message alone.",
            existing.title, existing.space
        ))
        .into());
    }
    // Another record can have the same key, such as one in the trash.
    require_original_in_tx(tx, saved_keys, true, Some(existing.id)).await?;
    let can_add_files = may_add_files(tx, &existing.space).await?;
    Ok(ImportPreflight::ReadyToUpdate {
        id: existing.id,
        revision: existing.revision,
        can_add_files,
    })
}

/// A sender can steer a new conversation onto an old thread key, so only merge when every reader of the record can read
/// the destination.
async fn refuse_readers_outside(
    tx: &mut UserTx,
    id: RecordUuid,
    (title, saved_in): (&str, &SpaceName),
    space: &SpaceName,
) -> Result<(), ServiceError> {
    if has_readers_outside(tx, id, space).await? {
        return Err(ServiceError::Conflict(format!(
            "This thread is already saved as \"{title}\" in `{saved_in}`, and people who cannot read `{space}` can read that record, so the new replies were not added. Confirm with the user, then import again with a destination all of them can read, or import each new message alone."
        )));
    }
    Ok(())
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

/// A document to save. The contents of its files are stored.
pub struct ImportToSave<'a> {
    pub title: &'a str,
    pub body: &'a RecordText,
    pub tags: &'a [String],
    pub starts_on: Option<Timestamp>,
    pub external_key: &'a ExternalKey,
    /// Names the item in its own system, if it stays there.
    pub external_uri: Option<&'a str>,
    /// What a person calls it, such as `email`.
    pub label: &'a str,
    pub messages: Vec<ImportedMessage<'a>>,
    pub is_conversation: bool,
    pub files: Vec<FileToSave<'a>>,
}

pub struct FileToSave<'a> {
    pub filename: &'a str,
    pub mime_type: &'a str,
    pub description: &'a str,
    /// The places in [`ImportToSave::messages`].
    pub messages: &'a [usize],
    pub text: &'a str,
    /// `None` if the file stays in the other system.
    pub contents: Option<&'a BlobPutResult>,
}

/// A document that this import has added or changed.
#[derive(Debug)]
pub struct ImportedDocument {
    pub id: RecordUuid,
    pub space: SpaceName,
    /// The files that this import saved.
    pub file_ids: Vec<RecordUuid>,
    pub link_added: bool,
}

pub enum AddedImport {
    Created(ImportedDocument),
    /// Another import was faster. This is its document.
    Found {
        existing: SavedImport,
        link_added: bool,
    },
}

/// Add a document after [`preflight_import`]. It trusts that the contents of the files are stored.
pub async fn add_document(
    pools: &DbPools,
    keys: &Keys,
    caller: &Caller,
    (space, prefix): (&SpaceName, &RecordPrefix),
    import: &ImportToSave<'_>,
    link: Option<&ImportLink>,
) -> Result<AddedImport, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let added = add_document_in_tx(&mut tx, keys, (space, prefix), import, link).await?;
    tx.commit().await?;
    Ok(added)
}

async fn add_document_in_tx(
    tx: &mut UserTx,
    keys: &Keys,
    (space, prefix): (&SpaceName, &RecordPrefix),
    import: &ImportToSave<'_>,
    link: Option<&ImportLink>,
) -> Result<AddedImport, ServiceError> {
    import.add_file_contents(tx).await?;
    // Look again in all spaces, because another import may have been faster.
    if let Some(existing) = find_import(tx, import.external_key).await? {
        return use_existing(tx, existing, import, link).await;
    }
    let Some(id) = add_import(tx, &import.document(space, prefix)).await? else {
        // Another import or the sync was faster. Use its document.
        return match find_import(tx, import.external_key).await? {
            Some(existing) if !existing.archived => use_existing(tx, existing, import, link).await,
            _ => Err(imported_twice(import.label)),
        };
    };
    let saved = UpdatedImport {
        space: space.clone(),
        sensitive: false,
    };
    save_files_and_link(tx, keys, id, saved, import, link)
        .await
        .map(AddedImport::Created)
}

/// Add the new messages of a conversation after [`preflight_import`], for which `space` was the destination. It trusts
/// that the contents of the files are stored.
pub async fn update_conversation(
    pools: &DbPools,
    keys: &Keys,
    caller: &Caller,
    (id, revision): (RecordUuid, i32),
    space: &SpaceName,
    import: &ImportToSave<'_>,
    link: Option<&ImportLink>,
) -> Result<ImportedDocument, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    import.add_file_contents(&mut tx).await?;
    let update = ImportUpdate {
        id,
        revision,
        title: import.title,
        body: import.body,
        tags: import.tags,
        starts_on: import.starts_on,
    };
    let (old_title, saved) = update_import(&mut tx, &update, keys)
        .await?
        .ok_or_else(|| {
            ServiceError::Conflict(
                "Email thread was archived or modified concurrently; refresh and retry."
                    .to_string(),
            )
        })?;
    // Somebody can share it while its files are fetched. The update holds the lock that sharing needs, so nobody can now.
    refuse_readers_outside(&mut tx, id, (&old_title, &saved.space), space).await?;
    let updated = save_files_and_link(&mut tx, keys, id, saved, import, link).await?;
    tx.commit().await?;
    Ok(updated)
}

/// Link a document that was imported before. Whether this changed anything.
pub async fn link_document(
    Database { pools, .. }: &Database,
    caller: &Caller,
    document: RecordUuid,
    link: &ImportLink,
) -> Result<bool, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let link_added = link.save(&mut tx, document).await?;
    tx.commit().await?;
    Ok(link_added)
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
    import: &ImportToSave<'_>,
    link: Option<&ImportLink>,
) -> Result<AddedImport, ServiceError> {
    if import.is_conversation && !existing.archived {
        return Err(imported_twice(import.label));
    }
    let link_added = match link.filter(|_| !existing.archived) {
        Some(link) => {
            check_edit(&existing, import.label)?;
            link.save(tx, existing.id).await?
        }
        None => false,
    };
    Ok(AddedImport::Found {
        existing,
        link_added,
    })
}

async fn save_files_and_link(
    tx: &mut UserTx,
    keys: &Keys,
    id: RecordUuid,
    UpdatedImport { space, sensitive }: UpdatedImport,
    import: &ImportToSave<'_>,
    link: Option<&ImportLink>,
) -> Result<ImportedDocument, ServiceError> {
    let file_ids = import.attach_files(tx, id, sensitive, keys).await?;
    let link_added = match link {
        Some(link) => link.save(tx, id).await?,
        None => false,
    };
    Ok(ImportedDocument {
        id,
        space,
        file_ids,
        link_added,
    })
}

/// Whether the sync may add files for the person in this space. `None` if the person has the item already, so that the
/// sync stores no files for it.
pub async fn may_sync_files(
    Database { pools, .. }: &Database,
    caller: &Caller,
    space: &SpaceName,
    saved_keys: &[String],
) -> Result<Option<bool>, ServiceError> {
    let mut tx = pools.begin_read_tx(caller).await?;
    let may_add = if is_known(&mut tx, saved_keys).await? {
        None
    } else {
        Some(may_add_files(&mut tx, space).await?)
    };
    tx.commit().await?;
    Ok(may_add)
}

/// Where a sync is when it saves an item.
pub struct SyncStep<'a> {
    pub account: AccountRevision,
    pub part: &'a SyncPart,
    /// The place that is saved now, before this item. If another one is saved, somebody else came further.
    pub place: Option<&'a Value>,
}

#[derive(Debug)]
pub enum SyncedItem {
    Added {
        files: usize,
    },
    /// The person has it already, so no document was saved.
    Known,
    /// Somebody changed or claimed the connected account since the sync read it, or its saved place is not the one of
    /// this step. So nothing was saved.
    AccountChanged,
}

/// Save a new item in the space of the person. It trusts that the contents of the files are stored.
pub async fn add_synced_item(
    pools: &DbPools,
    keys: &Keys,
    caller: &Caller,
    step: &SyncStep<'_>,
    space: &SpaceName,
    saved_keys: &[String],
    import: &ImportToSave<'_>,
) -> Result<SyncedItem, ServiceError> {
    let mut tx = pools.begin_write_tx(caller).await?;
    let current: bool =
        sqlx::query_scalar("SELECT context.lock_sync_connected_account($1,$2,$3,$4)")
            .bind(step.account.id.as_uuid())
            .bind(step.account.updated_at.to_sqlx())
            .bind(step.part.as_str())
            .bind(step.place)
            .fetch_one(&mut *tx)
            .await
            .map_err(from_sqlx)?;
    if !current {
        return Ok(SyncedItem::AccountChanged);
    }
    // Ask again, because an import on demand may have been faster.
    let added = if is_known(&mut tx, saved_keys).await? {
        None
    } else {
        import.add_file_contents(&mut tx).await?;
        add_import(&mut tx, &import.document(space, &RecordPrefix::default())).await?
    };
    let synced = match added {
        Some(id) => SyncedItem::Added {
            files: import.attach_files(&mut tx, id, false, keys).await?.len(),
        },
        None => SyncedItem::Known,
    };
    tx.commit().await?;
    Ok(synced)
}

/// Whether the person has this mail already, also archived, in another space or in the trash. A mail of a sensitive
/// conversation counts too, so that no ordinary copy appears without the person.
async fn is_known(tx: &mut UserTx, saved_keys: &[String]) -> Result<bool, ServiceError> {
    sqlx::query_scalar("SELECT context.mail_is_known($1)")
        .bind(saved_keys)
        .fetch_one(&mut **tx)
        .await
        .map_err(from_sqlx)
}

impl ImportToSave<'_> {
    /// Record the contents of the files. This comes before the document, as in an upload. Otherwise the two can wait for
    /// each other, because a saved document holds the counters of the quota.
    async fn add_file_contents(&self, tx: &mut UserTx) -> Result<(), ServiceError> {
        // Two imports with the same files must lock them in the same order.
        let mut contents: Vec<_> = self.files.iter().filter_map(|file| file.contents).collect();
        contents.sort_by(|a, b| a.sha256_hex.as_str().cmp(b.sha256_hex.as_str()));
        for contents in contents {
            add_blob(tx, contents).await?;
        }
        Ok(())
    }

    fn document<'a>(&'a self, space: &'a SpaceName, prefix: &'a RecordPrefix) -> NewImport<'a> {
        NewImport {
            space,
            prefix,
            title: self.title,
            body: self.body,
            tags: self.tags,
            starts_on: self.starts_on,
            external_key: self.external_key,
        }
    }

    /// Attach the files whose contents [`Self::add_file_contents`] has recorded, and remember where all came from.
    async fn attach_files(
        &self,
        tx: &mut UserTx,
        document: RecordUuid,
        sensitive: bool,
        keys: &Keys,
    ) -> Result<Vec<RecordUuid>, ServiceError> {
        let mut file_ids = Vec::with_capacity(self.files.len());
        for file in &self.files {
            let file = ImportedFile {
                filename: file.filename,
                mime_type: file.mime_type,
                description: file.description,
                checksum: file.contents.map(|contents| &contents.sha256_hex),
                external_uri: self.external_uri,
                text: file.text,
            };
            file_ids.extend(attach_import(tx, document, sensitive, &file, keys).await?);
        }
        let files: Vec<_> = self
            .files
            .iter()
            .flat_map(|file| {
                let contents = file.contents.map(|contents| &contents.sha256_hex);
                let messages = file.messages.iter();
                let messages = messages.filter_map(|place| self.messages.get(*place));
                messages.map(move |message| (contents, message.key))
            })
            .collect();
        remember_import(tx, document, sensitive, &self.messages, &files, keys).await?;
        Ok(file_ids)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use anyhow::Context as _;
    use myctx_test_database::isolated;
    use myctx_types::{EffectiveScopes, Sha256Hex, UserId};
    use sqlx::types::Uuid;

    use super::*;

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
            let sha256 = "a".repeat(64);
            let scan = BlobPutResult {
                blob_ref: format!("blob:sha256/{sha256}").parse()?,
                sha256_hex: Sha256Hex::try_new(sha256)?,
                size_bytes: 4,
                stored_size_bytes: None,
            };
            let key = ExternalKey::try_new(format!("email:{}:{}", connected_account.simple(), "0".repeat(24)))?;
            let (space, prefix) = (SpaceName::try_new("dad")?, RecordPrefix::default());
            let body: RecordText = "Paid".parse()?;
            let mail = |is_conversation| ImportToSave {
                title: "Invoice",
                body: &body,
                tags: &[],
                starts_on: None,
                external_key: &key,
                external_uri: None,
                label: "email",
                messages: vec![ImportedMessage {
                    key: &key,
                    sender: Some("Lee <lee@example.com>"),
                    sent_at: None,
                }],
                is_conversation,
                files: vec![FileToSave {
                    filename: "scan.pdf",
                    mime_type: "application/pdf",
                    description: "Email attachment",
                    messages: &[0],
                    text: "",
                    contents: Some(&scan),
                }],
            };

            let timeout = Duration::from_secs(30);
            let pools = DbPools::from_pools(db.admin.clone(), db.admin.clone(), timeout, timeout);
            let person = |user: Uuid| -> anyhow::Result<Caller> {
                let scopes = EffectiveScopes::console_full().for_background();
                #[expect(clippy::disallowed_methods, reason = "a caller of the test")]
                let caller = Caller::new(UserId::from_non_nil(user)?, scopes, "test");
                Ok(caller)
            };
            let (mom, dad) = (person(mom)?, person(dad)?);
            let keys = Keys::default();
            let import = async |is_conversation| {
                add_document(&pools, &keys, &dad, (&space, &prefix), &mail(is_conversation), None).await
            };
            let mut upload = pools.begin_write_tx(&mom).await?;
            add_blob(&mut upload, &scan).await?;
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
                            .bind(scan.sha256_hex.as_str())
                            .execute(&mut *upload)
                            .await?;
                        upload.commit().await?;
                        anyhow::Ok(())
                    },
                    import(false)
                )
            })
            .await
            .context("the import never waited for the upload")?;
            uploaded?;
            assert!(matches!(imported?, AddedImport::Created(document) if document.file_ids.len() == 1));

            // Nobody compared the messages of a conversation with a document that is new since the first look.
            let again = import(false).await?;
            assert!(matches!(again, AddedImport::Found { existing, .. } if !existing.archived));
            let replies = import(true).await;
            assert!(matches!(replies, Err(ServiceError::Conflict(text)) if text == "Another import just saved this email. Try again."));
            Ok(())
        })
        .await
    }
}
