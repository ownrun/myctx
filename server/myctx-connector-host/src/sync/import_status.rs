//! Say of listed items whether the person has saved or dismissed them.

use std::collections::{HashMap, HashSet};

use myctx_connector_api::{Conversation, ListedItem};
use myctx_database::connected_accounts::triage::{
    ImportedRecord, KnownKeys, imported_records, list_known_keys,
};
use myctx_database::{AuthUser, ServiceError};
use myctx_types::{
    AuthScope, ConnectedAccountUuid, EmailImportStatus, ExternalKey, RecordUuid, SpaceName,
};

use crate::error::ConnectedAccountError;
use crate::sync::ConnectedAccountSyncEngine;
use crate::sync::cache::FeedItem;
use crate::sync::feed_types::{
    EmailFeedConnectedAccountStatus, EmailFeedCounts, EmailFeedHit, EmailThreadMember,
};
use crate::sync::item::name_item;

/// What our database says about import keys.
#[derive(Default)]
pub struct Statuses {
    pub existing: HashMap<String, ImportedRecord>,
    pub dismissed: HashSet<String>,
    /// Of items that an assistant must not see, because their records are in the trash.
    pub deleted: HashSet<String>,
}

/// What the caller has of these import keys: saved, dismissed or in the trash.
pub async fn resolve_email_statuses(
    engine: &ConnectedAccountSyncEngine,
    auth: &AuthUser,
    unique_keys: &[String],
) -> Result<Statuses, ServiceError> {
    if unique_keys.is_empty() {
        return Ok(Statuses::default());
    }

    let mut existing = if auth.caller.scopes().has(AuthScope::ContextRead) {
        imported_records(&engine.database, &auth.caller, unique_keys).await?
    } else {
        HashMap::new()
    };

    let KnownKeys {
        mut dismissed,
        mut deleted,
    } = list_known_keys(&engine.pools, &auth.caller, unique_keys).await?;
    if auth.caller.scopes().is_console_full() {
        // Only an assistant must not see them at all.
        dismissed.extend(std::mem::take(&mut deleted));
    }
    // The document of a deleted scan can still be in use.
    existing.retain(|key, _| !deleted.contains(key));
    Ok(Statuses {
        existing,
        dismissed,
        deleted,
    })
}

/// The import keys of all rows and their messages, each once.
pub(super) fn lookup_keys<'a>(items: impl IntoIterator<Item = &'a ListedItem>) -> Vec<String> {
    let mut seen = HashSet::new();
    items
        .into_iter()
        .flat_map(|item| {
            let conversation = item.conversation.as_ref();
            let members = conversation
                .into_iter()
                .flat_map(|conversation| &conversation.members)
                .filter_map(|member| member.key.as_ref());
            conversation
                .map(|conversation| conversation.key.as_str())
                .into_iter()
                .chain(item.key.iter().chain(members).map(ExternalKey::as_str))
        })
        .filter(|key| seen.insert(*key))
        .map(str::to_owned)
        .collect()
}

/// Classify email import status with strict precedence:
/// `context.records` active -> `Imported` > archived -> `Archived` > `ingest.email_triage` -> `Dismissed` > `New`.
pub fn classify_email_status(
    ext_key: Option<&str>,
    existing_map: &HashMap<String, ImportedRecord>,
    dismissed_set: &HashSet<String>,
) -> (EmailImportStatus, Option<RecordUuid>, Option<SpaceName>) {
    let Some(key) = ext_key else {
        return (EmailImportStatus::New, None, None);
    };
    if let Some(info) = existing_map.get(key) {
        if info.archived {
            return (
                EmailImportStatus::Archived,
                Some(info.id),
                Some(info.space.clone()),
            );
        }
        return (
            EmailImportStatus::Imported,
            Some(info.id),
            Some(info.space.clone()),
        );
    }
    if dismissed_set.contains(key) {
        return (EmailImportStatus::Dismissed, None, None);
    }
    (EmailImportStatus::New, None, None)
}

struct AnnotatedThread {
    import_status: EmailImportStatus,
    existing_document_id: Option<RecordUuid>,
    existing_space: Option<SpaceName>,
    members: Vec<EmailThreadMember>,
}

/// Annotate every member of a thread and compute thread-aware aggregate `import_status`:
/// - `New` if any member is `New` (new replies bubble back to `New`!),
/// - else `Imported` if any member is `Imported` (or the thread's `thread_id` exists active in `context.records`),
/// - else `Dismissed` if all members are `Dismissed`,
/// - else `Archived`.
fn annotate_thread_members(
    connected_account_id: ConnectedAccountUuid,
    conversation: &Conversation,
    existing_map: &HashMap<String, ImportedRecord>,
    dismissed_set: &HashSet<String>,
) -> Result<AnnotatedThread, ConnectedAccountError> {
    let thread_info = existing_map.get(&conversation.key);
    let mut annotated_members = Vec::with_capacity(conversation.members.len());

    conversation.members.iter().try_for_each(|m| {
        let (import_status, existing_document_id, existing_space) = classify_email_status(
            m.key.as_ref().map(ExternalKey::as_str),
            existing_map,
            dismissed_set,
        );
        annotated_members.push(EmailThreadMember {
            item: name_item(connected_account_id, &m.item)?,
            from: m.from.clone(),
            subject: m.title.clone(),
            date: m.date,
            has_attachments: m.has_files,
            external_key: m.key.clone(),
            import_status,
            existing_document_id,
            existing_space,
            matched: m.matched,
        });
        Ok::<_, ConnectedAccountError>(())
    })?;

    let any_new = annotated_members
        .iter()
        .any(|m| m.import_status == EmailImportStatus::New);
    let any_imported = annotated_members
        .iter()
        .any(|m| m.import_status == EmailImportStatus::Imported);
    let all_dismissed = !annotated_members.is_empty()
        && annotated_members
            .iter()
            .all(|m| m.import_status == EmailImportStatus::Dismissed);

    let (import_status, existing_document_id, existing_space) = if any_new {
        (EmailImportStatus::New, None, None)
    } else if any_imported || thread_info.is_some_and(|t| !t.archived) {
        let (id, space) = if let Some(t) = thread_info.filter(|t| !t.archived) {
            (Some(t.id), Some(t.space.clone()))
        } else {
            annotated_members
                .iter()
                .rev()
                .find(|m| m.import_status == EmailImportStatus::Imported)
                .map(|m| (m.existing_document_id, m.existing_space.clone()))
                .unwrap_or((None, None))
        };
        (EmailImportStatus::Imported, id, space)
    } else if all_dismissed {
        (EmailImportStatus::Dismissed, None, None)
    } else {
        let (id, space) = if let Some(t) = thread_info {
            (Some(t.id), Some(t.space.clone()))
        } else {
            annotated_members
                .iter()
                .rev()
                .find(|m| m.import_status == EmailImportStatus::Archived)
                .map(|m| (m.existing_document_id, m.existing_space.clone()))
                .unwrap_or((None, None))
        };
        (EmailImportStatus::Archived, id, space)
    };

    Ok(AnnotatedThread {
        import_status,
        existing_document_id,
        existing_space,
        members: annotated_members,
    })
}

/// Say of one row whether it is saved, in the fields that the web API and the tools have.
fn annotate_item(
    row: FeedItem,
    existing_map: &HashMap<String, ImportedRecord>,
    dismissed_set: &HashSet<String>,
) -> Result<EmailFeedHit, ConnectedAccountError> {
    let FeedItem {
        connected_account_id,
        connected_account_name,
        kind,
        item,
    } = row;
    let annotated = match &item.conversation {
        Some(conversation) => annotate_thread_members(
            connected_account_id,
            conversation,
            existing_map,
            dismissed_set,
        )?,
        None => {
            let (import_status, existing_document_id, existing_space) = classify_email_status(
                item.key.as_ref().map(ExternalKey::as_str),
                existing_map,
                dismissed_set,
            );
            AnnotatedThread {
                import_status,
                existing_document_id,
                existing_space,
                members: Vec::new(),
            }
        }
    };
    let (thread_id, thread_participants) = item
        .conversation
        .map(|conversation| (conversation.key, conversation.participants))
        .unzip();
    Ok(EmailFeedHit {
        connected_account_id,
        connected_account_name,
        kind,
        item: name_item(connected_account_id, &item.item)?,
        from: item.from,
        to: item.to,
        subject: item.title,
        date: item.date,
        message_id: item.message_id,
        size_bytes: item.size_bytes,
        unseen: item.unseen,
        has_attachments: item.has_files,
        external_key: item.key,
        import_status: annotated.import_status,
        existing_document_id: annotated.existing_document_id,
        existing_space: annotated.existing_space,
        document: item.document,
        thread_id,
        thread_count: annotated.members.len().max(1),
        thread_participants: thread_participants.unwrap_or_default(),
        thread_messages: annotated.members,
    })
}

/// Annotate merged raw feed hits against live Postgres status maps and compute per-connected-account
/// `hit_count` and `new_count` alongside overall `EmailFeedCounts`.
pub fn annotate_feed_payload(
    mut connected_accounts: Vec<EmailFeedConnectedAccountStatus>,
    hits: Vec<FeedItem>,
    existing_map: &HashMap<String, ImportedRecord>,
    dismissed_set: &HashSet<String>,
) -> Result<
    (
        Vec<EmailFeedConnectedAccountStatus>,
        EmailFeedCounts,
        Vec<EmailFeedHit>,
    ),
    ConnectedAccountError,
> {
    let mut counts = EmailFeedCounts::default();
    let mut hit_count_by_connected_account: HashMap<ConnectedAccountUuid, usize> = HashMap::new();
    let mut new_count_by_connected_account: HashMap<ConnectedAccountUuid, usize> = HashMap::new();
    let mut messages = Vec::with_capacity(hits.len());

    hits.into_iter().try_for_each(|raw| {
        let hit = annotate_item(raw, existing_map, dismissed_set)?;
        *hit_count_by_connected_account
            .entry(hit.connected_account_id)
            .or_insert(0) += 1;
        match hit.import_status {
            EmailImportStatus::New => {
                counts.new += 1;
                *new_count_by_connected_account
                    .entry(hit.connected_account_id)
                    .or_insert(0) += 1;
            }
            EmailImportStatus::Imported => counts.imported += 1,
            EmailImportStatus::Dismissed => counts.dismissed += 1,
            EmailImportStatus::Archived => counts.archived += 1,
        }
        counts.total += 1;
        messages.push(hit);
        Ok::<_, ConnectedAccountError>(())
    })?;

    connected_accounts.iter_mut().for_each(|src_status| {
        if src_status.ok {
            src_status.hit_count = hit_count_by_connected_account
                .get(&src_status.connected_account_id)
                .copied()
                .unwrap_or(0);
            src_status.new_count = new_count_by_connected_account
                .get(&src_status.connected_account_id)
                .copied()
                .unwrap_or(0);
        } else {
            src_status.hit_count = 0;
            src_status.new_count = 0;
        }
    });

    Ok((connected_accounts, counts, messages))
}

#[cfg(test)]
mod tests;
