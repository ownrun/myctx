use std::cmp::{Ordering, Reverse};
use std::collections::{HashMap, HashSet};
use std::time::Instant;

use jiff::civil::Date;
use myctx_caller::{AuthUser, ErrorCode, ServiceError};
use myctx_db::{RowEntityUuid as _, RowValidated as _, from_sqlx};
use myctx_plugin_api::{Conversation, ListedItem, Page, Query};
use myctx_types::{
    AuthScope, ExternalKey, ImapFolder, PluginItem, PluginKind, PluginUuid, RecordUuid, SpaceName,
    SyncPart, UserId,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use sqlx::Row;

use super::PluginSyncEngine;
use super::cache::{CachedFeedPayload, ExistingDocumentInfo, FeedCacheKey, FeedItem, Place};
use super::import::{parse_thread_message_keys_from_header, require_original_in_tx};
use super::item::{from_text, name_item, open_item, to_text};
use super::types::{
    EmailFeedCounts, EmailFeedHit, EmailFeedOutcome, EmailFeedPluginStatus, EmailFeedRequest,
    EmailImportStatus, EmailThreadMember, PreviewOutcome,
};
use crate::error::service_error;
use crate::store::{
    KnownKeys, PluginRecord, get_user_plugin, list_known_keys, list_user_plugins,
    refuse_deleted_in_tx,
};

const MAX_FEED_CONCURRENT_PLUGINS: usize = 4;
const DEFAULT_FEED_LIMIT: usize = 30;
const MAX_FEED_LIMIT: usize = 100;
const MAX_FEED_PER_PLUGIN_LIMIT: usize = 50;
/// A person has at most 100 plugins, and the place in each is shorter than 150 characters.
const MAX_CURSOR_CHARS: usize = 16 * 1024;

struct FeedFilterParams {
    limit: usize,
    folder: Option<ImapFolder>,
    query: Option<String>,
    from: Option<String>,
    since: Option<Date>,
    before: Option<Date>,
    refresh: bool,
    cursor: Option<FeedCursor>,
    /// Stands for everything that must stay the same on the next page.
    inputs: u64,
}

/// Where a page ended. It comes back from outside, so its places can be anything.
#[derive(Serialize, Deserialize)]
struct FeedCursor {
    inputs: u64,
    places: Vec<Place>,
}

impl FeedFilterParams {
    fn from_request(req: &EmailFeedRequest) -> Result<Self, ServiceError> {
        let invalid = |text: &str| ServiceError::tool(ErrorCode::InvalidInput, text);
        let limit = if req.limit == 0 {
            DEFAULT_FEED_LIMIT
        } else {
            req.limit.clamp(1, MAX_FEED_LIMIT)
        };
        let folder = req.folder.clone();
        let query = trim_non_empty(req.query.as_deref());
        let from = trim_non_empty(req.from.as_deref());
        if let (Some(s), Some(b)) = (req.since, req.before)
            && s >= b
        {
            return Err(invalid("`since` must be earlier than `before`."));
        }
        let inputs = serde_json::to_vec(&(
            req.plugin_id,
            req.kind,
            &folder,
            &query,
            &from,
            req.since,
            req.before,
            req.status.map(EmailImportStatus::as_str),
            limit,
        ))
        .map_err(|err| ServiceError::Internal(err.into()))?;
        let inputs = Sha256::digest(inputs)
            .iter()
            .take(8)
            .fold(0, |sum, byte| (sum << 8) | u64::from(*byte));
        let cursor = req
            .cursor
            .as_deref()
            .map(|text| {
                (text.len() <= MAX_CURSOR_CHARS)
                    .then(|| from_text(text))
                    .flatten()
                    .filter(|cursor: &FeedCursor| cursor.inputs == inputs)
                    .ok_or_else(|| {
                        invalid("`cursor` works only with the same inputs as the page before.")
                    })
            })
            .transpose()?;
        Ok(Self {
            limit,
            folder,
            query,
            from,
            since: req.since,
            before: req.before,
            refresh: req.refresh,
            cursor,
            inputs,
        })
    }

    /// Which plugins a page shows, where it starts in each, and which ones wait for a later page.
    fn places(
        &self,
        plugins: Vec<PluginRecord>,
    ) -> (Vec<(PluginRecord, Option<Value>)>, Vec<Place>) {
        let mut places: Vec<(PluginRecord, Option<Value>)> = match &self.cursor {
            None => plugins.into_iter().map(|plugin| (plugin, None)).collect(),
            Some(cursor) => {
                let mut plugins: HashMap<PluginUuid, PluginRecord> = plugins
                    .into_iter()
                    .map(|plugin| (plugin.id, plugin))
                    .collect();
                cursor
                    .places
                    .iter()
                    .filter_map(|(id, place)| Some((plugins.remove(id)?, place.clone())))
                    .collect()
            }
        };
        let waiting = places.split_off(places.len().min(self.limit));
        let waiting = waiting
            .into_iter()
            .map(|(plugin, place)| (plugin.id, place));
        (places, waiting.collect())
    }

    fn cache_key(
        &self,
        owner_user_id: UserId,
        req: &EmailFeedRequest,
        plugins: &[PluginRecord],
    ) -> FeedCacheKey {
        let revisions = plugins.iter().map(|src| (src.id, src.updated_at)).collect();
        FeedCacheKey {
            revisions,
            owner_user_id,
            plugin_id: req.plugin_id,
            kind: req.kind,
            folder: self.folder.clone(),
            query: self.query.clone(),
            from: self.from.clone(),
            since: self.since,
            before: self.before,
            cursor: req.cursor.clone(),
            limit: self.limit,
        }
    }
}

enum FeedPluginSelection {
    EarlyReturn(EmailFeedOutcome),
    Plugins(Vec<PluginRecord>),
}

/// The list of the messages of a conversation is near the start of its text. A list has many rows, so it reads no more.
const START_CHARS: i32 = 4096;

/// What our database says about import keys.
#[derive(Default)]
pub struct Statuses {
    pub existing: HashMap<String, ExistingDocumentInfo>,
    pub dismissed: HashSet<String>,
    /// Of items that an assistant must not see, because their records are in the trash.
    pub deleted: HashSet<String>,
}

/// Batch-lookup caller-visible `context.records` (1 transaction) and per-user
/// `ingest.email_triage` (1 indexed query) for status annotation. `conversation_keys` are the ones of `unique_keys`
/// that stand for a conversation. Their records list the messages that they have.
pub async fn resolve_email_statuses(
    engine: &PluginSyncEngine,
    auth: &AuthUser,
    unique_keys: &[String],
    conversation_keys: &[String],
) -> Result<Statuses, ServiceError> {
    if unique_keys.is_empty() {
        return Ok(Statuses::default());
    }

    let mut existing = if auth.caller.scopes().has(AuthScope::ContextRead) {
        let keys_for_tx = unique_keys.to_vec();
        let conversation_keys = conversation_keys.to_vec();
        let keys = engine.pools.keys().clone();
        engine.pools
            .with_read_tx(&auth.caller, move |tx| {
                Box::pin(async move {
                    // Not scoped by space on purpose: only the plugin owner can set these keys
                    // (context.trg_records_plugin_key_guard).
                    let rows = sqlx::query(
                        "SELECT
                           r.id,
                           r.space,
                           r.external_key,
                           (r.archived_at IS NOT NULL) AS archived,
                           CASE WHEN r.external_key = ANY($2) THEN left(t.body, $3) END AS body,
                           CASE WHEN r.external_key = ANY($2) THEN t.sealed END AS sealed
                         FROM context.records r LEFT JOIN context.record_texts t ON t.record_id = r.id
                         WHERE r.external_key = ANY($1)
                         ORDER BY r.archived_at NULLS FIRST, r.updated_at DESC",
                    )
                    .bind(&keys_for_tx)
                    .bind(&conversation_keys)
                    .bind(START_CHARS)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(from_sqlx)?;

                    let mut map: HashMap<String, ExistingDocumentInfo> = HashMap::new();
                    rows.into_iter().try_for_each(|row| -> Result<(), ServiceError> {
                        let ek: String = row.get("external_key");
                        if let std::collections::hash_map::Entry::Vacant(e) = map.entry(ek) {
                            let thread_header = keys.text(row.entity_uuid("id")?, &row)?;
                            let covered_keys = thread_header
                                .as_deref()
                                .map(|text| {
                                    let cut = text.chars().count() >= START_CHARS as usize;
                                    parse_thread_message_keys_from_header(text, cut)
                                });
                            e.insert(ExistingDocumentInfo {
                                id: row.entity_uuid("id")?,
                                space: row.validated("space")?,
                                archived: row.get::<bool, _>("archived"),
                                covered_keys,
                            });
                        }
                        Ok(())
                    })?;
                    Ok(map)
                })
            })
            .await?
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

impl PluginSyncEngine {
    /// One page of the items of all plugins, or of some.
    ///
    /// - Caches **raw headers/summaries only** in a bounded, tenant-isolated 45s TTL cache
    ///   (skipped on partial plugin failure; bypassed when `req.refresh == true`).
    /// - Always runs fresh batch annotation from Postgres (`context.records` + `ingest.email_triage`)
    ///   on every call (cache hit or miss) so imports, archives, and dismiss/undismiss
    ///   are reflected with zero staleness.
    /// - Performs ZERO database writes.
    pub async fn fetch_plugins_feed(
        &self,
        auth: &AuthUser,
        req: &EmailFeedRequest,
    ) -> Result<EmailFeedOutcome, ServiceError> {
        let filters = FeedFilterParams::from_request(req)?;
        let selected_plugins = match self.resolve_feed_plugins(auth, req, &filters).await? {
            FeedPluginSelection::EarlyReturn(outcome) => return Ok(outcome),
            FeedPluginSelection::Plugins(plugins) => plugins,
        };

        let cache_key = filters.cache_key(auth.caller.user_id(), req, &selected_plugins);
        let cached_payload = if !filters.refresh {
            let mut cache = self.feed_cache.lock().unwrap_or_else(|e| e.into_inner());
            cache.get(&cache_key, Instant::now())
        } else {
            None
        };

        let (payload, was_cached) = if let Some(hit_payload) = cached_payload {
            (hit_payload, true)
        } else {
            let (fresh_payload, all_plugins_ok) = self
                .fetch_uncached_feed_payload(auth, selected_plugins, &filters)
                .await;
            // Never cache responses where any plugin failed so transient blips recover on retry.
            if all_plugins_ok {
                let mut cache = self.feed_cache.lock().unwrap_or_else(|e| e.into_inner());
                cache.insert(cache_key, fresh_payload.clone(), Instant::now());
            }
            (fresh_payload, false)
        };

        // ALWAYS annotate fresh status from Postgres (1 transaction + 1 `ingest.email_triage`)
        let (unique_keys, conversation_keys) =
            lookup_keys(payload.hits.iter().map(|hit| &hit.item));
        let statuses = resolve_email_statuses(self, auth, &unique_keys, &conversation_keys).await?;
        let mut hits = payload.hits;
        // One deleted mail hides its whole conversation.
        hits.retain(|hit| {
            lookup_keys([&hit.item])
                .0
                .iter()
                .all(|key| !statuses.deleted.contains(key))
        });
        let (plugins, counts, mut messages) = annotate_feed_payload(
            payload.plugins,
            hits,
            &statuses.existing,
            &statuses.dismissed,
        )?;
        messages.retain(|hit| req.status.is_none_or(|status| hit.import_status == status));
        let next_cursor = if payload.next.is_empty() {
            None
        } else {
            Some(to_text(&FeedCursor {
                inputs: filters.inputs,
                places: payload.next,
            })?)
        };

        Ok(EmailFeedOutcome {
            cached: was_cached,
            plugins,
            counts,
            messages,
            next_cursor,
        })
    }

    async fn resolve_feed_plugins(
        &self,
        auth: &AuthUser,
        req: &EmailFeedRequest,
        filters: &FeedFilterParams,
    ) -> Result<FeedPluginSelection, ServiceError> {
        let mail_only = filters.folder.is_some()
            || filters.from.is_some()
            || filters.since.is_some()
            || filters.before.is_some();
        let check_kind = |kind| {
            if mail_only && kind != PluginKind::Imap {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "`folder`, `from`, `since`, and `before` are only valid for mailboxes.",
                ));
            }
            Ok(())
        };
        req.kind.map_or(Ok(()), check_kind)?;
        // Verify ownership BEFORE checking cache when `plugin_id` is provided (uniform 404).
        let selected_plugins: Vec<PluginRecord> = if let Some(plugin_id) = req.plugin_id {
            let Some(src) = get_user_plugin(&self.connections, &auth.caller, plugin_id).await?
            else {
                return Err(ServiceError::tool(ErrorCode::NotFound, "Plugin not found."));
            };
            check_kind(src.kind)?;
            if req.kind.is_some_and(|k| k != src.kind) {
                Vec::new()
            } else if !src.enabled {
                let folder = listed_folder(filters.folder.as_ref(), &src.settings.parts);
                return Ok(FeedPluginSelection::EarlyReturn(EmailFeedOutcome::empty(
                    vec![EmailFeedPluginStatus::err(
                        src.id,
                        src.name,
                        src.kind,
                        folder,
                        "Plugin is paused; enable it in Settings to browse live items.",
                    )],
                )));
            } else {
                vec![src]
            }
        } else {
            list_user_plugins(&self.connections, &auth.caller)
                .await?
                .into_iter()
                .filter(|s| s.enabled && req.kind.is_none_or(|k| s.kind == k))
                .filter(|s| !mail_only || s.kind == PluginKind::Imap)
                .collect()
        };

        if selected_plugins.is_empty() {
            return Ok(FeedPluginSelection::EarlyReturn(EmailFeedOutcome::empty(
                Vec::new(),
            )));
        }
        Ok(FeedPluginSelection::Plugins(selected_plugins))
    }

    async fn fetch_uncached_feed_payload(
        &self,
        auth: &AuthUser,
        selected_plugins: Vec<PluginRecord>,
        filters: &FeedFilterParams,
    ) -> (CachedFeedPayload, bool) {
        use futures_util::StreamExt as _;

        let (places, mut next) = filters.places(selected_plugins);
        // Every item that a plugin lists is on the page, or the next page would miss it. So each gets a part of the
        // page, and a quiet mailbox is not hidden behind a busy one.
        let per_plugin_limit =
            (filters.limit / places.len().max(1)).clamp(1, MAX_FEED_PER_PLUGIN_LIMIT);
        let per_plugin_results: Vec<(Place, _)> = futures_util::stream::iter(places)
            .map(|(src, after)| async move {
                let asked = (src.id, after.clone());
                let found = self
                    .fetch_plugin_feed_items(auth, src, after, filters, per_plugin_limit)
                    .await;
                (asked, found)
            })
            .buffered(MAX_FEED_CONCURRENT_PLUGINS)
            .collect()
            .await;

        let mut plugins = Vec::with_capacity(per_plugin_results.len());
        let mut hits = Vec::new();
        let mut failed = Vec::new();
        per_plugin_results
            .into_iter()
            .for_each(|(asked, (status, items, place))| {
                next.extend(place.map(|place| (status.plugin_id, Some(place))));
                if !status.ok {
                    failed.push(asked);
                }
                plugins.push(status);
                hits.extend(items);
            });
        let all_plugins_ok = failed.is_empty();
        // Try the failed ones again with the next page. Without another page, or if nothing worked, that would never end.
        if !next.is_empty() && failed.len() < plugins.len() {
            next.extend(failed);
        }
        hits.sort_by(cmp_feed_items);
        (
            CachedFeedPayload {
                plugins,
                hits,
                next,
            },
            all_plugins_ok,
        )
    }

    /// The last value is where the next page starts, if there is one.
    async fn fetch_plugin_feed_items(
        &self,
        auth: &AuthUser,
        src: PluginRecord,
        after: Option<Value>,
        filters: &FeedFilterParams,
        per_plugin_limit: usize,
    ) -> (EmailFeedPluginStatus, Vec<FeedItem>, Option<Value>) {
        let folder = listed_folder(filters.folder.as_ref(), &src.settings.parts);
        let query = Query {
            folder: folder.clone(),
            text: filters.query.clone(),
            from: filters.from.clone(),
            since: filters.since,
            before: filters.before,
            after,
            limit: per_plugin_limit,
        };
        match self.list_items(&src, &query).await {
            Ok(page) => {
                let status = EmailFeedPluginStatus::ok(
                    src.id,
                    src.name.clone(),
                    src.kind,
                    page.folder,
                    page.items.len(),
                );
                let items = page
                    .items
                    .into_iter()
                    .map(|item| FeedItem {
                        plugin_id: src.id,
                        plugin_name: src.name.clone(),
                        kind: src.kind,
                        item,
                    })
                    .collect();
                (status, items, page.next)
            }
            Err(ListFailure { error, short }) => {
                tracing::warn!(
                    plugin_id = %src.id,
                    kind = src.kind.as_str(),
                    owner_role = %auth.db_role,
                    %error,
                    "feed plugin fetch failed"
                );
                let status = EmailFeedPluginStatus::err(src.id, src.name, src.kind, folder, short);
                (status, Vec::new(), None)
            }
        }
    }

    async fn list_items(&self, src: &PluginRecord, query: &Query) -> Result<Page, ListFailure> {
        let system = self
            .connections
            .systems
            .get(src.kind)
            .map_err(|error| ListFailure {
                error,
                short: "This server does not know such a plugin.",
            })?;
        let login = src
            .open_login(self.pools.keys())
            .map_err(|error| ListFailure {
                error,
                short: system.wording().login_locked,
            })?;
        system
            .list(&self.connection(src, &login), query)
            .await
            .map_err(|err| ListFailure {
                short: system.explain(&err),
                error: service_error(err),
            })
    }

    /// Ask for an approval before an assistant sees the original of a sensitive record.
    pub(super) async fn require_original(
        &self,
        auth: &AuthUser,
        saved_keys: Vec<String>,
        conversations_of: Option<PluginUuid>,
        files: bool,
    ) -> Result<(), ServiceError> {
        let saved_keys = self
            .keys_to_ask_for(auth, saved_keys, conversations_of)
            .await?;
        let is_assistant = !auth.caller.scopes().is_console_full();
        self.pools
            .with_write_tx(&auth.caller, move |tx| {
                Box::pin(async move {
                    if is_assistant {
                        refuse_deleted_in_tx(tx, &saved_keys).await?;
                    }
                    require_original_in_tx(tx, &saved_keys, files, None).await
                })
            })
            .await
    }

    /// Show one item before anybody imports it. Writes only the log of an approved read.
    pub async fn preview_item(
        &self,
        auth: &AuthUser,
        item: &PluginItem,
        max_chars: usize,
    ) -> Result<PreviewOutcome, ServiceError> {
        let (plugin_id, item) = open_item(item)?;
        let (plugin, system, login) = self.open_plugin(auth, plugin_id).await?;
        let mut preview = system
            .preview(&self.connection(&plugin, &login), &item)
            .await
            .map_err(service_error)?;

        let conversations_of = preview.in_conversations.then_some(plugin.id);
        let saved_keys = std::mem::take(&mut preview.saved_keys);
        self.require_original(auth, saved_keys, conversations_of, preview.text_of_file)
            .await?;
        let keys = [preview.key.as_str().to_owned()];
        let statuses = resolve_email_statuses(self, auth, &keys, &[]).await?;
        let (import_status, existing_document_id, existing_space) =
            classify_email_status(Some(&keys[0]), &statuses.existing, &statuses.dismissed);

        let (text, total_chars, truncated) =
            truncate_preview_body(&preview.text, max_chars.clamp(100, 50_000));
        preview.text = text;
        Ok(PreviewOutcome {
            plugin_id: plugin.id,
            plugin_name: plugin.name,
            kind: plugin.kind,
            preview,
            total_chars,
            truncated,
            saves_files: plugin.settings.saves_files,
            import_status,
            existing_document_id,
            existing_space,
        })
    }
}

/// `error` is for the log, and `short` for the person.
struct ListFailure {
    error: ServiceError,
    short: &'static str,
}

pub fn trim_non_empty(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// The import keys of all rows and their messages, each once, and which of them stand for a conversation.
fn lookup_keys<'a>(items: impl IntoIterator<Item = &'a ListedItem>) -> (Vec<String>, Vec<String>) {
    let mut seen = HashSet::new();
    let mut keys = Vec::new();
    let mut conversation_keys = Vec::new();
    items.into_iter().for_each(|item| {
        let conversation = item.conversation.as_ref();
        conversation_keys.extend(conversation.map(|conversation| conversation.key.clone()));
        let members = conversation
            .into_iter()
            .flat_map(|conversation| &conversation.members)
            .filter_map(|member| member.key.as_ref());
        keys.extend(
            conversation
                .map(|conversation| conversation.key.as_str())
                .into_iter()
                .chain(item.key.iter().chain(members).map(ExternalKey::as_str))
                .filter(|key| seen.insert(*key))
                .map(str::to_owned),
        );
    });
    (keys, conversation_keys)
}

/// The part of a plugin that a list shows. A plugin without parts has none.
pub fn listed_folder(requested: Option<&ImapFolder>, parts: &[SyncPart]) -> Option<ImapFolder> {
    let first = parts.first()?;
    requested
        .cloned()
        .or_else(|| ImapFolder::try_new(first.as_str()).ok())
}

/// Classify email import status with strict precedence:
/// `context.records` active -> `Imported` > archived -> `Archived` > `ingest.email_triage` -> `Dismissed` > `New`.
pub fn classify_email_status(
    ext_key: Option<&str>,
    existing_map: &HashMap<String, ExistingDocumentInfo>,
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
    plugin_id: PluginUuid,
    conversation: &Conversation,
    existing_map: &HashMap<String, ExistingDocumentInfo>,
    dismissed_set: &HashSet<String>,
) -> Result<AnnotatedThread, ServiceError> {
    let thread_info = existing_map.get(&conversation.key);
    let mut annotated_members = Vec::with_capacity(conversation.members.len());

    conversation.members.iter().try_for_each(|m| {
        let (mut m_status, mut m_document_id, mut m_space) = classify_email_status(
            m.key.as_ref().map(ExternalKey::as_str),
            existing_map,
            dismissed_set,
        );

        if matches!(
            m_status,
            EmailImportStatus::New | EmailImportStatus::Dismissed
        ) && let Some(t_info) = thread_info
        {
            // Someone may have removed the list from the text. Then no message counts as saved, or a new reply
            // would never show up.
            let covered = t_info.covered_keys.as_ref().is_none_or(|keys| {
                (t_info.archived && keys.is_empty())
                    || m.key.as_ref().is_some_and(|k| keys.contains(k.as_str()))
            });
            if covered {
                m_status = if t_info.archived {
                    EmailImportStatus::Archived
                } else {
                    EmailImportStatus::Imported
                };
                m_document_id = Some(t_info.id);
                m_space = Some(t_info.space.clone());
            }
        }

        annotated_members.push(EmailThreadMember {
            item: name_item(plugin_id, &m.item)?,
            from: m.from.clone(),
            subject: m.title.clone(),
            date: m.date,
            has_attachments: m.has_files,
            external_key: m.key.clone(),
            import_status: m_status,
            existing_document_id: m_document_id,
            existing_space: m_space,
            matched: m.matched,
        });
        Ok::<_, ServiceError>(())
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

/// Newest first, and items without a date last.
fn cmp_feed_items(a: &FeedItem, b: &FeedItem) -> Ordering {
    let newest = |hit: &FeedItem| Reverse((hit.item.date, hit.item.order));
    newest(a)
        .cmp(&newest(b))
        .then_with(|| a.plugin_id.cmp(&b.plugin_id))
}

/// Say of one row whether it is saved, in the fields that the web API and the tools have.
fn annotate_item(
    row: FeedItem,
    existing_map: &HashMap<String, ExistingDocumentInfo>,
    dismissed_set: &HashSet<String>,
) -> Result<EmailFeedHit, ServiceError> {
    let FeedItem {
        plugin_id,
        plugin_name,
        kind,
        item,
    } = row;
    let annotated = match &item.conversation {
        Some(conversation) => {
            annotate_thread_members(plugin_id, conversation, existing_map, dismissed_set)?
        }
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
    let mut hit = EmailFeedHit {
        plugin_id,
        plugin_name,
        kind,
        item: name_item(plugin_id, &item.item)?,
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
        correspondent: None,
        document_type: None,
        paperless_tags: None,
        original_file_name: None,
        external_uri: None,
        archive_serial_number: None,
        thread_id,
        thread_count: annotated.members.len().max(1),
        thread_participants: thread_participants.unwrap_or_default(),
        thread_messages: annotated.members,
    };
    if let Some(document) = item.document {
        hit.correspondent = document.correspondent;
        hit.document_type = document.document_type;
        hit.paperless_tags = Some(document.tags);
        hit.original_file_name = document.original_file_name;
        hit.external_uri = Some(document.external_uri);
        hit.archive_serial_number = document.archive_serial_number;
    }
    Ok(hit)
}

/// Annotate merged raw feed hits against live Postgres status maps and compute per-plugin
/// `hit_count` and `new_count` alongside overall `EmailFeedCounts`.
pub fn annotate_feed_payload(
    mut plugins: Vec<EmailFeedPluginStatus>,
    hits: Vec<FeedItem>,
    existing_map: &HashMap<String, ExistingDocumentInfo>,
    dismissed_set: &HashSet<String>,
) -> Result<
    (
        Vec<EmailFeedPluginStatus>,
        EmailFeedCounts,
        Vec<EmailFeedHit>,
    ),
    ServiceError,
> {
    let mut counts = EmailFeedCounts::default();
    let mut hit_count_by_plugin: HashMap<PluginUuid, usize> = HashMap::new();
    let mut new_count_by_plugin: HashMap<PluginUuid, usize> = HashMap::new();
    let mut messages = Vec::with_capacity(hits.len());

    hits.into_iter().try_for_each(|raw| {
        let hit = annotate_item(raw, existing_map, dismissed_set)?;
        *hit_count_by_plugin.entry(hit.plugin_id).or_insert(0) += 1;
        match hit.import_status {
            EmailImportStatus::New => {
                counts.new += 1;
                *new_count_by_plugin.entry(hit.plugin_id).or_insert(0) += 1;
            }
            EmailImportStatus::Imported => counts.imported += 1,
            EmailImportStatus::Dismissed => counts.dismissed += 1,
            EmailImportStatus::Archived => counts.archived += 1,
        }
        counts.total += 1;
        messages.push(hit);
        Ok::<_, ServiceError>(())
    })?;

    plugins.iter_mut().for_each(|src_status| {
        if src_status.ok {
            src_status.hit_count = hit_count_by_plugin
                .get(&src_status.plugin_id)
                .copied()
                .unwrap_or(0);
            src_status.new_count = new_count_by_plugin
                .get(&src_status.plugin_id)
                .copied()
                .unwrap_or(0);
        } else {
            src_status.hit_count = 0;
            src_status.new_count = 0;
        }
    });

    Ok((plugins, counts, messages))
}

pub fn truncate_preview_body(raw: &str, max_chars: usize) -> (String, usize, bool) {
    let trimmed = raw.trim();
    let total = trimmed.chars().count();
    if total <= max_chars {
        (trimmed.to_string(), total, false)
    } else {
        let truncated: String = trimmed.chars().take(max_chars).collect();
        (truncated, total, true)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use anyhow::Result;
    use jiff::Timestamp;
    use myctx_plugin_api::Settings;
    use myctx_types::{PluginKind, PluginName, SealedValue, SyncMode};
    use serde_json::json;
    use uuid::Uuid;

    use super::*;

    fn plugin(id: u128) -> Result<PluginRecord> {
        Ok(PluginRecord {
            id: PluginUuid::from_non_nil(Uuid::from_u128(id))?,
            owner_user_id: UserId::from_non_nil(Uuid::from_u128(1))?,
            name: PluginName::try_new("Mail")?,
            kind: PluginKind::Imap,
            settings: Settings {
                saved: json!({}),
                endpoint: String::new(),
                sync_mode: SyncMode::Manual,
                sync_every: Duration::ZERO,
                parts: Vec::new(),
                saves_files: false,
                noted: serde_json::Map::new(),
            },
            login: SealedValue::try_new([&[2][..], &[0; 48]].concat())?,
            enabled: true,
            last_sync_at: None,
            last_success_at: None,
            next_sync_at: None,
            last_sync_count: 0,
            consecutive_errors: 0,
            last_error: None,
            created_at: Timestamp::UNIX_EPOCH,
            updated_at: Timestamp::UNIX_EPOCH,
        })
    }

    #[test]
    fn a_page_goes_on_where_each_plugin_ended() -> Result<()> {
        let mut request = EmailFeedRequest {
            plugin_id: None,
            kind: None,
            folder: None,
            query: None,
            from: None,
            since: None,
            before: None,
            status: None,
            cursor: None,
            limit: 2,
            refresh: false,
        };
        let numbers = |request: &EmailFeedRequest, plugins: &[u128]| -> Result<_> {
            let plugins: Result<Vec<_>> = plugins.iter().map(|id| plugin(*id)).collect();
            let filters = FeedFilterParams::from_request(request)?;
            let (shown, waiting) = filters.places(plugins?);
            let shown: Vec<_> = shown
                .into_iter()
                .map(|(plugin, place)| (plugin.id.as_uuid().as_u128(), place))
                .collect();
            let waiting: Vec<_> = waiting
                .into_iter()
                .map(|(id, place)| (id.as_uuid().as_u128(), place))
                .collect();
            Ok((filters.inputs, shown, waiting))
        };
        // More plugins than the page has rows, so the last one waits.
        let (inputs, shown, waiting) = numbers(&request, &[11, 12, 13])?;
        assert_eq!(shown, [(11, None), (12, None)]);
        assert_eq!(waiting, [(13, None)]);

        // Number 11 came to its end. Number 12 was removed meanwhile, and 14 was added.
        let place = |id| anyhow::Ok(PluginUuid::from_non_nil(Uuid::from_u128(id))?);
        let places = vec![
            (place(13)?, None),
            (place(12)?, Some(json!(5))),
            (place(15)?, Some(json!(7))),
        ];
        request.cursor = Some(to_text(&FeedCursor { inputs, places })?);
        let (_, shown, waiting) = numbers(&request, &[11, 13, 14, 15])?;
        assert_eq!(shown, [(13, None), (15, Some(json!(7)))]);
        assert_eq!(waiting, []);

        // A cursor of another search does not fit, or of pages with another size.
        [
            EmailFeedRequest {
                query: Some("lease".into()),
                ..request.clone()
            },
            EmailFeedRequest {
                limit: 3,
                ..request.clone()
            },
        ]
        .iter()
        .for_each(|other| assert!(FeedFilterParams::from_request(other).is_err()));

        // The longest one fits, and a longer one is not even read.
        let place = json!({ "uidvalidity": u32::MAX, "before_uid": u32::MAX });
        let places = |count: u128| -> Result<String> {
            let ids = (1..=count).map(|id| PluginUuid::from_non_nil(Uuid::from_u128(id)));
            let places = ids
                .map(|id| Ok((id?, Some(place.clone()))))
                .collect::<Result<_>>()?;
            Ok(to_text(&FeedCursor { inputs, places })?)
        };
        [(100, true), (200, false)]
            .into_iter()
            .try_for_each(|(count, fits)| -> Result<()> {
                request.cursor = Some(places(count)?);
                assert_eq!(FeedFilterParams::from_request(&request).is_ok(), fits);
                Ok(())
            })
    }
}
