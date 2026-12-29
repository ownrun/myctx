use std::cmp::{Ordering, Reverse};
use std::collections::{HashMap, HashSet};
use std::time::Instant;

use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::TimeZone;
use myctx_caller::{AuthUser, ErrorCode, ServiceError};
use myctx_db::{RowEntityUuid as _, RowValidated as _, from_sqlx};
use myctx_plugin_api::{Conversation, ItemRef, ListedItem, Page, Query};
use myctx_types::{
    AuthScope, ExternalKey, ImapFolder, RecordUuid, SourceKind, SourceUuid, SpaceName, SyncPart,
    UserId,
};
use sqlx::Row;

use super::SourceSyncEngine;
use super::cache::{CachedFeedPayload, ExistingDocumentInfo, FeedCacheKey, FeedItem};
use super::import::{parse_thread_message_keys_from_header, require_original_in_tx};
use super::old_items::ItemFields;
use super::types::{
    EmailFeedCounts, EmailFeedHit, EmailFeedOutcome, EmailFeedRequest, EmailFeedSourceStatus,
    EmailImportStatus, EmailThreadMember, PreviewOutcome, SearchOutcome,
};
use crate::error::service_error;
use crate::store::{SourceRecord, get_user_source, list_dismissed_keys, list_user_sources};

const MAX_FEED_CONCURRENT_SOURCES: usize = 4;
const DEFAULT_FEED_LIMIT: usize = 30;
const MAX_FEED_LIMIT: usize = 100;
const MAX_FEED_PER_SOURCE_LIMIT: usize = 50;

struct FeedFilterParams {
    limit: usize,
    folder: Option<ImapFolder>,
    query: Option<String>,
    from: Option<String>,
    subject: Option<String>,
    since: Option<Date>,
    before: Option<Date>,
    unseen_only: bool,
    refresh: bool,
}

impl FeedFilterParams {
    fn from_request(req: &EmailFeedRequest) -> Result<Self, ServiceError> {
        let limit = if req.limit == 0 {
            DEFAULT_FEED_LIMIT
        } else {
            req.limit.clamp(1, MAX_FEED_LIMIT)
        };
        let folder = req.folder.clone();
        let query = trim_non_empty(req.query.as_deref());
        let from = trim_non_empty(req.from.as_deref());
        let subject = trim_non_empty(req.subject.as_deref());
        if let (Some(s), Some(b)) = (req.since, req.before)
            && s >= b
        {
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                "`since` must be earlier than `before`.",
            ));
        }
        Ok(Self {
            limit,
            folder,
            query,
            from,
            subject,
            since: req.since,
            before: req.before,
            unseen_only: req.unseen_only,
            refresh: req.refresh,
        })
    }

    fn cache_key(
        &self,
        owner_user_id: UserId,
        source_id: Option<SourceUuid>,
        kind: Option<SourceKind>,
        sources: &[SourceRecord],
    ) -> FeedCacheKey {
        let revisions = sources.iter().map(|src| (src.id, src.updated_at)).collect();
        FeedCacheKey {
            revisions,
            owner_user_id,
            source_id,
            kind,
            folder: self.folder.clone(),
            query: self.query.clone(),
            from: self.from.clone(),
            subject: self.subject.clone(),
            since: self.since,
            before: self.before,
            unseen_only: self.unseen_only,
            limit: self.limit,
        }
    }
}

enum FeedSourceSelection {
    EarlyReturn(EmailFeedOutcome),
    Sources(Vec<SourceRecord>),
}

/// The list of the messages of a conversation is near the start of its text. A list has many rows, so it reads no more.
const START_CHARS: i32 = 4096;

/// Batch-lookup caller-visible `context.records` (1 transaction) and per-user
/// `ingest.email_triage` (1 indexed query) for status annotation. `conversation_keys` are the ones of `unique_keys`
/// that stand for a conversation. Their records list the messages that they have.
pub async fn resolve_email_statuses(
    engine: &SourceSyncEngine,
    auth: &AuthUser,
    unique_keys: &[String],
    conversation_keys: &[String],
) -> Result<(HashMap<String, ExistingDocumentInfo>, HashSet<String>), ServiceError> {
    if unique_keys.is_empty() {
        return Ok((HashMap::new(), HashSet::new()));
    }

    let existing_map = if auth.caller.scopes().has(AuthScope::ContextRead) {
        let keys_for_tx = unique_keys.to_vec();
        let conversation_keys = conversation_keys.to_vec();
        let keys = engine.pools.keys().clone();
        engine.pools
            .with_read_tx(&auth.caller, move |tx| {
                Box::pin(async move {
                    // Not scoped by space on purpose: only the source owner can set these keys
                    // (context.trg_records_source_key_guard).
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

    let dismissed_set = list_dismissed_keys(&engine.pools, &auth.caller, unique_keys).await?;

    Ok((existing_map, dismissed_set))
}

impl SourceSyncEngine {
    /// Resolve the effective `EmailImportStatus` for a single `external_key` following strict
    /// precedence: `Imported > Archived > Dismissed > New`.
    pub async fn resolve_single_email_status(
        &self,
        auth: &AuthUser,
        external_key: &str,
    ) -> Result<EmailImportStatus, ServiceError> {
        let keys = [external_key.to_string()];
        let (existing_map, dismissed_set) = resolve_email_statuses(self, auth, &keys, &[]).await?;
        let (status, _, _) =
            classify_email_status(Some(external_key), &existing_map, &dismissed_set);
        Ok(status)
    }

    /// Unified multi-connector live feed (`POST /api/sources/feed`).
    pub async fn fetch_sources_feed(
        &self,
        auth: &AuthUser,
        req: &EmailFeedRequest,
    ) -> Result<EmailFeedOutcome, ServiceError> {
        self.fetch_email_feed(auth, req).await
    }

    /// Unified multi-source live feed (`POST /api/sources/feed`) across all kinds of sources.
    ///
    /// - Caches **raw headers/summaries only** in a bounded, tenant-isolated 45s TTL cache
    ///   (skipped on partial source failure; bypassed when `req.refresh == true`).
    /// - Always runs fresh batch annotation from Postgres (`context.records` + `ingest.email_triage`)
    ///   on every call (cache hit or miss) so imports, archives, and dismiss/undismiss
    ///   are reflected with zero staleness.
    /// - Performs ZERO database writes.
    pub async fn fetch_email_feed(
        &self,
        auth: &AuthUser,
        req: &EmailFeedRequest,
    ) -> Result<EmailFeedOutcome, ServiceError> {
        let filters = FeedFilterParams::from_request(req)?;
        let selected_sources = match self.resolve_feed_sources(auth, req, &filters).await? {
            FeedSourceSelection::EarlyReturn(outcome) => return Ok(outcome),
            FeedSourceSelection::Sources(sources) => sources,
        };

        let cache_key = filters.cache_key(
            auth.caller.user_id(),
            req.source_id,
            req.kind,
            &selected_sources,
        );
        let cached_payload = if !filters.refresh {
            let mut cache = self.feed_cache.lock().unwrap_or_else(|e| e.into_inner());
            cache.get(&cache_key, Instant::now())
        } else {
            None
        };

        let (payload, was_cached) = if let Some(hit_payload) = cached_payload {
            (hit_payload, true)
        } else {
            let apply_fair_quota = req.source_id.is_none() && selected_sources.len() >= 2;
            let (fresh_payload, all_sources_ok) = self
                .fetch_uncached_feed_payload(auth, selected_sources, &filters, apply_fair_quota)
                .await;
            // Never cache responses where any source failed so transient blips recover on retry.
            if all_sources_ok {
                let mut cache = self.feed_cache.lock().unwrap_or_else(|e| e.into_inner());
                cache.insert(cache_key, fresh_payload.clone(), Instant::now());
            }
            (fresh_payload, false)
        };

        // ALWAYS annotate fresh status from Postgres (1 transaction + 1 `ingest.email_triage`)
        let (unique_keys, conversation_keys) =
            lookup_keys(payload.hits.iter().map(|hit| &hit.item));
        let (existing_map, dismissed_set) =
            resolve_email_statuses(self, auth, &unique_keys, &conversation_keys).await?;
        let (sources, counts, messages) =
            annotate_feed_payload(payload.sources, payload.hits, &existing_map, &dismissed_set);

        let (next_before, has_more) = compute_feed_pagination(
            messages.iter().map(|m| m.date),
            filters.before,
            payload.truncated_by_limit || payload.any_source_has_more,
        );

        Ok(EmailFeedOutcome {
            cached: was_cached,
            sources,
            counts,
            messages,
            next_before,
            has_more,
        })
    }

    async fn resolve_feed_sources(
        &self,
        auth: &AuthUser,
        req: &EmailFeedRequest,
        filters: &FeedFilterParams,
    ) -> Result<FeedSourceSelection, ServiceError> {
        // Verify ownership BEFORE checking cache when `source_id` is provided (uniform 404).
        let selected_sources: Vec<SourceRecord> = if let Some(source_id) = req.source_id {
            let Some(src) = get_user_source(&self.connections, &auth.caller, source_id).await?
            else {
                return Err(ServiceError::tool(ErrorCode::NotFound, "Source not found."));
            };
            if req.kind.is_some_and(|k| k != src.kind) {
                Vec::new()
            } else if !src.enabled {
                let folder = listed_folder(filters.folder.as_ref(), &src.settings.parts);
                return Ok(FeedSourceSelection::EarlyReturn(EmailFeedOutcome::empty(
                    vec![EmailFeedSourceStatus::err(
                        src.id,
                        src.name,
                        src.kind,
                        folder,
                        "Source is paused; enable it in Settings to browse live items.",
                    )],
                )));
            } else {
                vec![src]
            }
        } else {
            list_user_sources(&self.connections, &auth.caller)
                .await?
                .into_iter()
                .filter(|s| s.enabled && req.kind.is_none_or(|k| s.kind == k))
                .collect()
        };

        if selected_sources.is_empty() {
            return Ok(FeedSourceSelection::EarlyReturn(EmailFeedOutcome::empty(
                Vec::new(),
            )));
        }
        Ok(FeedSourceSelection::Sources(selected_sources))
    }

    async fn fetch_uncached_feed_payload(
        &self,
        auth: &AuthUser,
        selected_sources: Vec<SourceRecord>,
        filters: &FeedFilterParams,
        apply_fair_quota: bool,
    ) -> (CachedFeedPayload, bool) {
        use futures_util::StreamExt as _;

        let source_count = selected_sources.len();
        let per_source_limit = if apply_fair_quota {
            filters
                .limit
                .div_ceil(source_count)
                .clamp(10, MAX_FEED_PER_SOURCE_LIMIT)
        } else {
            filters.limit.min(MAX_FEED_PER_SOURCE_LIMIT)
        };

        let per_source_results: Vec<(EmailFeedSourceStatus, Vec<FeedItem>, bool)> =
            futures_util::stream::iter(selected_sources)
                .map(|src| async move {
                    self.fetch_source_feed_items(auth, src, filters, per_source_limit)
                        .await
                })
                .buffered(MAX_FEED_CONCURRENT_SOURCES)
                .collect()
                .await;

        let mut sources = Vec::with_capacity(per_source_results.len());
        let mut per_source_hits = Vec::with_capacity(per_source_results.len());
        let mut any_source_has_more = false;
        let mut all_sources_ok = true;

        per_source_results
            .into_iter()
            .for_each(|(status, src_hits, src_more)| {
                all_sources_ok &= status.ok;
                any_source_has_more |= src_more;
                sources.push(status);
                per_source_hits.push(src_hits);
            });

        let (hits, truncated_by_limit) =
            merge_feed_hits_with_fair_quota(per_source_hits, filters.limit, apply_fair_quota);

        (
            CachedFeedPayload {
                sources,
                hits,
                any_source_has_more,
                truncated_by_limit,
            },
            all_sources_ok,
        )
    }

    async fn fetch_source_feed_items(
        &self,
        auth: &AuthUser,
        src: SourceRecord,
        filters: &FeedFilterParams,
        per_source_limit: usize,
    ) -> (EmailFeedSourceStatus, Vec<FeedItem>, bool) {
        let folder = listed_folder(filters.folder.as_ref(), &src.settings.parts);
        let query = Query {
            folder: folder.clone(),
            text: filters.query.clone(),
            from: filters.from.clone(),
            subject: filters.subject.clone(),
            since: filters.since,
            before: filters.before,
            before_uid: None,
            unseen_only: filters.unseen_only,
            limit: per_source_limit,
        };
        match self.list_items(&src, &query).await {
            Ok(page) => {
                let status = EmailFeedSourceStatus::ok(
                    src.id,
                    src.name.clone(),
                    src.kind,
                    page.folder,
                    page.uidvalidity,
                    page.items.len(),
                );
                let items = page
                    .items
                    .into_iter()
                    .map(|item| FeedItem {
                        source_id: src.id,
                        source_name: src.name.clone(),
                        kind: src.kind,
                        item,
                    })
                    .collect();
                (status, items, page.has_more)
            }
            Err(ListFailure { error, short }) => {
                tracing::warn!(
                    source_id = %src.id,
                    kind = src.kind.as_str(),
                    owner_role = %auth.db_role,
                    %error,
                    "feed source fetch failed"
                );
                let status = EmailFeedSourceStatus::err(src.id, src.name, src.kind, folder, short);
                (status, Vec::new(), false)
            }
        }
    }

    async fn list_items(&self, src: &SourceRecord, query: &Query) -> Result<Page, ListFailure> {
        let plugin = self
            .connections
            .plugins
            .get(src.kind)
            .map_err(|error| ListFailure {
                error,
                short: "This server does not know such a source.",
            })?;
        let login = src
            .open_login(self.pools.keys())
            .map_err(|error| ListFailure {
                error,
                short: plugin.wording().login_locked,
            })?;
        plugin
            .list(&self.connection(src, &login), query)
            .await
            .map_err(|err| ListFailure {
                short: plugin.explain(&err),
                error: service_error(err),
            })
    }

    /// Look for items in one source, and say of each whether it is saved.
    pub async fn search_source(
        &self,
        auth: &AuthUser,
        source_id: SourceUuid,
        kind: SourceKind,
        query: Query,
    ) -> Result<SearchOutcome, ServiceError> {
        let (source, plugin, login) = self.open_source(auth, source_id, kind).await?;
        let query = Query {
            folder: listed_folder(query.folder.as_ref(), &source.settings.parts),
            ..query
        };
        let page = plugin
            .list(&self.connection(&source, &login), &query)
            .await
            .map_err(service_error)?;

        let (unique_keys, conversation_keys) = lookup_keys(&page.items);
        let (existing_map, dismissed_set) =
            resolve_email_statuses(self, auth, &unique_keys, &conversation_keys).await?;
        let messages = page
            .items
            .into_iter()
            .map(|item| {
                let item = FeedItem {
                    source_id: source.id,
                    source_name: source.name.clone(),
                    kind,
                    item,
                };
                annotate_item(item, &existing_map, &dismissed_set)
            })
            .collect();

        Ok(SearchOutcome {
            source_id: source.id,
            source_name: source.name,
            folder: page.folder,
            uidvalidity: page.uidvalidity,
            total_matches: page.total,
            messages,
            next_before_uid: page.next_before_uid,
        })
    }

    /// Ask for an approval before an assistant sees the original of a sensitive record.
    pub(super) async fn require_original(
        &self,
        auth: &AuthUser,
        saved_keys: Vec<String>,
        conversations_of: Option<SourceUuid>,
        files: bool,
    ) -> Result<(), ServiceError> {
        let saved_keys = self
            .keys_to_ask_for(auth, saved_keys, conversations_of)
            .await?;
        self.pools
            .with_write_tx(&auth.caller, move |tx| {
                Box::pin(async move { require_original_in_tx(tx, &saved_keys, files, None).await })
            })
            .await
    }

    /// Show one item before anybody imports it. Writes only the log of an approved read.
    pub async fn preview_item(
        &self,
        auth: &AuthUser,
        source_id: SourceUuid,
        kind: SourceKind,
        item: &ItemRef,
        max_chars: usize,
    ) -> Result<PreviewOutcome, ServiceError> {
        let (source, plugin, login) = self.open_source(auth, source_id, kind).await?;
        let mut preview = plugin
            .preview(&self.connection(&source, &login), item)
            .await
            .map_err(service_error)?;

        let conversations_of = preview.in_conversations.then_some(source.id);
        let saved_keys = std::mem::take(&mut preview.saved_keys);
        self.require_original(auth, saved_keys, conversations_of, preview.text_of_file)
            .await?;
        let keys = [preview.key.as_str().to_owned()];
        let (existing_map, dismissed_set) = resolve_email_statuses(self, auth, &keys, &[]).await?;
        let (import_status, existing_document_id, existing_space) =
            classify_email_status(Some(&keys[0]), &existing_map, &dismissed_set);

        let (text, total_chars, truncated) =
            truncate_preview_body(&preview.text, max_chars.clamp(100, 50_000));
        preview.text = text;
        Ok(PreviewOutcome {
            source_id: source.id,
            source_name: source.name,
            preview,
            total_chars,
            truncated,
            saves_files: source.settings.saves_files,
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

/// The part of a source that a list shows. A source without parts has none.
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
    conversation: &Conversation,
    existing_map: &HashMap<String, ExistingDocumentInfo>,
    dismissed_set: &HashSet<String>,
) -> AnnotatedThread {
    let thread_info = existing_map.get(&conversation.key);
    let mut annotated_members = Vec::with_capacity(conversation.members.len());

    conversation.members.iter().for_each(|m| {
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

        let place = ItemFields::of(&m.item);
        annotated_members.push(EmailThreadMember {
            uid: place.uid,
            uidvalidity: place.uidvalidity,
            folder: place.folder,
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
    });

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

    AnnotatedThread {
        import_status,
        existing_document_id,
        existing_space,
        members: annotated_members,
    }
}

/// Newest first, and items without a date last.
fn cmp_feed_items(a: &FeedItem, b: &FeedItem) -> Ordering {
    let newest = |hit: &FeedItem| Reverse((hit.item.date, hit.item.order));
    newest(a)
        .cmp(&newest(b))
        .then_with(|| a.source_id.cmp(&b.source_id))
}

/// Apply fair per-mailbox quota when merging hits from multiple sources (`source_id` omitted and `N >= 2`):
/// - When `total_hits <= limit` (or single-source mode), sorts all hits by `(date DESC NULLS LAST, uid DESC)` and truncates to `limit`.
/// - Otherwise guarantees each source with hits up to `floor = (limit / N).max(3)` of its newest hits
///   (distributed round-robin newest-first so `limit` is never exceeded even when `floor * N > limit`),
///   fills remaining slots by overall `(date DESC NULLS LAST, uid DESC)`, and sorts the selected `<= limit`
///   hits cleanly by `(date DESC NULLS LAST, uid DESC)`.
pub fn merge_feed_hits_with_fair_quota(
    per_source_hits: Vec<Vec<FeedItem>>,
    limit: usize,
    apply_fair_quota: bool,
) -> (Vec<FeedItem>, bool) {
    let total_hits: usize = per_source_hits.iter().map(Vec::len).sum();
    if !apply_fair_quota || total_hits <= limit {
        let mut all = Vec::with_capacity(total_hits);
        per_source_hits.into_iter().for_each(|src_hits| {
            all.extend(src_hits);
        });
        all.sort_by(cmp_feed_items);
        let truncated = all.len() > limit;
        if truncated {
            all.truncate(limit);
        }
        return (all, truncated);
    }

    let source_count = per_source_hits.len().max(1);
    let floor = (limit / source_count).max(3);

    let mut queues: Vec<std::collections::VecDeque<FeedItem>> = per_source_hits
        .into_iter()
        .filter(|v| !v.is_empty())
        .map(|mut v| {
            v.sort_by(cmp_feed_items);
            std::collections::VecDeque::from(v)
        })
        .collect();

    queues.sort_by(|a, b| cmp_feed_items(&a[0], &b[0]));

    let mut selected = Vec::with_capacity(limit);

    // Phase 1: fair per-source floor (up to `floor` newest hits per source).
    (0..floor).for_each(|_| {
        let room = limit - selected.len();
        selected.extend(
            queues
                .iter_mut()
                .filter_map(|queue| queue.pop_front())
                .take(room),
        );
    });

    // Phase 2: fill remaining slots by overall `(date DESC NULLS LAST, uid DESC)`.
    if selected.len() < limit {
        let mut remainder: Vec<FeedItem> = queues.into_iter().flatten().collect();
        remainder.sort_by(cmp_feed_items);
        let needed = limit - selected.len();
        selected.extend(remainder.into_iter().take(needed));
    }

    // Phase 3: sort final selected hits by `(date DESC NULLS LAST, uid DESC)`.
    selected.sort_by(cmp_feed_items);
    (selected, true)
}

/// Say of one row whether it is saved, in the fields that the web API and the tools have.
fn annotate_item(
    row: FeedItem,
    existing_map: &HashMap<String, ExistingDocumentInfo>,
    dismissed_set: &HashSet<String>,
) -> EmailFeedHit {
    let FeedItem {
        source_id,
        source_name,
        kind,
        item,
    } = row;
    let place = ItemFields::of(&item.item);
    let annotated = match &item.conversation {
        Some(conversation) => annotate_thread_members(conversation, existing_map, dismissed_set),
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
        source_id,
        source_name,
        kind,
        folder: place.folder,
        uidvalidity: place.uidvalidity,
        uid: place.uid,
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
        doc_id: place.doc_id,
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
    hit
}

/// Annotate merged raw feed hits against live Postgres status maps and compute per-source
/// `hit_count` and `new_count` alongside overall `EmailFeedCounts`.
pub fn annotate_feed_payload(
    mut sources: Vec<EmailFeedSourceStatus>,
    hits: Vec<FeedItem>,
    existing_map: &HashMap<String, ExistingDocumentInfo>,
    dismissed_set: &HashSet<String>,
) -> (
    Vec<EmailFeedSourceStatus>,
    EmailFeedCounts,
    Vec<EmailFeedHit>,
) {
    let mut counts = EmailFeedCounts::default();
    let mut hit_count_by_source: HashMap<SourceUuid, usize> = HashMap::new();
    let mut new_count_by_source: HashMap<SourceUuid, usize> = HashMap::new();
    let mut messages = Vec::with_capacity(hits.len());

    hits.into_iter().for_each(|raw| {
        let hit = annotate_item(raw, existing_map, dismissed_set);
        *hit_count_by_source.entry(hit.source_id).or_insert(0) += 1;
        match hit.import_status {
            EmailImportStatus::New => {
                counts.new += 1;
                *new_count_by_source.entry(hit.source_id).or_insert(0) += 1;
            }
            EmailImportStatus::Imported => counts.imported += 1,
            EmailImportStatus::Dismissed => counts.dismissed += 1,
            EmailImportStatus::Archived => counts.archived += 1,
        }
        counts.total += 1;
        messages.push(hit);
    });

    sources.iter_mut().for_each(|src_status| {
        if src_status.ok {
            src_status.hit_count = hit_count_by_source
                .get(&src_status.source_id)
                .copied()
                .unwrap_or(0);
            src_status.new_count = new_count_by_source
                .get(&src_status.source_id)
                .copied()
                .unwrap_or(0);
        } else {
            src_status.hit_count = 0;
            src_status.new_count = 0;
        }
    });

    (sources, counts, messages)
}

fn utc_date(ts: Timestamp) -> Date {
    TimeZone::UTC.to_datetime(ts).date()
}

/// Compute day-granular IMAP `BEFORE` pagination cursor (`next_before`, `has_more`).
/// Guarantees strict monotonic progress (`oldest_date < requested_before`) so pagination can never loop.
pub fn compute_feed_pagination(
    dates: impl IntoIterator<Item = Option<Timestamp>>,
    requested_before: Option<Date>,
    more_available: bool,
) -> (Option<Date>, bool) {
    if !more_available {
        return (None, false);
    }
    let Some(oldest_date) = dates.into_iter().flatten().map(utc_date).min() else {
        return (None, false);
    };
    if requested_before.is_some_and(|b| oldest_date >= b) {
        return (None, false);
    }
    (Some(oldest_date), true)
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
