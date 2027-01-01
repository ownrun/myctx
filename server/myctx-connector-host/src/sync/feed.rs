use std::cmp::{Ordering, Reverse};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use jiff::civil::Date;
use myctx_caller::{AuthUser, ErrorCode, ServiceError};
use myctx_connector_api::{ConnectorError, Conversation, ListedItem, Page, Query};
use myctx_database::connected_accounts::triage::{KnownKeys, list_known_keys};
use myctx_database::{RowEntityUuid as _, RowValidated as _, from_sqlx};
use myctx_types::{
    AuthScope, ConnectedAccountItem, ConnectedAccountUuid, ExternalKey, RecordUuid, SpaceName,
    SyncPart, UserId,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use sqlx::Row;

use crate::accounts::{
    ConnectedAccountRecord, get_user_connected_account, list_user_connected_accounts, open_login,
};
use crate::error::service_error;
use crate::sync::cache::{CachedFeedPayload, ExistingDocumentInfo, FeedCacheKey, FeedItem, Place};
use crate::sync::import::{refuse_deleted_in_tx, require_original_in_tx};
use crate::sync::item::{from_text, name_item, open_item, to_text};
use crate::sync::types::{
    EmailFeedConnectedAccountStatus, EmailFeedCounts, EmailFeedHit, EmailFeedOutcome,
    EmailFeedRequest, EmailImportStatus, EmailThreadMember, PreviewOutcome,
};
use crate::sync::{ConnectedAccountSyncEngine, items_of};

/// The others wait until one of these is done.
pub const MAX_FEED_CONCURRENT_CONNECTED_ACCOUNTS: usize = 4;
const DEFAULT_FEED_LIMIT: usize = 30;
const MAX_FEED_LIMIT: usize = 100;
const MAX_FEED_PER_CONNECTED_ACCOUNT_LIMIT: usize = 50;
/// A person has at most 100 connected accounts, and the place in each is shorter than 150 characters.
const MAX_CURSOR_CHARS: usize = 16 * 1024;

struct FeedFilterParams {
    limit: usize,
    folder: Option<SyncPart>,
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
    /// The next page has the same size, because a system can count in pages. It cannot be larger than the request allows.
    limit: usize,
    inputs: u64,
    places: Vec<Place>,
}

impl FeedCursor {
    /// `None` if this is no cursor of a feed. One that is too long is not even read.
    fn read(text: &str) -> Option<Self> {
        (text.len() <= MAX_CURSOR_CHARS)
            .then(|| from_text(text))
            .flatten()
    }
}

impl FeedFilterParams {
    fn from_request(req: &EmailFeedRequest) -> Result<Self, ServiceError> {
        let invalid = |text: &str| ServiceError::tool(ErrorCode::InvalidInput, text);
        let folder = req.folder.clone();
        let query = trim_non_empty(req.query.as_deref());
        let from = trim_non_empty(req.from.as_deref());
        if let (Some(s), Some(b)) = (req.since, req.before)
            && s >= b
        {
            return Err(invalid("`since` must be earlier than `before`."));
        }
        let inputs = serde_json::to_vec(&(
            req.connected_account_id,
            req.kind,
            &folder,
            &query,
            &from,
            req.since,
            req.before,
            req.status.map(EmailImportStatus::as_str),
        ))
        .map_err(|err| ServiceError::Internal(err.into()))?;
        let inputs = Sha256::digest(inputs)
            .iter()
            .take(8)
            .fold(0, |sum, byte| (sum << 8) | u64::from(*byte));
        let limit = match req.limit {
            0 => DEFAULT_FEED_LIMIT,
            limit => limit.min(MAX_FEED_LIMIT),
        };
        let cursor = req
            .cursor
            .as_deref()
            .map(|text| {
                FeedCursor::read(text)
                    .filter(|cursor| cursor.inputs == inputs && (1..=limit).contains(&cursor.limit))
                    .ok_or_else(|| {
                        invalid("`cursor` works only with the same inputs as the page before.")
                    })
            })
            .transpose()?;
        let limit = cursor.as_ref().map_or(limit, |cursor| cursor.limit);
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

    /// Which connected accounts a page shows, where it starts in each, and which ones wait for a later page.
    fn places(
        &self,
        connected_accounts: Vec<ConnectedAccountRecord>,
    ) -> (Vec<(ConnectedAccountRecord, Option<Value>)>, Vec<Place>) {
        let mut places: Vec<(ConnectedAccountRecord, Option<Value>)> = match &self.cursor {
            None => connected_accounts
                .into_iter()
                .map(|connected_account| (connected_account, None))
                .collect(),
            Some(cursor) => {
                let mut connected_accounts: HashMap<ConnectedAccountUuid, ConnectedAccountRecord> =
                    connected_accounts
                        .into_iter()
                        .map(|connected_account| (connected_account.id, connected_account))
                        .collect();
                cursor
                    .places
                    .iter()
                    .filter_map(|(id, place)| Some((connected_accounts.remove(id)?, place.clone())))
                    .collect()
            }
        };
        let waiting = places.split_off(places.len().min(self.limit));
        let waiting = waiting
            .into_iter()
            .map(|(connected_account, place)| (connected_account.id, place));
        (places, waiting.collect())
    }

    fn cache_key(
        &self,
        owner_user_id: UserId,
        req: &EmailFeedRequest,
        connected_accounts: &[ConnectedAccountRecord],
    ) -> FeedCacheKey {
        let revisions = connected_accounts
            .iter()
            .map(|src| (src.id, src.updated_at))
            .collect();
        FeedCacheKey {
            revisions,
            owner_user_id,
            connected_account_id: req.connected_account_id,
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

enum FeedConnectedAccountSelection {
    EarlyReturn(EmailFeedOutcome),
    Connectors(Vec<ConnectedAccountRecord>),
}

/// What our database says about import keys.
#[derive(Default)]
pub struct Statuses {
    pub existing: HashMap<String, ExistingDocumentInfo>,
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
        let keys_for_tx = unique_keys.to_vec();
        let rows = engine
            .pools
            .with_read_tx(&auth.caller, move |tx| {
                Box::pin(async move {
                    // In the order of `find_import`.
                    sqlx::query(
                        "SELECT DISTINCT ON (i.external_key)
                           i.external_key,
                           r.id,
                           r.space,
                           r.archived_at IS NOT NULL AS archived
                         FROM context.imported($1) i JOIN context.records r ON r.id = i.record_id
                         ORDER BY i.external_key, r.external_key IS DISTINCT FROM i.external_key,
                           r.archived_at NULLS FIRST, r.updated_at DESC",
                    )
                    .bind(&keys_for_tx)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(from_sqlx)
                })
            })
            .await?;
        rows.iter()
            .map(|row| {
                Ok((
                    row.get("external_key"),
                    ExistingDocumentInfo {
                        id: row.entity_uuid("id")?,
                        space: row.validated("space")?,
                        archived: row.get("archived"),
                    },
                ))
            })
            .collect::<Result<HashMap<String, _>, ServiceError>>()?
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

impl ConnectedAccountSyncEngine {
    /// One page of the items of all connected accounts, or of some.
    ///
    /// - Caches **raw headers/summaries only** in a bounded, tenant-isolated 45s TTL cache
    ///   (skipped on partial connected account failure; bypassed when `req.refresh == true`).
    /// - Always runs fresh batch annotation from Postgres (`context.records` + `ingest.email_triage`)
    ///   on every call (cache hit or miss) so imports, archives, and dismiss/undismiss
    ///   are reflected with zero staleness.
    /// - Performs ZERO database writes.
    pub async fn fetch_connected_accounts_feed(
        &self,
        auth: &AuthUser,
        req: &EmailFeedRequest,
    ) -> Result<EmailFeedOutcome, ServiceError> {
        let filters = FeedFilterParams::from_request(req)?;
        let selected_connected_accounts = match self
            .resolve_feed_connected_accounts(auth, req, &filters)
            .await?
        {
            FeedConnectedAccountSelection::EarlyReturn(outcome) => return Ok(outcome),
            FeedConnectedAccountSelection::Connectors(connected_accounts) => connected_accounts,
        };

        let cache_key = filters.cache_key(auth.caller.user_id(), req, &selected_connected_accounts);
        let cached_payload = if !filters.refresh {
            let mut cache = self.feed_cache.lock().unwrap_or_else(|e| e.into_inner());
            cache.get(&cache_key, Instant::now())
        } else {
            None
        };

        let (payload, was_cached) = if let Some(hit_payload) = cached_payload {
            (hit_payload, true)
        } else {
            let (fresh_payload, all_connected_accounts_ok) = self
                .fetch_uncached_feed_payload(auth, selected_connected_accounts, &filters)
                .await;
            // Never cache responses where any connected account failed so transient blips recover on retry.
            if all_connected_accounts_ok {
                let mut cache = self.feed_cache.lock().unwrap_or_else(|e| e.into_inner());
                cache.insert(cache_key, fresh_payload.clone(), Instant::now());
            }
            (fresh_payload, false)
        };

        // ALWAYS annotate fresh status from Postgres (1 transaction + 1 `ingest.email_triage`)
        let unique_keys = lookup_keys(payload.hits.iter().map(|hit| &hit.item));
        let statuses = resolve_email_statuses(self, auth, &unique_keys).await?;
        let shown = payload.connected_accounts.iter();
        let shown: Vec<_> = shown.map(|one| one.connected_account_id).collect();
        self.require_accounts(auth, &shown).await?;
        let mut hits = payload.hits;
        // One deleted mail hides its whole conversation.
        hits.retain(|hit| {
            lookup_keys([&hit.item])
                .iter()
                .all(|key| !statuses.deleted.contains(key))
        });
        let (connected_accounts, counts, mut messages) = annotate_feed_payload(
            payload.connected_accounts,
            hits,
            &statuses.existing,
            &statuses.dismissed,
        )?;
        messages.retain(|hit| req.status.is_none_or(|status| hit.import_status == status));
        let next_cursor = if payload.next.is_empty() {
            None
        } else {
            Some(to_text(&FeedCursor {
                limit: filters.limit,
                inputs: filters.inputs,
                places: payload.next,
            })?)
        };

        Ok(EmailFeedOutcome {
            cached: was_cached,
            connected_accounts,
            counts,
            messages,
            next_cursor,
        })
    }

    /// One page of each connected account, in the order of the requests. Each has its own cursor, and a slow one costs only
    /// its own answer. `time` counts for all of them together.
    pub async fn search_each(
        &self,
        auth: &AuthUser,
        requests: Vec<EmailFeedRequest>,
        time: Duration,
    ) -> Result<Vec<Result<EmailFeedOutcome, NoPage>>, ServiceError> {
        use futures_util::{StreamExt as _, TryStreamExt as _};

        let deadline = tokio::time::Instant::now() + time;
        let mut found: Vec<_> = futures_util::stream::iter(requests.into_iter().enumerate())
            .map(|(index, request)| async move {
                let found = self.fetch_connected_accounts_feed(auth, &request);
                match tokio::time::timeout_at(deadline, found).await {
                    Ok(Ok(found)) => Ok((index, Ok(found))),
                    Ok(Err(error)) if error.code() == ErrorCode::NotFound => {
                        Ok((index, Err(NoPage::Gone)))
                    }
                    Ok(Err(error)) => Err(error),
                    Err(_too_late) => {
                        let connected_account_id =
                            request.connected_account_id.map(tracing::field::display);
                        tracing::warn!(
                            connected_account_id,
                            "a connected account did not answer a search in time"
                        );
                        Ok((index, Err(NoPage::Late)))
                    }
                }
            })
            // Not `buffered`: there, those that are done wait for the slow one before them, and no other one can start.
            .buffer_unordered(MAX_FEED_CONCURRENT_CONNECTED_ACCOUNTS)
            .try_collect::<Vec<_>>()
            .await?;
        found.sort_by_key(|(index, _)| *index);
        Ok(found.into_iter().map(|(_, found)| found).collect())
    }

    /// The folder that a list shows, if the system has folders.
    fn folder_of(
        &self,
        src: &ConnectedAccountRecord,
        filters: &FeedFilterParams,
    ) -> Option<SyncPart> {
        self.connections
            .can_filter(src.kind)
            .then(|| listed_folder(filters.folder.as_ref(), &src.settings.parts))
            .flatten()
    }

    async fn resolve_feed_connected_accounts(
        &self,
        auth: &AuthUser,
        req: &EmailFeedRequest,
        filters: &FeedFilterParams,
    ) -> Result<FeedConnectedAccountSelection, ServiceError> {
        let filtered = filters.folder.is_some()
            || filters.from.is_some()
            || filters.since.is_some()
            || filters.before.is_some();
        let check_kind = |kind| {
            if filtered && !self.connections.can_filter(kind) {
                return Err(ServiceError::tool(
                    ErrorCode::InvalidInput,
                    "This connected account cannot filter by `folder`, `from`, `since` or `before`.",
                ));
            }
            Ok(())
        };
        req.kind.map_or(Ok(()), check_kind)?;
        // Verify ownership BEFORE checking cache when `connected_account_id` is provided (uniform 404).
        let selected_connected_accounts: Vec<ConnectedAccountRecord> = if let Some(
            connected_account_id,
        ) =
            req.connected_account_id
        {
            let Some(src) =
                get_user_connected_account(&self.connections, &auth.caller, connected_account_id)
                    .await?
            else {
                return Err(ServiceError::tool(
                    ErrorCode::NotFound,
                    "Connected account not found.",
                ));
            };
            check_kind(src.kind)?;
            if req.kind.is_some_and(|k| k != src.kind) {
                Vec::new()
            } else if !src.enabled {
                let folder = self.folder_of(&src, filters);
                return Ok(FeedConnectedAccountSelection::EarlyReturn(
                    EmailFeedOutcome::empty(vec![EmailFeedConnectedAccountStatus::err(
                        src.id,
                        src.name,
                        src.kind,
                        folder,
                        "Connected account is paused; enable it in Settings to browse live items.",
                    )]),
                ));
            } else {
                vec![src]
            }
        } else {
            list_user_connected_accounts(&self.connections, &auth.caller)
                .await?
                .into_iter()
                .filter(|s| s.enabled && req.kind.is_none_or(|k| s.kind == k))
                .filter(|s| !filtered || self.connections.can_filter(s.kind))
                .filter(|s| {
                    !self
                        .system(s.kind)
                        .is_ok_and(|system| system.items().is_none())
                })
                .collect()
        };

        if selected_connected_accounts.is_empty() {
            return Ok(FeedConnectedAccountSelection::EarlyReturn(
                EmailFeedOutcome::empty(Vec::new()),
            ));
        }
        Ok(FeedConnectedAccountSelection::Connectors(
            selected_connected_accounts,
        ))
    }

    async fn fetch_uncached_feed_payload(
        &self,
        auth: &AuthUser,
        selected_connected_accounts: Vec<ConnectedAccountRecord>,
        filters: &FeedFilterParams,
    ) -> (CachedFeedPayload, bool) {
        use futures_util::StreamExt as _;

        let (places, mut next) = filters.places(selected_connected_accounts);
        // Every item that a connected account lists is on the page, or the next page would miss it. So each gets a part of the
        // page, and a quiet mailbox is not hidden behind a busy one.
        let per_connected_account_limit =
            (filters.limit / places.len().max(1)).clamp(1, MAX_FEED_PER_CONNECTED_ACCOUNT_LIMIT);
        let per_connected_account_results: Vec<(Place, _)> = futures_util::stream::iter(places)
            .map(|(src, after)| async move {
                let asked = (src.id, after.clone());
                let found = self
                    .fetch_connected_account_feed_items(
                        auth,
                        src,
                        after,
                        filters,
                        per_connected_account_limit,
                    )
                    .await;
                (asked, found)
            })
            .buffered(MAX_FEED_CONCURRENT_CONNECTED_ACCOUNTS)
            .collect()
            .await;

        let mut connected_accounts = Vec::with_capacity(per_connected_account_results.len());
        let mut hits = Vec::new();
        let mut failed = Vec::new();
        per_connected_account_results
            .into_iter()
            .for_each(|(asked, (status, items, place))| {
                next.extend(place.map(|place| (status.connected_account_id, Some(place))));
                if !status.ok {
                    failed.push(asked);
                }
                connected_accounts.push(status);
                hits.extend(items);
            });
        let all_connected_accounts_ok = failed.is_empty();
        // Try the failed ones again with the next page. Without another page, or if nothing worked, that would never end.
        if !next.is_empty() && failed.len() < connected_accounts.len() {
            next.extend(failed);
        }
        hits.sort_by(cmp_feed_items);
        (
            CachedFeedPayload {
                connected_accounts,
                hits,
                next,
            },
            all_connected_accounts_ok,
        )
    }

    /// The last value is where the next page starts, if there is one.
    async fn fetch_connected_account_feed_items(
        &self,
        auth: &AuthUser,
        src: ConnectedAccountRecord,
        after: Option<Value>,
        filters: &FeedFilterParams,
        per_connected_account_limit: usize,
    ) -> (
        EmailFeedConnectedAccountStatus,
        Vec<FeedItem>,
        Option<Value>,
    ) {
        let folder = self.folder_of(&src, filters);
        let query = Query {
            folder: folder.clone(),
            text: filters.query.clone(),
            from: filters.from.clone(),
            since: filters.since,
            before: filters.before,
            after,
            limit: per_connected_account_limit,
        };
        match self.list_items(&src, &query).await {
            Ok(page) => {
                let status = EmailFeedConnectedAccountStatus::ok(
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
                        connected_account_id: src.id,
                        connected_account_name: src.name.clone(),
                        kind: src.kind,
                        item,
                    })
                    .collect();
                (status, items, page.next)
            }
            Err(ListFailure { error, short }) => {
                tracing::warn!(
                    connected_account_id = %src.id,
                    kind = src.kind.as_str(),
                    owner_role = %auth.db_role,
                    %error,
                    "feed connected account fetch failed"
                );
                let status =
                    EmailFeedConnectedAccountStatus::err(src.id, src.name, src.kind, folder, short);
                (status, Vec::new(), None)
            }
        }
    }

    async fn list_items(
        &self,
        src: &ConnectedAccountRecord,
        query: &Query,
    ) -> Result<Page, ListFailure> {
        let system = self
            .connections
            .systems
            .get(src.kind)
            .map_err(|error| ListFailure {
                error,
                short: "This server does not know this kind of connected account.",
            })?;
        let login = open_login(src, &self.keys).map_err(|error| ListFailure {
            error,
            short: system.wording().login_locked,
        })?;
        items_of(system)
            .map_err(|error| ListFailure {
                error,
                short: "This connected account has no mails or documents.",
            })?
            .list(&self.connection(src, &login), query)
            .await
            .map_err(|err| ListFailure {
                short: system.explain(&err),
                error: service_error(err),
            })
    }

    /// Ask for an approval before an assistant sees the original of a sensitive record. Call it after the other system
    /// answered.
    pub(super) async fn require_original(
        &self,
        auth: &AuthUser,
        connected_account_id: ConnectedAccountUuid,
        saved_keys: Vec<String>,
        files: bool,
    ) -> Result<(), ServiceError> {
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
            .await?;
        self.require_accounts(auth, &[connected_account_id]).await
    }

    /// PostgreSQL finds the records of an account only for an assistant that may use it now. So this comes after each
    /// question about them, and not before.
    async fn require_accounts(
        &self,
        auth: &AuthUser,
        connected_account_ids: &[ConnectedAccountUuid],
    ) -> Result<(), ServiceError> {
        if auth.caller.scopes().is_console_full() {
            return Ok(());
        }
        let usable = list_user_connected_accounts(&self.connections, &auth.caller).await?;
        let is_usable = |id: &ConnectedAccountUuid| usable.iter().any(|one| one.id == *id);
        match connected_account_ids.iter().all(is_usable) {
            true => Ok(()),
            false => Err(service_error(ConnectorError::NotFound)),
        }
    }

    /// Show one item before anybody imports it. Writes only the log of an approved read.
    pub async fn preview_item(
        &self,
        auth: &AuthUser,
        item: &ConnectedAccountItem,
        max_chars: usize,
    ) -> Result<PreviewOutcome, ServiceError> {
        let (connected_account_id, item) = open_item(item)?;
        let (connected_account, system, login) = self
            .open_connected_account(auth, connected_account_id)
            .await?;
        let mut preview = items_of(system)?
            .preview(&self.connection(&connected_account, &login), &item)
            .await
            .map_err(service_error)?;

        let saved_keys = std::mem::take(&mut preview.saved_keys);
        self.require_original(auth, connected_account_id, saved_keys, preview.text_of_file)
            .await?;
        let keys = [preview.key.as_str().to_owned()];
        let statuses = resolve_email_statuses(self, auth, &keys).await?;
        let (import_status, existing_document_id, existing_space) =
            classify_email_status(Some(&keys[0]), &statuses.existing, &statuses.dismissed);

        let (text, total_chars, truncated) =
            truncate_preview_body(&preview.text, max_chars.clamp(100, 50_000));
        preview.text = text;
        Ok(PreviewOutcome {
            connected_account_id: connected_account.id,
            connected_account_name: connected_account.name,
            kind: connected_account.kind,
            preview,
            total_chars,
            truncated,
            saves_files: connected_account.settings.saves_files,
            import_status,
            existing_document_id,
            existing_space,
        })
    }
}

/// Why a search has nothing of a connected account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoPage {
    /// It did not answer in time.
    Late,
    /// Somebody removed it, or closed it for the assistant, since the caller listed the accounts.
    Gone,
}

/// The first connected account that a cursor goes on with. Anybody can write one, so this proves nothing.
pub fn account_of_cursor(cursor: &str) -> Option<ConnectedAccountUuid> {
    FeedCursor::read(cursor)?.places.first().map(|(id, _)| *id)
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

/// The import keys of all rows and their messages, each once.
fn lookup_keys<'a>(items: impl IntoIterator<Item = &'a ListedItem>) -> Vec<String> {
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

/// The part of a connected account that a list shows. A connected account without parts has none.
pub fn listed_folder(requested: Option<&SyncPart>, parts: &[SyncPart]) -> Option<SyncPart> {
    requested.or(Some(parts.first()?)).cloned()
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
    connected_account_id: ConnectedAccountUuid,
    conversation: &Conversation,
    existing_map: &HashMap<String, ExistingDocumentInfo>,
    dismissed_set: &HashSet<String>,
) -> Result<AnnotatedThread, ServiceError> {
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
        .then_with(|| a.connected_account_id.cmp(&b.connected_account_id))
}

/// Say of one row whether it is saved, in the fields that the web API and the tools have.
fn annotate_item(
    row: FeedItem,
    existing_map: &HashMap<String, ExistingDocumentInfo>,
    dismissed_set: &HashSet<String>,
) -> Result<EmailFeedHit, ServiceError> {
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
    existing_map: &HashMap<String, ExistingDocumentInfo>,
    dismissed_set: &HashSet<String>,
) -> Result<
    (
        Vec<EmailFeedConnectedAccountStatus>,
        EmailFeedCounts,
        Vec<EmailFeedHit>,
    ),
    ServiceError,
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
        Ok::<_, ServiceError>(())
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
    use anyhow::Result;
    use jiff::Timestamp;
    use myctx_connector_api::Settings;
    use myctx_sealing::SealedValue;
    use myctx_types::{ConnectedAccountEndpoint, ConnectedAccountName, ConnectorKind, SyncMode};
    use serde_json::json;
    use uuid::Uuid;

    use super::*;

    fn connected_account(id: u128) -> Result<ConnectedAccountRecord> {
        Ok(ConnectedAccountRecord {
            id: ConnectedAccountUuid::from_non_nil(Uuid::from_u128(id))?,
            owner_user_id: UserId::from_non_nil(Uuid::from_u128(1))?,
            name: ConnectedAccountName::try_new("Mail")?,
            kind: ConnectorKind::Imap,
            settings: Settings {
                saved: json!({}),
                endpoint: ConnectedAccountEndpoint::of(ConnectorKind::Imap, "imap.example.com"),
                sync_mode: SyncMode::Manual,
                sync_every: Duration::ZERO,
                parts: Vec::new(),
                saves_files: false,
                noted: serde_json::Map::new(),
            },
            login: SealedValue::try_new([&[2][..], &[0; 48]].concat())?.into(),
            enabled: true,
            assistant_access: myctx_types::AccountAccess::Allow,
            changes_explained: true,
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
    fn a_page_goes_on_where_each_connected_account_ended() -> Result<()> {
        let mut request = EmailFeedRequest {
            connected_account_id: None,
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
        let numbers = |request: &EmailFeedRequest, connected_accounts: &[u128]| -> Result<_> {
            let connected_accounts: Result<Vec<_>> = connected_accounts
                .iter()
                .map(|id| connected_account(*id))
                .collect();
            let filters = FeedFilterParams::from_request(request)?;
            let (shown, waiting) = filters.places(connected_accounts?);
            let shown: Vec<_> = shown
                .into_iter()
                .map(|(connected_account, place)| (connected_account.id.as_uuid().as_u128(), place))
                .collect();
            let waiting: Vec<_> = waiting
                .into_iter()
                .map(|(id, place)| (id.as_uuid().as_u128(), place))
                .collect();
            Ok((filters.inputs, shown, waiting))
        };
        // More connected accounts than the page has rows, so the last one waits.
        let (inputs, shown, waiting) = numbers(&request, &[11, 12, 13])?;
        assert_eq!(shown, [(11, None), (12, None)]);
        assert_eq!(waiting, [(13, None)]);

        // Number 11 came to its end. Number 12 was removed meanwhile, and 14 was added.
        let place = |id| anyhow::Ok(ConnectedAccountUuid::from_non_nil(Uuid::from_u128(id))?);
        let places = vec![
            (place(13)?, None),
            (place(12)?, Some(json!(5))),
            (place(15)?, Some(json!(7))),
        ];
        request.cursor = Some(to_text(&FeedCursor {
            limit: 2,
            inputs,
            places,
        })?);
        let (_, shown, waiting) = numbers(&request, &[11, 13, 14, 15])?;
        assert_eq!(shown, [(13, None), (15, Some(json!(7)))]);
        assert_eq!(waiting, []);

        // A cursor of another search does not fit. The pages keep their size.
        let other = EmailFeedRequest {
            query: Some("lease".into()),
            ..request.clone()
        };
        assert!(FeedFilterParams::from_request(&other).is_err());
        let larger = EmailFeedRequest {
            limit: 3,
            ..request.clone()
        };
        assert_eq!(FeedFilterParams::from_request(&larger)?.limit, 2);
        [(0, false), (1, true), (3, true), (4, false)]
            .into_iter()
            .try_for_each(|(limit, fits)| -> Result<()> {
                let places = vec![(place(13)?, None)];
                let cursor = to_text(&FeedCursor {
                    limit,
                    inputs,
                    places,
                })?;
                let request = EmailFeedRequest {
                    cursor: Some(cursor),
                    ..larger.clone()
                };
                assert_eq!(FeedFilterParams::from_request(&request).is_ok(), fits);
                Ok(())
            })?;
        assert_eq!(
            account_of_cursor(request.cursor.as_deref().unwrap_or_default()),
            Some(place(13)?)
        );
        assert_eq!(account_of_cursor("7,n10"), None);

        // The longest one fits, and a longer one is not even read.
        let place = json!({ "uidvalidity": u32::MAX, "before_uid": u32::MAX });
        let places = |count: u128| -> Result<String> {
            let ids = (1..=count).map(|id| ConnectedAccountUuid::from_non_nil(Uuid::from_u128(id)));
            let places = ids
                .map(|id| Ok((id?, Some(place.clone()))))
                .collect::<Result<_>>()?;
            Ok(to_text(&FeedCursor {
                limit: 2,
                inputs,
                places,
            })?)
        };
        [(100, true), (200, false)]
            .into_iter()
            .try_for_each(|(count, fits)| -> Result<()> {
                request.cursor = Some(places(count)?);
                let filters = FeedFilterParams::from_request(&request).ok();
                let limit = filters.map(|filters| filters.limit);
                assert_eq!(limit, fits.then_some(2));
                let account = account_of_cursor(request.cursor.as_deref().unwrap_or_default());
                assert_eq!(account.is_some(), fits);
                Ok(())
            })
    }
}
