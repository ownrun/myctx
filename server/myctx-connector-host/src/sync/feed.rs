use std::cmp::{Ordering, Reverse};
use std::time::{Duration, Instant};

use myctx_connector_api::{ConnectorError, Page, Query, Reason};
use myctx_database::{AuthUser, ErrorCode};
use myctx_types::SyncPart;
use serde_json::Value;

use crate::accounts::{
    ConnectedAccountRecord, get_user_connected_account, list_user_connected_accounts, open_login,
};
use crate::error::ConnectedAccountError;
use crate::sync::cache::{CachedFeedPayload, FeedItem, Place};
use crate::sync::feed_request::{FeedCursor, FeedFilterParams, listed_folder};
use crate::sync::feed_types::{
    EmailFeedConnectedAccountStatus, EmailFeedOutcome, EmailFeedRequest,
};
use crate::sync::import_status::{annotate_feed_payload, lookup_keys, resolve_email_statuses};
use crate::sync::item::to_text;
use crate::sync::{ConnectedAccountSyncEngine, items_of};

/// The others wait until one of these is done.
pub const MAX_FEED_CONCURRENT_CONNECTED_ACCOUNTS: usize = 4;
const MAX_FEED_PER_CONNECTED_ACCOUNT_LIMIT: usize = 50;

enum FeedConnectedAccountSelection {
    EarlyReturn(EmailFeedOutcome),
    Connectors(Vec<ConnectedAccountRecord>),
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
    ) -> Result<EmailFeedOutcome, ConnectedAccountError> {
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
    ) -> Result<Vec<Result<EmailFeedOutcome, NoPage>>, ConnectedAccountError> {
        use futures_util::{StreamExt as _, TryStreamExt as _};

        let deadline = tokio::time::Instant::now() + time;
        let mut found: Vec<_> = futures_util::stream::iter(requests.into_iter().enumerate())
            .map(|(index, request)| async move {
                let found = self.fetch_connected_accounts_feed(auth, &request);
                match tokio::time::timeout_at(deadline, found).await {
                    Ok(Ok(found)) => Ok((index, Ok(found))),
                    Ok(Err(error)) if is_missing(&error) => Ok((index, Err(NoPage::Gone))),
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
    ) -> Result<FeedConnectedAccountSelection, ConnectedAccountError> {
        let filtered = filters.folder.is_some()
            || filters.from.is_some()
            || filters.since.is_some()
            || filters.before.is_some();
        let check_kind = |kind| {
            if filtered && !self.connections.can_filter(kind) {
                return Err(ConnectedAccountError::invalid(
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
                return Err(ConnectedAccountError::NotFound(
                    "Connected account not found.".into(),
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
        let mut again = Vec::new();
        per_connected_account_results
            .into_iter()
            .for_each(|(asked, (status, items, goes_on))| {
                match goes_on {
                    GoesOn::No => {}
                    GoesOn::At(place) => next.push((status.connected_account_id, Some(place))),
                    GoesOn::Again => again.push(asked),
                }
                connected_accounts.push(status);
                hits.extend(items);
            });
        let all_connected_accounts_ok = connected_accounts.iter().all(|one| one.ok);
        // Those that failed come again on a later page, except after a refused login. Without another page, or if nothing
        // worked, that would never end.
        if !next.is_empty() && connected_accounts.iter().any(|one| one.ok) {
            next.extend(again);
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

    async fn fetch_connected_account_feed_items(
        &self,
        auth: &AuthUser,
        src: ConnectedAccountRecord,
        after: Option<Value>,
        filters: &FeedFilterParams,
        per_connected_account_limit: usize,
    ) -> (EmailFeedConnectedAccountStatus, Vec<FeedItem>, GoesOn) {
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
                (status, items, page.next.map_or(GoesOn::No, GoesOn::At))
            }
            Err(ListFailure {
                error,
                short,
                goes_on,
            }) => {
                tracing::warn!(
                    connected_account_id = %src.id,
                    kind = src.kind.as_str(),
                    owner_role = %auth.db_role,
                    %error,
                    "feed connected account fetch failed"
                );
                let status =
                    EmailFeedConnectedAccountStatus::err(src.id, src.name, src.kind, folder, short);
                (status, Vec::new(), goes_on)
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
                goes_on: GoesOn::Again,
            })?;
        let login = open_login(src, &self.keys).map_err(|error| ListFailure {
            error,
            short: system.wording().login_locked,
            goes_on: GoesOn::Again,
        })?;
        items_of(system)
            .map_err(|error| ListFailure {
                error,
                short: "This connected account has no mails or documents.",
                goes_on: GoesOn::Again,
            })?
            .list(&self.connection(src, &login), query)
            .await
            .map_err(|err| ListFailure {
                short: system.explain(&err),
                goes_on: match &err {
                    // Some providers lock an account after a few wrong passwords.
                    ConnectorError::Unavailable(failure)
                        if failure.reason == Reason::LoginRefused =>
                    {
                        GoesOn::No
                    }
                    _ => GoesOn::Again,
                },
                error: err.into(),
            })
    }
}

fn is_missing(error: &ConnectedAccountError) -> bool {
    match error {
        ConnectedAccountError::NotFound(_) => true,
        ConnectedAccountError::Database(error) => error.code() == ErrorCode::NotFound,
        _ => false,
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

/// `error` is for the log, and `short` for the person.
struct ListFailure {
    error: ConnectedAccountError,
    short: &'static str,
    goes_on: GoesOn,
}

/// What the next page does with a connected account.
enum GoesOn {
    No,
    At(Value),
    /// Asks the same again, because this time it failed.
    Again,
}

/// Newest first, and items without a date last.
fn cmp_feed_items(a: &FeedItem, b: &FeedItem) -> Ordering {
    let newest = |hit: &FeedItem| Reverse((hit.item.date, hit.item.order));
    newest(a)
        .cmp(&newest(b))
        .then_with(|| a.connected_account_id.cmp(&b.connected_account_id))
}
