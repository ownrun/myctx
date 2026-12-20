use std::collections::{HashMap, HashSet};
use std::time::Instant;

use anyhow::anyhow;
use chrono::{DateTime, NaiveDate, Utc};
use myctx_core::db::TxContext;
use myctx_core::error::{AppError, McpErrorCode};
use myctx_core::types::AuthUser;
use myctx_core::validated::{AuthScope, UserId};
use sqlx::Row;
use uuid::Uuid;

use super::SourceSyncEngine;
use super::cache::{
    CachedFeedPayload, ExistingDocumentInfo, FeedCacheKey, RawFeedHit, RawFeedHitPayload,
    RawImapMember,
};
use super::types::{
    EmailAttachmentInfo, EmailFeedCounts, EmailFeedHit, EmailFeedOutcome, EmailFeedRequest,
    EmailFeedSourceStatus, EmailImportStatus, EmailThreadMember, GetEmailOutcome, SearchEmailHit,
    SearchEmailsOutcome,
};
use crate::email::{
    ThreadIdMember, compute_external_key, compute_external_key_from_message_id,
    compute_thread_id_for_sorted_members, normalize_message_id_token, normalize_thread_subject,
    parse_rfc5322_with_summary, parse_thread_message_keys_from_header, short_sender_name,
    subject_has_reply_or_forward_prefix,
};
use crate::imap::{ImapSearchHit, ImapSearchRequest, normalize_imap_folder};
use crate::store::{
    PaperlessSourceConfig, SourceConfig, SourceKind, SourceRecord, format_paperless_external_key,
    format_paperless_external_uri, get_user_source, list_dismissed_keys, list_user_sources,
};

const MAX_FEED_CONCURRENT_SOURCES: usize = 4;
const DEFAULT_FEED_LIMIT: usize = 30;
const MAX_FEED_LIMIT: usize = 100;
const MAX_FEED_PER_SOURCE_LIMIT: usize = 50;

struct FeedFilterParams {
    limit: usize,
    folder: Option<String>,
    query: Option<String>,
    from: Option<String>,
    subject: Option<String>,
    since: Option<NaiveDate>,
    before: Option<NaiveDate>,
    unseen_only: bool,
    refresh: bool,
}

impl FeedFilterParams {
    fn from_request(req: &EmailFeedRequest) -> Result<Self, AppError> {
        let limit = if req.limit == 0 {
            DEFAULT_FEED_LIMIT
        } else {
            req.limit.clamp(1, MAX_FEED_LIMIT)
        };
        let folder = trim_non_empty(req.folder.as_deref())
            .as_deref()
            .map(normalize_imap_folder)
            .transpose()?;
        let query = trim_non_empty(req.query.as_deref());
        let from = trim_non_empty(req.from.as_deref());
        let subject = trim_non_empty(req.subject.as_deref());
        if let (Some(s), Some(b)) = (req.since, req.before)
            && s >= b
        {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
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
        source_id: Option<Uuid>,
        kind: Option<SourceKind>,
    ) -> FeedCacheKey {
        FeedCacheKey {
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

/// Batch-lookup caller-visible `context.documents` (1 `with_user_tx`) and per-user
/// `ingest.email_triage` (1 indexed query) for status annotation.
pub async fn resolve_email_statuses(
    engine: &SourceSyncEngine,
    auth: &AuthUser,
    unique_keys: &[String],
) -> Result<(HashMap<String, ExistingDocumentInfo>, HashSet<String>), AppError> {
    if unique_keys.is_empty() {
        return Ok((HashMap::new(), HashSet::new()));
    }

    let existing_map = if auth.scopes.has(AuthScope::ContextRead) {
        let tx_ctx = TxContext::read_only(
            auth.user_id,
            auth.scopes.clone(),
            auth.actor.clone(),
            engine.pools.default_statement_timeout_ms(),
        )
        .with_credential_id(auth.credential_id.clone());
        let keys_for_tx = unique_keys.to_vec();
        engine.pools
            .with_user_tx(&tx_ctx, move |tx| {
                Box::pin(async move {
                    // Not scoped by space on purpose: only the source owner can set these keys
                    // (context.trg_documents_source_key_guard).
                    let rows = sqlx::query(
                        "SELECT
                           id,
                           space,
                           external_key,
                           (archived_at IS NOT NULL) AS archived,
                           CASE WHEN external_key LIKE 'thread:%' THEN left(body, 4096) ELSE NULL END AS thread_header
                         FROM context.documents
                         WHERE external_key = ANY($1)
                         ORDER BY archived_at NULLS FIRST, updated_at DESC",
                    )
                    .bind(&keys_for_tx)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    let mut map: HashMap<String, ExistingDocumentInfo> = HashMap::new();
                    for row in rows {
                        let ek: String = row.get("external_key");
                        map.entry(ek).or_insert_with(|| {
                            let thread_header: Option<String> = row.get("thread_header");
                            let covered_keys = thread_header
                                .as_deref()
                                .map(parse_thread_message_keys_from_header)
                                .unwrap_or_default();
                            ExistingDocumentInfo {
                                id: row.get::<Uuid, _>("id"),
                                space: row.get::<String, _>("space"),
                                archived: row.get::<bool, _>("archived"),
                                covered_keys,
                            }
                        });
                    }
                    Ok(map)
                })
            })
            .await?
    } else {
        HashMap::new()
    };

    let dismissed_set =
        list_dismissed_keys(engine.pools.main_pool(), auth.user_id, unique_keys).await?;

    Ok((existing_map, dismissed_set))
}

impl SourceSyncEngine {
    /// Resolve the effective `EmailImportStatus` for a single `external_key` following strict
    /// precedence: `Imported > Archived > Dismissed > New`.
    pub async fn resolve_single_email_status(
        &self,
        auth: &AuthUser,
        external_key: &str,
    ) -> Result<EmailImportStatus, AppError> {
        let keys = [external_key.to_string()];
        let (existing_map, dismissed_set) = resolve_email_statuses(self, auth, &keys).await?;
        let (status, _, _) =
            classify_email_status(Some(external_key), &existing_map, &dismissed_set);
        Ok(status)
    }

    /// Unified multi-connector live feed (`POST /api/sources/feed`).
    pub async fn fetch_sources_feed(
        &self,
        auth: &AuthUser,
        req: &EmailFeedRequest,
    ) -> Result<EmailFeedOutcome, AppError> {
        self.fetch_email_feed(auth, req).await
    }

    #[allow(clippy::too_many_arguments)]
    fn build_grouped_imap_hits(
        &self,
        owner_user_id: UserId,
        source_id: Uuid,
        source_name: &str,
        folder: String,
        uidvalidity: u32,
        messages: Vec<ImapSearchHit>,
        query_opt: Option<&str>,
        has_search_filter: bool,
        allow_context_read: bool,
        allow_context_write: bool,
    ) -> Vec<RawFeedHit> {
        let fetched_members: Vec<RawImapMember> = messages
            .into_iter()
            .map(|hit| {
                let external_key = hit
                    .message_id
                    .as_deref()
                    .and_then(|m| compute_external_key_from_message_id(source_id, m));
                RawImapMember {
                    folder: folder.clone(),
                    uidvalidity,
                    hit,
                    external_key,
                    matched: has_search_filter,
                }
            })
            .collect();

        let members_for_threading = if has_search_filter {
            let cached_siblings = if allow_context_read {
                let mut cache = self.feed_cache.lock().unwrap_or_else(|e| e.into_inner());
                cache.get_source_context(
                    owner_user_id,
                    source_id,
                    &folder,
                    uidvalidity,
                    Instant::now(),
                )
            } else {
                None
            };
            merge_matched_and_context_members(fetched_members, cached_siblings)
        } else {
            if allow_context_write {
                let mut cache = self.feed_cache.lock().unwrap_or_else(|e| e.into_inner());
                cache.insert_source_context(
                    owner_user_id,
                    source_id,
                    &folder,
                    uidvalidity,
                    fetched_members.clone(),
                    Instant::now(),
                );
            }
            fetched_members
        };

        group_source_imap_members(
            source_id,
            source_name,
            members_for_threading,
            query_opt,
            has_search_filter,
        )
    }

    /// Unified multi-source live feed (`POST /api/sources/feed`) across IMAP and Paperless-ngx.
    ///
    /// - Caches **raw headers/summaries only** in a bounded, tenant-isolated 45s TTL cache
    ///   (skipped on partial source failure; bypassed when `req.refresh == true`).
    /// - Always runs fresh batch annotation from Postgres (`context.documents` + `ingest.email_triage`)
    ///   on every call (cache hit or miss) so imports, archives, and dismiss/undismiss
    ///   are reflected with zero staleness.
    /// - Performs ZERO database writes.
    pub async fn fetch_email_feed(
        &self,
        auth: &AuthUser,
        req: &EmailFeedRequest,
    ) -> Result<EmailFeedOutcome, AppError> {
        let filters = FeedFilterParams::from_request(req)?;
        let selected_sources = match self.resolve_feed_sources(auth, req, &filters).await? {
            FeedSourceSelection::EarlyReturn(outcome) => return Ok(outcome),
            FeedSourceSelection::Sources(sources) => sources,
        };

        let cache_key = filters.cache_key(auth.user_id, req.source_id, req.kind);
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

        // ALWAYS annotate fresh status from Postgres (1 `with_user_tx` + 1 `ingest.email_triage`)
        let unique_keys = collect_unique_lookup_keys(&payload.hits);
        let (existing_map, dismissed_set) =
            resolve_email_statuses(self, auth, &unique_keys).await?;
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
    ) -> Result<FeedSourceSelection, AppError> {
        // Verify ownership BEFORE checking cache when `source_id` is provided (uniform 404).
        let selected_sources: Vec<SourceRecord> = if let Some(source_id) = req.source_id {
            let Some(src) =
                get_user_source(self.pools.main_pool(), auth.user_id, source_id).await?
            else {
                return Err(AppError::tool(McpErrorCode::NotFound, "Source not found."));
            };
            if req.kind.is_some_and(|k| k != src.kind) {
                Vec::new()
            } else if !src.enabled {
                let folder = match &src.config {
                    SourceConfig::Imap(cfg) => {
                        resolve_search_folder(filters.folder.as_deref().unwrap_or(""), &cfg.folders)
                    }
                    SourceConfig::Paperless(_) => String::new(),
                };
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
            list_user_sources(self.pools.main_pool(), auth.user_id)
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

        let per_source_results: Vec<(EmailFeedSourceStatus, Vec<RawFeedHit>, bool)> =
            futures_util::stream::iter(selected_sources)
                .map(|src| async move {
                    match &src.config {
                        SourceConfig::Imap(imap_cfg) => {
                            self.fetch_imap_source_feed_hits(
                                auth,
                                &src,
                                imap_cfg,
                                filters,
                                per_source_limit,
                            )
                            .await
                        }
                        SourceConfig::Paperless(pl_cfg) => {
                            self.fetch_paperless_source_feed_hits(
                                auth,
                                &src,
                                pl_cfg,
                                filters,
                                per_source_limit,
                            )
                            .await
                        }
                    }
                })
                .buffered(MAX_FEED_CONCURRENT_SOURCES)
                .collect()
                .await;

        let mut sources = Vec::with_capacity(per_source_results.len());
        let mut per_source_hits = Vec::with_capacity(per_source_results.len());
        let mut any_source_has_more = false;
        let mut all_sources_ok = true;

        for (status, src_hits, src_more) in per_source_results {
            all_sources_ok &= status.ok;
            any_source_has_more |= src_more;
            sources.push(status);
            per_source_hits.push(src_hits);
        }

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

    async fn fetch_imap_source_feed_hits(
        &self,
        auth: &AuthUser,
        src: &SourceRecord,
        imap_cfg: &crate::store::ImapSourceConfig,
        filters: &FeedFilterParams,
        per_source_limit: usize,
    ) -> (EmailFeedSourceStatus, Vec<RawFeedHit>, bool) {
        let folder =
            resolve_search_folder(filters.folder.as_deref().unwrap_or(""), &imap_cfg.folders);
        let creds = match src
            .endpoint_binding()
            .ok_or_else(|| anyhow!("missing binding"))
            .and_then(|binding| {
                self.cipher.decrypt_for_endpoint(
                    &binding,
                    src.key_version,
                    &src.credentials_enc,
                    &src.credentials_nonce,
                )
            }) {
            Ok(c) => c,
            Err(err) => {
                tracing::warn!(
                    source_id = %src.id,
                    owner_role = %auth.db_role,
                    error = %err,
                    "feed skipped IMAP source due to credential decryption error"
                );
                return (
                    EmailFeedSourceStatus::err(
                        src.id,
                        src.name.clone(),
                        SourceKind::Imap,
                        folder,
                        "Unable to unlock saved mailbox credentials.",
                    ),
                    Vec::new(),
                    false,
                );
            }
        };

        let search_req = ImapSearchRequest {
            folder: folder.clone(),
            query: filters.query.clone(),
            from: filters.from.clone(),
            subject: filters.subject.clone(),
            since: filters.since,
            before: filters.before,
            unseen_only: filters.unseen_only,
            limit: per_source_limit,
        };

        match self
            .transport
            .search_messages(
                imap_cfg,
                &creds,
                &search_req,
                &self.config.sources.allowed_private_hosts,
            )
            .await
        {
            Ok(raw) => {
                let source_has_more = raw.total_matches > raw.messages.len();
                let has_search_filter =
                    filters.query.is_some() || filters.from.is_some() || filters.subject.is_some();
                let grouped_hits = self.build_grouped_imap_hits(
                    auth.user_id,
                    src.id,
                    &src.name,
                    raw.folder.clone(),
                    raw.uidvalidity,
                    raw.messages,
                    filters.query.as_deref(),
                    has_search_filter,
                    !filters.refresh,
                    !filters.unseen_only && filters.since.is_none() && filters.before.is_none(),
                );
                let hit_count = grouped_hits.len();
                (
                    EmailFeedSourceStatus::ok(
                        src.id,
                        src.name.clone(),
                        SourceKind::Imap,
                        raw.folder,
                        raw.uidvalidity,
                        hit_count,
                    ),
                    grouped_hits,
                    source_has_more,
                )
            }
            Err(err) => {
                tracing::warn!(
                    source_id = %src.id,
                    owner_role = %auth.db_role,
                    error = %err,
                    "feed IMAP source fetch failed"
                );
                (
                    EmailFeedSourceStatus::err(
                        src.id,
                        src.name.clone(),
                        SourceKind::Imap,
                        folder,
                        sanitize_feed_source_error(&err),
                    ),
                    Vec::new(),
                    false,
                )
            }
        }
    }

    async fn fetch_paperless_source_feed_hits(
        &self,
        auth: &AuthUser,
        src: &SourceRecord,
        pl_cfg: &PaperlessSourceConfig,
        filters: &FeedFilterParams,
        per_source_limit: usize,
    ) -> (EmailFeedSourceStatus, Vec<RawFeedHit>, bool) {
        let creds = match src
            .paperless_endpoint_binding()
            .ok_or_else(|| anyhow!("missing binding"))
            .and_then(|binding| {
                self.cipher.decrypt_paperless_for_endpoint(
                    &binding,
                    src.key_version,
                    &src.credentials_enc,
                    &src.credentials_nonce,
                )
            }) {
            Ok(c) => c,
            Err(err) => {
                tracing::warn!(
                    source_id = %src.id,
                    owner_role = %auth.db_role,
                    error = %err,
                    "feed skipped Paperless source due to credential decryption error"
                );
                return (
                    EmailFeedSourceStatus::err(
                        src.id,
                        src.name.clone(),
                        SourceKind::Paperless,
                        String::new(),
                        "Unable to unlock saved Paperless credentials.",
                    ),
                    Vec::new(),
                    false,
                );
            }
        };

        match self
            .paperless
            .list_documents(
                pl_cfg,
                &creds,
                filters.query.as_deref(),
                per_source_limit,
                &self.config.sources.allowed_private_hosts,
            )
            .await
        {
            Ok(list) => {
                let raw_hits: Vec<RawFeedHit> = list
                    .documents
                    .into_iter()
                    .filter(|doc| {
                        filters.since.is_none_or(|since| {
                            doc.created.is_none_or(|dt| dt.date_naive() >= since)
                        }) && filters.before.is_none_or(|before| {
                            doc.created.is_none_or(|dt| dt.date_naive() < before)
                        })
                    })
                    .map(|doc| {
                        let external_key = format_paperless_external_key(src.id, doc.doc_id);
                        RawFeedHit {
                            source_id: src.id,
                            source_name: src.name.clone(),
                            payload: RawFeedHitPayload::Paperless(doc),
                            external_key: Some(external_key),
                        }
                    })
                    .collect();
                let hit_count = raw_hits.len();
                (
                    EmailFeedSourceStatus::ok(
                        src.id,
                        src.name.clone(),
                        SourceKind::Paperless,
                        String::new(),
                        0,
                        hit_count,
                    ),
                    raw_hits,
                    list.has_more,
                )
            }
            Err(err) => {
                tracing::warn!(
                    source_id = %src.id,
                    owner_role = %auth.db_role,
                    error = %err,
                    "feed Paperless source fetch failed"
                );
                (
                    EmailFeedSourceStatus::err(
                        src.id,
                        src.name.clone(),
                        SourceKind::Paperless,
                        String::new(),
                        sanitize_paperless_feed_error(&err),
                    ),
                    Vec::new(),
                    false,
                )
            }
        }
    }

    /// Read-only on-demand IMAP search (`EXAMINE` + `BODY.PEEK[HEADER]`), cross-referenced against
    /// caller-visible `context.documents` and per-user `ingest.email_triage` to annotate each hit with
    /// `new` / `imported` / `archived` / `dismissed`.
    pub async fn search_source_emails(
        &self,
        auth: &AuthUser,
        source_id: Uuid,
        req: &ImapSearchRequest,
    ) -> Result<SearchEmailsOutcome, AppError> {
        let (source, imap_cfg, creds) = self.load_enabled_user_source(auth, source_id).await?;
        let mut effective_req = req.clone();
        effective_req.folder = resolve_search_folder(&req.folder, &imap_cfg.folders);
        let raw_result = self
            .transport
            .search_messages(
                &imap_cfg,
                &creds,
                &effective_req,
                &self.config.sources.allowed_private_hosts,
            )
            .await?;

        let query_opt = effective_req
            .query
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let has_search_filter = query_opt.is_some()
            || effective_req
                .from
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
            || effective_req
                .subject
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());

        let grouped_hits = self.build_grouped_imap_hits(
            auth.user_id,
            source.id,
            &source.name,
            raw_result.folder.clone(),
            raw_result.uidvalidity,
            raw_result.messages,
            query_opt,
            has_search_filter,
            true,
            !effective_req.unseen_only
                && effective_req.since.is_none()
                && effective_req.before.is_none(),
        );

        let unique_keys = collect_unique_lookup_keys(&grouped_hits);
        let (existing_map, dismissed_set) =
            resolve_email_statuses(self, auth, &unique_keys).await?;

        let messages = grouped_hits
            .into_iter()
            .filter_map(|raw| {
                annotate_imap_hit(raw.payload, raw.external_key, &existing_map, &dismissed_set)
                    .map(|(_, _, hit)| hit)
            })
            .collect();

        Ok(SearchEmailsOutcome {
            source_id: source.id,
            source_name: source.name,
            folder: raw_result.folder,
            uidvalidity: raw_result.uidvalidity,
            total_matches: raw_result.total_matches,
            messages,
        })
    }

    /// Read-only on-demand preview of a single IMAP message (`EXAMINE` + `BODY.PEEK[]`), verifying
    /// `uidvalidity` and returning clean truncated text, attachment metadata, and import status.
    /// Performs ZERO database writes.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_source_email(
        &self,
        auth: &AuthUser,
        source_id: Uuid,
        folder: &str,
        uid: u32,
        uidvalidity: u32,
        max_body_chars: usize,
    ) -> Result<GetEmailOutcome, AppError> {
        let folder = normalize_imap_folder(folder)?;
        let (source, imap_cfg, creds) = self.load_enabled_user_source(auth, source_id).await?;
        let fetched = self
            .transport
            .fetch_single_message(
                &imap_cfg,
                &creds,
                &folder,
                uid,
                uidvalidity,
                self.config.sources.max_message_bytes,
                &self.config.sources.allowed_private_hosts,
            )
            .await?;

        let max_attachment_bytes = self.max_attachment_bytes();
        let raw_bytes = fetched.raw_rfc822;
        let parsed_opt = tokio::task::spawn_blocking(move || {
            parse_rfc5322_with_summary(&raw_bytes, false, max_attachment_bytes)
        })
        .await
        .map_err(|e| AppError::Internal(anyhow!("email parser task failed: {e}")))?;

        let Some((parsed, att_summaries)) = parsed_opt else {
            return Err(AppError::UnprocessableEntity(
                "Unable to parse RFC 5322 email message.".to_string(),
            ));
        };

        let external_key = compute_external_key(source.id, &parsed);
        let keys = [external_key.clone()];
        let (existing_map, dismissed_set) = resolve_email_statuses(self, auth, &keys).await?;
        let (import_status, existing_document_id, existing_space) =
            classify_email_status(Some(&external_key), &existing_map, &dismissed_set);

        let limit_chars = max_body_chars.clamp(100, 50_000);
        let (body, body_total_chars, body_truncated) =
            truncate_preview_body(&parsed.body_text, limit_chars);

        let attachments = att_summaries
            .into_iter()
            .map(|a| EmailAttachmentInfo {
                filename: a.filename,
                mime_type: a.mime_type,
                size_bytes: a.size_bytes,
                importable: a.importable,
                is_inline: a.is_inline,
            })
            .collect();

        Ok(GetEmailOutcome {
            source_id: source.id,
            source_name: source.name,
            folder: fetched.folder,
            uid: fetched.uid,
            uidvalidity: fetched.uidvalidity,
            from: parsed.from_display,
            to: (!parsed.to_display.is_empty()).then_some(parsed.to_display),
            cc: parsed.cc_display,
            reply_to: parsed.reply_to_display,
            subject: parsed.subject,
            date: parsed.date,
            message_id: parsed.message_id,
            external_key,
            import_status,
            existing_document_id,
            existing_space,
            body,
            body_total_chars,
            body_truncated,
            attachments,
        })
    }
}

pub fn trim_non_empty(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn collect_unique_lookup_keys(hits: &[RawFeedHit]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut keys = Vec::new();
    for h in hits {
        h.collect_lookup_keys(&mut seen, &mut keys);
    }
    keys
}

pub fn cmp_opt_dates_oldest_first(
    a: Option<DateTime<Utc>>,
    b: Option<DateTime<Utc>>,
) -> std::cmp::Ordering {
    match (a, b) {
        (Some(da), Some(db)) => da.cmp(&db),
        (None, Some(_)) => std::cmp::Ordering::Less,
        (Some(_), None) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    }
}

pub fn resolve_search_folder(requested: &str, configured_folders: &[String]) -> String {
    let trimmed = requested.trim();
    if !trimmed.is_empty() {
        return trimmed.to_string();
    }
    configured_folders
        .iter()
        .find(|f| !f.trim().is_empty())
        .map(|f| f.trim().to_string())
        .unwrap_or_else(|| "INBOX".to_string())
}

/// Classify email import status with strict precedence:
/// `context.documents` active -> `Imported` > archived -> `Archived` > `ingest.email_triage` -> `Dismissed` > `New`.
pub fn classify_email_status(
    ext_key: Option<&str>,
    existing_map: &HashMap<String, ExistingDocumentInfo>,
    dismissed_set: &HashSet<String>,
) -> (EmailImportStatus, Option<Uuid>, Option<String>) {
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

/// Deterministic Disjoint-Set (Union-Find) keeping the smaller index as canonical root.
struct UnionFind {
    parent: Vec<usize>,
}

impl UnionFind {
    fn new(len: usize) -> Self {
        Self {
            parent: (0..len).collect(),
        }
    }

    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            self.parent[x] = self.parent[self.parent[x]];
            x = self.parent[x];
        }
        x
    }

    fn union(&mut self, a: usize, b: usize) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return;
        }
        if ra < rb {
            self.parent[rb] = ra;
        } else {
            self.parent[ra] = rb;
        }
    }
}

fn cmp_imap_members_oldest_first(a: &RawImapMember, b: &RawImapMember) -> std::cmp::Ordering {
    cmp_opt_dates_oldest_first(a.hit.date, b.hit.date).then_with(|| a.hit.uid.cmp(&b.hit.uid))
}

fn header_matches_query(hit: &ImapSearchHit, query: &str) -> bool {
    let tokens: Vec<String> = query
        .split_whitespace()
        .map(str::to_lowercase)
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.is_empty() {
        return true;
    }
    let from_l = hit.from.to_lowercase();
    let to_l = hit.to.to_lowercase();
    let subj_l = hit.subject.to_lowercase();
    tokens
        .iter()
        .all(|tok| from_l.contains(tok) || to_l.contains(tok) || subj_l.contains(tok))
}

/// Merge IMAP search-matched members (`matched = true`) with cached recent sibling headers
/// (`matched = false`) for the same source/folder without duplicating UIDs.
pub fn merge_matched_and_context_members(
    matched_members: Vec<RawImapMember>,
    cached_siblings: Option<Vec<RawImapMember>>,
) -> Vec<RawImapMember> {
    let Some(siblings) = cached_siblings else {
        return matched_members;
    };
    let mut seen_uids: HashSet<u32> = matched_members.iter().map(|m| m.hit.uid).collect();
    let mut combined = matched_members;
    for mut sib in siblings {
        if seen_uids.insert(sib.hit.uid) {
            sib.matched = false;
            combined.push(sib);
        }
    }
    combined
}

/// Group IMAP hits for ONE `source_id` using deterministic Union-Find threading:
/// 1. Primary: union messages sharing any normalized `Message-ID`, `In-Reply-To`, or `References` token.
/// 2. Fallback: union messages in the same `source_id` sharing a non-empty `normalize_thread_subject`
///    (`len >= 4`, excluding `"(no subject)"`) AND (at least one has a `Re:`/`Fwd:`/`Fw:`/`Aw:`/`Sv:`
///    prefix OR their dates are within 30 days of each other).
///
/// When `filter_to_matched` is `true`, keeps only threads where at least one member matched
/// (evaluating `query` against member headers in addition to any pre-marked `matched = true` from
/// live IMAP search), preserving all sibling context messages with `matched: false`.
pub fn group_source_imap_members(
    source_id: Uuid,
    source_name: &str,
    mut members: Vec<RawImapMember>,
    query: Option<&str>,
    filter_to_matched: bool,
) -> Vec<RawFeedHit> {
    if members.is_empty() {
        return Vec::new();
    }

    // Sort deterministically before Union-Find so component roots and ordering never depend on
    // IMAP server response order.
    members.sort_by(cmp_imap_members_oldest_first);
    let n = members.len();
    let mut uf = UnionFind::new(n);

    // Pass 1: Primary RFC 5322 Message-ID / In-Reply-To / References unioning.
    let mut token_owner: HashMap<String, usize> = HashMap::new();
    for (idx, member) in members.iter().enumerate() {
        let mut tokens = Vec::with_capacity(2 + member.hit.references.len());
        if let Some(ref mid) = member.hit.message_id
            && let Some(norm) = normalize_message_id_token(mid)
        {
            tokens.push(norm);
        }
        if let Some(ref irt) = member.hit.in_reply_to
            && let Some(norm) = normalize_message_id_token(irt)
        {
            tokens.push(norm);
        }
        for r in &member.hit.references {
            if let Some(norm) = normalize_message_id_token(r) {
                tokens.push(norm);
            }
        }
        for tok in tokens {
            if let Some(&first_idx) = token_owner.get(&tok) {
                uf.union(idx, first_idx);
            } else {
                token_owner.insert(tok, idx);
            }
        }
    }

    // Pass 2: Fallback subject grouping within the same `source_id`.
    let mut subject_buckets: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, member) in members.iter().enumerate() {
        let norm_subj = normalize_thread_subject(&member.hit.subject);
        if norm_subj.chars().count() < 4 || norm_subj == "(no subject)" {
            continue;
        }
        subject_buckets.entry(norm_subj).or_default().push(idx);
    }

    let max_window = chrono::Duration::days(30);
    for bucket in subject_buckets.into_values() {
        if bucket.len() < 2 {
            continue;
        }
        let any_reply_prefix = bucket
            .iter()
            .any(|&idx| subject_has_reply_or_forward_prefix(&members[idx].hit.subject));
        if any_reply_prefix {
            let first = bucket[0];
            for &other in &bucket[1..] {
                uf.union(first, other);
            }
        } else {
            // `members` is already sorted chronologically (`date ASC NULLS FIRST, uid ASC`).
            for pair in bucket.windows(2) {
                let (a, b) = (pair[0], pair[1]);
                if let (Some(da), Some(db)) = (members[a].hit.date, members[b].hit.date)
                    && (db - da) <= max_window
                {
                    uf.union(a, b);
                }
            }
        }
    }

    // Extract connected components while preserving chronological member order.
    let mut components: HashMap<usize, Vec<RawImapMember>> = HashMap::new();
    for (idx, member) in members.into_iter().enumerate() {
        let root = uf.find(idx);
        components.entry(root).or_default().push(member);
    }

    let trimmed_query = query.map(str::trim).filter(|q| !q.is_empty());
    let mut out = Vec::with_capacity(components.len());

    for mut group in components.into_values() {
        group.sort_by(cmp_imap_members_oldest_first);

        if let Some(q) = trimmed_query {
            for m in &mut group {
                if !m.matched && header_matches_query(&m.hit, q) {
                    m.matched = true;
                }
            }
        }

        if filter_to_matched && !group.iter().any(|m| m.matched) {
            continue;
        }

        if group.len() == 1 {
            if let Some(single) = group.into_iter().next() {
                out.push(RawFeedHit {
                    source_id,
                    source_name: source_name.to_string(),
                    payload: RawFeedHitPayload::Imap {
                        folder: single.folder,
                        uidvalidity: single.uidvalidity,
                        hit: single.hit,
                    },
                    external_key: single.external_key,
                });
            }
            continue;
        }

        let id_members: Vec<ThreadIdMember<'_>> = group
            .iter()
            .map(|m| ThreadIdMember {
                message_id: m.hit.message_id.as_deref(),
                in_reply_to: m.hit.in_reply_to.as_deref(),
                references: &m.hit.references,
                external_key: m.external_key.as_deref(),
                subject: &m.hit.subject,
                uid: m.hit.uid,
            })
            .collect();
        let thread_id = compute_thread_id_for_sorted_members(source_id, &id_members);

        let mut participants = Vec::new();
        let mut seen_participants = HashSet::new();
        for m in &group {
            let short = short_sender_name(&m.hit.from);
            if seen_participants.insert(short.to_lowercase()) && participants.len() < 25 {
                participants.push(short);
            }
        }

        let lead_external_key = group.last().and_then(|m| m.external_key.clone());
        out.push(RawFeedHit {
            source_id,
            source_name: source_name.to_string(),
            payload: RawFeedHitPayload::ImapThread {
                thread_id,
                participants,
                members: group,
            },
            external_key: lead_external_key,
        });
    }

    out.sort_by(cmp_raw_feed_hits);
    out
}

/// Group a mixed batch of `RawFeedHit`s strictly within each `source_id`.
/// Paperless documents are NEVER grouped; IMAP messages from different sources are NEVER merged.
/// When `query` is non-empty, builds threads FIRST and retains any thread where at least one
/// member matches (preserving sibling context messages with `matched: false`).
#[allow(dead_code)]
pub fn group_email_threads(hits: Vec<RawFeedHit>, query: Option<&str>) -> Vec<RawFeedHit> {
    let trimmed_query = query.map(str::trim).filter(|q| !q.is_empty());
    let filter_to_matched = trimmed_query.is_some();

    let mut passthrough = Vec::new();
    let mut imap_by_source: HashMap<Uuid, (String, Vec<RawImapMember>)> = HashMap::new();

    for raw in hits {
        match raw.payload {
            RawFeedHitPayload::Imap {
                folder,
                uidvalidity,
                hit,
            } => {
                imap_by_source
                    .entry(raw.source_id)
                    .or_insert_with(|| (raw.source_name.clone(), Vec::new()))
                    .1
                    .push(RawImapMember {
                        folder,
                        uidvalidity,
                        hit,
                        external_key: raw.external_key,
                        matched: false,
                    });
            }
            RawFeedHitPayload::ImapThread { .. } | RawFeedHitPayload::Paperless(_) => {
                passthrough.push(raw);
            }
        }
    }

    let mut out = passthrough;
    for (source_id, (source_name, members)) in imap_by_source {
        out.extend(group_source_imap_members(
            source_id,
            &source_name,
            members,
            trimmed_query,
            filter_to_matched,
        ));
    }
    out.sort_by(cmp_raw_feed_hits);
    out
}

struct AnnotatedThread {
    import_status: EmailImportStatus,
    existing_document_id: Option<Uuid>,
    existing_space: Option<String>,
    members: Vec<EmailThreadMember>,
}

/// Annotate every member of a thread and compute thread-aware aggregate `import_status`:
/// - `New` if any member is `New` (new replies bubble back to `New`!),
/// - else `Imported` if any member is `Imported` (or the thread's `thread_id` exists active in `context.documents`),
/// - else `Dismissed` if all members are `Dismissed`,
/// - else `Archived`.
fn annotate_thread_members(
    thread_id: &str,
    members: &[RawImapMember],
    existing_map: &HashMap<String, ExistingDocumentInfo>,
    dismissed_set: &HashSet<String>,
) -> AnnotatedThread {
    let thread_info = existing_map.get(thread_id);
    let mut annotated_members = Vec::with_capacity(members.len());

    for m in members {
        let (mut m_status, mut m_document_id, mut m_space) =
            classify_email_status(m.external_key.as_deref(), existing_map, dismissed_set);

        if matches!(
            m_status,
            EmailImportStatus::New | EmailImportStatus::Dismissed
        ) && let Some(t_info) = thread_info
        {
            let covered = t_info.covered_keys.is_empty()
                || m.external_key
                    .as_deref()
                    .is_some_and(|k| t_info.covered_keys.contains(k));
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
            uid: m.hit.uid,
            uidvalidity: m.uidvalidity,
            folder: m.folder.clone(),
            from: m.hit.from.clone(),
            subject: m.hit.subject.clone(),
            date: m.hit.date,
            has_attachments: m.hit.has_attachments,
            external_key: m.external_key.clone(),
            import_status: m_status,
            existing_document_id: m_document_id,
            existing_space: m_space,
            matched: m.matched,
        });
    }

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

/// Comparator for ordering feed hits newest-first: `(date DESC NULLS LAST, id DESC, source_id ASC)`.
fn cmp_raw_feed_hits(a: &RawFeedHit, b: &RawFeedHit) -> std::cmp::Ordering {
    match (a.date(), b.date()) {
        (Some(da), Some(db)) => db.cmp(&da),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    }
    .then_with(|| b.sort_id().cmp(&a.sort_id()))
    .then_with(|| a.source_id.cmp(&b.source_id))
}

/// Apply fair per-mailbox quota when merging hits from multiple sources (`source_id` omitted and `N >= 2`):
/// - When `total_hits <= limit` (or single-source mode), sorts all hits by `(date DESC NULLS LAST, uid DESC)` and truncates to `limit`.
/// - Otherwise guarantees each source with hits up to `floor = (limit / N).max(3)` of its newest hits
///   (distributed round-robin newest-first so `limit` is never exceeded even when `floor * N > limit`),
///   fills remaining slots by overall `(date DESC NULLS LAST, uid DESC)`, and sorts the selected `<= limit`
///   hits cleanly by `(date DESC NULLS LAST, uid DESC)`.
pub fn merge_feed_hits_with_fair_quota(
    per_source_hits: Vec<Vec<RawFeedHit>>,
    limit: usize,
    apply_fair_quota: bool,
) -> (Vec<RawFeedHit>, bool) {
    let total_hits: usize = per_source_hits.iter().map(Vec::len).sum();
    if !apply_fair_quota || total_hits <= limit {
        let mut all = Vec::with_capacity(total_hits);
        for src_hits in per_source_hits {
            all.extend(src_hits);
        }
        all.sort_by(cmp_raw_feed_hits);
        let truncated = all.len() > limit;
        if truncated {
            all.truncate(limit);
        }
        return (all, truncated);
    }

    let source_count = per_source_hits.len().max(1);
    let floor = (limit / source_count).max(3);

    let mut queues: Vec<std::collections::VecDeque<RawFeedHit>> = per_source_hits
        .into_iter()
        .filter(|v| !v.is_empty())
        .map(|mut v| {
            v.sort_by(cmp_raw_feed_hits);
            std::collections::VecDeque::from(v)
        })
        .collect();

    queues.sort_by(|a, b| cmp_raw_feed_hits(&a[0], &b[0]));

    let mut selected = Vec::with_capacity(limit);

    // Phase 1: fair per-source floor (up to `floor` newest hits per source).
    for _ in 0..floor {
        if selected.len() >= limit {
            break;
        }
        for q in &mut queues {
            if selected.len() >= limit {
                break;
            }
            if let Some(hit) = q.pop_front() {
                selected.push(hit);
            }
        }
    }

    // Phase 2: fill remaining slots by overall `(date DESC NULLS LAST, uid DESC)`.
    if selected.len() < limit {
        let mut remainder: Vec<RawFeedHit> = queues.into_iter().flatten().collect();
        remainder.sort_by(cmp_raw_feed_hits);
        let needed = limit - selected.len();
        selected.extend(remainder.into_iter().take(needed));
    }

    // Phase 3: sort final selected hits by `(date DESC NULLS LAST, uid DESC)`.
    selected.sort_by(cmp_raw_feed_hits);
    (selected, true)
}

fn annotate_imap_hit(
    payload: RawFeedHitPayload,
    external_key: Option<String>,
    existing_map: &HashMap<String, ExistingDocumentInfo>,
    dismissed_set: &HashSet<String>,
) -> Option<(String, u32, SearchEmailHit)> {
    match payload {
        RawFeedHitPayload::Imap {
            folder,
            uidvalidity,
            hit,
        } => {
            let (import_status, existing_document_id, existing_space) =
                classify_email_status(external_key.as_deref(), existing_map, dismissed_set);
            Some((
                folder,
                uidvalidity,
                SearchEmailHit {
                    uid: hit.uid,
                    from: hit.from,
                    to: hit.to,
                    subject: hit.subject,
                    date: hit.date,
                    message_id: hit.message_id,
                    size_bytes: hit.size_bytes,
                    unseen: hit.unseen,
                    has_attachments: hit.has_attachments,
                    external_key,
                    import_status,
                    existing_document_id,
                    existing_space,
                    thread_id: None,
                    thread_count: 1,
                    thread_participants: Vec::new(),
                    thread_messages: Vec::new(),
                },
            ))
        }
        RawFeedHitPayload::ImapThread {
            thread_id,
            participants,
            members,
        } => {
            let annotated =
                annotate_thread_members(&thread_id, &members, existing_map, dismissed_set);
            let lead = members.last()?;
            let any_unseen = members.iter().any(|m| m.hit.unseen);
            let any_attachments = members.iter().any(|m| m.hit.has_attachments);
            let thread_count = annotated.members.len();
            Some((
                lead.folder.clone(),
                lead.uidvalidity,
                SearchEmailHit {
                    uid: lead.hit.uid,
                    from: lead.hit.from.clone(),
                    to: lead.hit.to.clone(),
                    subject: lead.hit.subject.clone(),
                    date: lead.hit.date,
                    message_id: lead.hit.message_id.clone(),
                    size_bytes: lead.hit.size_bytes,
                    unseen: any_unseen,
                    has_attachments: any_attachments,
                    external_key: lead.external_key.clone(),
                    import_status: annotated.import_status,
                    existing_document_id: annotated.existing_document_id,
                    existing_space: annotated.existing_space,
                    thread_id: Some(thread_id),
                    thread_count,
                    thread_participants: participants,
                    thread_messages: annotated.members,
                },
            ))
        }
        RawFeedHitPayload::Paperless(_) => None,
    }
}

/// Annotate merged raw feed hits against live Postgres status maps and compute per-source
/// `hit_count` and `new_count` alongside overall `EmailFeedCounts`.
pub fn annotate_feed_payload(
    mut sources: Vec<EmailFeedSourceStatus>,
    hits: Vec<RawFeedHit>,
    existing_map: &HashMap<String, ExistingDocumentInfo>,
    dismissed_set: &HashSet<String>,
) -> (
    Vec<EmailFeedSourceStatus>,
    EmailFeedCounts,
    Vec<EmailFeedHit>,
) {
    let mut counts = EmailFeedCounts::default();
    let mut hit_count_by_source: HashMap<Uuid, usize> = HashMap::new();
    let mut new_count_by_source: HashMap<Uuid, usize> = HashMap::new();
    let mut messages = Vec::with_capacity(hits.len());

    for raw in hits {
        let hit = match raw.payload {
            RawFeedHitPayload::Paperless(doc) => {
                let (import_status, existing_document_id, existing_space) =
                    classify_email_status(raw.external_key.as_deref(), existing_map, dismissed_set);
                let external_uri = format_paperless_external_uri(doc.doc_id);
                EmailFeedHit {
                    source_id: raw.source_id,
                    source_name: raw.source_name,
                    kind: SourceKind::Paperless,
                    folder: String::new(),
                    uidvalidity: 0,
                    uid: 0,
                    from: doc.correspondent.clone().unwrap_or_default(),
                    to: String::new(),
                    subject: doc.title,
                    date: doc.created,
                    message_id: None,
                    size_bytes: 0,
                    unseen: false,
                    has_attachments: true,
                    external_key: raw.external_key,
                    import_status,
                    existing_document_id,
                    existing_space,
                    doc_id: Some(doc.doc_id),
                    correspondent: doc.correspondent,
                    document_type: doc.document_type,
                    paperless_tags: Some(doc.tags),
                    original_file_name: doc.original_file_name,
                    external_uri: Some(external_uri),
                    archive_serial_number: doc.archive_serial_number,
                    thread_id: None,
                    thread_count: 1,
                    thread_participants: Vec::new(),
                    thread_messages: Vec::new(),
                }
            }
            imap_payload => {
                let Some((folder, uidvalidity, hit)) =
                    annotate_imap_hit(imap_payload, raw.external_key, existing_map, dismissed_set)
                else {
                    continue;
                };
                EmailFeedHit {
                    source_id: raw.source_id,
                    source_name: raw.source_name,
                    kind: SourceKind::Imap,
                    folder,
                    uidvalidity,
                    uid: hit.uid,
                    from: hit.from,
                    to: hit.to,
                    subject: hit.subject,
                    date: hit.date,
                    message_id: hit.message_id,
                    size_bytes: hit.size_bytes,
                    unseen: hit.unseen,
                    has_attachments: hit.has_attachments,
                    external_key: hit.external_key,
                    import_status: hit.import_status,
                    existing_document_id: hit.existing_document_id,
                    existing_space: hit.existing_space,
                    doc_id: None,
                    correspondent: None,
                    document_type: None,
                    paperless_tags: None,
                    original_file_name: None,
                    external_uri: None,
                    archive_serial_number: None,
                    thread_id: hit.thread_id,
                    thread_count: hit.thread_count,
                    thread_participants: hit.thread_participants,
                    thread_messages: hit.thread_messages,
                }
            }
        };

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
    }

    for src_status in &mut sources {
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
    }

    (sources, counts, messages)
}

/// Compute day-granular IMAP `BEFORE` pagination cursor (`next_before`, `has_more`).
/// Guarantees strict monotonic progress (`oldest_date < requested_before`) so pagination can never loop.
pub fn compute_feed_pagination(
    dates: impl IntoIterator<Item = Option<DateTime<Utc>>>,
    requested_before: Option<NaiveDate>,
    more_available: bool,
) -> (Option<NaiveDate>, bool) {
    if !more_available {
        return (None, false);
    }
    let Some(oldest_date) = dates.into_iter().flatten().map(|dt| dt.date_naive()).min() else {
        return (None, false);
    };
    if requested_before.is_some_and(|b| oldest_date >= b) {
        return (None, false);
    }
    (Some(oldest_date), true)
}

/// Map per-source IMAP errors to safe, non-leaky human-readable messages for `EmailFeedSourceStatus.error`.
/// Never exposes credentials, private IP addresses, raw IMAP transcripts, or SQL errors.
pub fn sanitize_feed_source_error(err: &AppError) -> String {
    match err {
        AppError::ServiceUnavailable(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("timed out") || lower.contains("timeout") {
                "Connection timed out.".to_string()
            } else if lower.contains("authentication")
                || lower.contains("login")
                || lower.contains("credentials")
                || lower.contains("unauthorized")
            {
                "Authentication failed. Check mailbox credentials in Settings.".to_string()
            } else if lower.contains("tls")
                || lower.contains("certificate")
                || lower.contains("handshake")
            {
                "TLS connection failed.".to_string()
            } else {
                "Unable to connect to IMAP server.".to_string()
            }
        }
        AppError::BadRequest(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("folder") || lower.contains("mailbox") {
                "Mailbox folder could not be opened.".to_string()
            } else {
                "Invalid search filter for this mailbox.".to_string()
            }
        }
        AppError::NotFound(_) => "Mailbox folder not found.".to_string(),
        AppError::Conflict(_) => "Mailbox state changed; retry refresh.".to_string(),
        _ => "Temporarily unable to read this mailbox.".to_string(),
    }
}

/// Map per-source Paperless-ngx errors to safe, non-leaky messages for `EmailFeedSourceStatus.error`.
fn sanitize_paperless_feed_error(err: &AppError) -> String {
    match err {
        AppError::ServiceUnavailable(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("timed out") || lower.contains("timeout") {
                "Paperless-ngx connection timed out.".to_string()
            } else if lower.contains("401") || lower.contains("403") || lower.contains("token") {
                "Paperless-ngx rejected the API token. Check credentials in Settings.".to_string()
            } else if lower.contains("redirect") {
                "Paperless-ngx returned a redirect. Use the canonical server URL in Settings."
                    .to_string()
            } else {
                "Unable to connect to Paperless-ngx server.".to_string()
            }
        }
        AppError::PayloadTooLarge(_) => "Paperless-ngx response exceeded size limit.".to_string(),
        _ => "Temporarily unable to read this Paperless-ngx server.".to_string(),
    }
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
