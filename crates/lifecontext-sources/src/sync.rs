use std::collections::{HashMap, HashSet};
use std::io::Cursor;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, NaiveDate, Utc};
use lifecontext_core::config::Config;
use lifecontext_core::db::{DbPools, TxContext};
use lifecontext_core::error::{AppError, McpErrorCode};
use lifecontext_core::types::{AuthUser, BlobStore};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sqlx::{Connection as _, Row};
use tokio::sync::{Notify, watch};
use uuid::Uuid;

use crate::crypto::{ImapCredentials, PaperlessCredentials, SourceCipher};
use crate::email::{
    AttachmentSelection, ParseEmailWithSelectionError, ParsedEmail, PreparedEmailItem,
    compute_external_key, compute_external_key_from_message_id, parse_rfc5322,
    parse_rfc5322_with_selection, parse_rfc5322_with_summary, prepare_email_item,
    prepare_email_item_for_import,
};
use crate::imap::{
    ImapSearchHit, ImapSearchRequest, ImapTransport, LiveImapTransport, normalize_imap_folder,
};
use crate::paperless::{
    LivePaperlessTransport, PaperlessDocumentSummary, PaperlessTestResult, PaperlessTransport,
    prepare_paperless_item_for_import,
};
use crate::store::{
    self, AuditEvent, PaperlessSourceConfig, SourceAuditAction, SourceAuditActor, SourceAuditMeta,
    SourceConfig, SourceKind, SourceRecord, dismiss_triage_key_with_audit,
    format_paperless_external_key, format_paperless_external_uri, get_enabled_source_for_sync,
    get_imap_cursor, get_user_source, insert_audit_event, list_all_enabled_sources,
    list_dismissed_keys, list_due_sources, list_user_sources, record_sync_error,
    record_sync_success, undismiss_email, undismiss_triage_key, undismiss_triage_key_with_audit,
    upsert_imap_cursor, validate_paperless_doc_id,
};

const MAX_INLINE_BYTEA_BYTES: u64 = 26_214_400;
const MAX_FEED_CONCURRENT_SOURCES: usize = 4;
const DEFAULT_FEED_LIMIT: usize = 30;
const MAX_FEED_LIMIT: usize = 100;
const MAX_FEED_PER_SOURCE_LIMIT: usize = 50;
const FEED_CACHE_TTL: Duration = Duration::from_secs(45);
const FEED_CACHE_MAX_GLOBAL: usize = 64;
const FEED_CACHE_MAX_PER_OWNER: usize = 16;
const MAX_ATTACHMENT_INDICES: usize = 64;

/// Caller attribution passed to `SourceSyncEngine` for `ingest.audit_log`.
#[derive(Debug, Clone, Copy)]
pub struct SyncAuditContext<'a> {
    pub actor: SourceAuditActor<'a>,
    pub auth_key_id: Option<&'a str>,
    pub session_jti: Option<&'a str>,
}

/// Summary returned after syncing one email source.
#[derive(Debug, Clone)]
pub struct SyncOutcome {
    pub source_id: Uuid,
    pub source_name: String,
    pub owner_role: String,
    pub fetched_messages: u32,
    pub imported_items: u32,
    pub attached_files: u32,
    pub skipped_filtered: u32,
    pub skipped_oversized: u32,
}

/// Import status of an IMAP message relative to the caller's visible `context.items`
/// and per-user `ingest.email_triage` (`Imported > Archived > Dismissed > New`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailImportStatus {
    New,
    Imported,
    Archived,
    Dismissed,
}

impl EmailImportStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Imported => "imported",
            Self::Archived => "archived",
            Self::Dismissed => "dismissed",
        }
    }
}

/// Annotated search hit returned by `SourceSyncEngine::search_source_emails`.
#[derive(Debug, Clone, Serialize)]
pub struct SearchEmailHit {
    pub uid: u32,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub date: Option<DateTime<Utc>>,
    pub message_id: Option<String>,
    pub size_bytes: u32,
    pub unseen: bool,
    pub has_attachments: bool,
    pub external_key: Option<String>,
    pub import_status: EmailImportStatus,
    pub existing_item_id: Option<Uuid>,
    pub existing_space: Option<String>,
}

/// Result returned by `SourceSyncEngine::search_source_emails`.
#[derive(Debug, Clone, Serialize)]
pub struct SearchEmailsOutcome {
    pub source_id: Uuid,
    pub source_name: String,
    pub folder: String,
    pub uidvalidity: u32,
    pub total_matches: usize,
    pub messages: Vec<SearchEmailHit>,
}

/// Request parameters for `SourceSyncEngine::fetch_email_feed` / `fetch_sources_feed`.
#[derive(Clone, Default)]
pub struct EmailFeedRequest {
    pub source_id: Option<Uuid>,
    pub kind: Option<SourceKind>,
    pub folder: Option<String>,
    pub query: Option<String>,
    pub from: Option<String>,
    pub subject: Option<String>,
    pub since: Option<NaiveDate>,
    pub before: Option<NaiveDate>,
    pub unseen_only: bool,
    pub limit: usize,
    pub refresh: bool,
}

impl std::fmt::Debug for EmailFeedRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailFeedRequest")
            .field("source_id", &self.source_id)
            .field("kind", &self.kind)
            .field("folder", &self.folder)
            .field("query", &self.query.as_ref().map(|_| "[REDACTED]"))
            .field("from", &self.from.as_ref().map(|_| "[REDACTED]"))
            .field("subject", &self.subject.as_ref().map(|_| "[REDACTED]"))
            .field("since", &self.since)
            .field("before", &self.before)
            .field("unseen_only", &self.unseen_only)
            .field("limit", &self.limit)
            .field("refresh", &self.refresh)
            .finish()
    }
}

/// Per-source outcome reported in `EmailFeedOutcome.sources`.
#[derive(Debug, Clone, Serialize)]
pub struct EmailFeedSourceStatus {
    pub source_id: Uuid,
    pub source_name: String,
    pub kind: SourceKind,
    pub folder: String,
    pub uidvalidity: u32,
    pub ok: bool,
    pub error: Option<String>,
    pub hit_count: usize,
    pub new_count: usize,
}

/// Status breakdown across returned `EmailFeedOutcome.messages`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct EmailFeedCounts {
    pub new: usize,
    pub imported: usize,
    pub dismissed: usize,
    pub archived: usize,
    pub total: usize,
}

/// One unified feed row across IMAP email and Paperless-ngx connectors.
#[derive(Debug, Clone, Serialize)]
pub struct EmailFeedHit {
    pub source_id: Uuid,
    pub source_name: String,
    pub kind: SourceKind,
    pub folder: String,
    pub uidvalidity: u32,
    pub uid: u32,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub date: Option<DateTime<Utc>>,
    pub message_id: Option<String>,
    pub size_bytes: u32,
    pub unseen: bool,
    pub has_attachments: bool,
    pub external_key: Option<String>,
    pub import_status: EmailImportStatus,
    pub existing_item_id: Option<Uuid>,
    pub existing_space: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doc_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correspondent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paperless_tags: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_file_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive_serial_number: Option<i64>,
}

/// Unified multi-mailbox live email feed response returned by `SourceSyncEngine::fetch_email_feed`.
#[derive(Debug, Clone, Serialize)]
pub struct EmailFeedOutcome {
    pub cached: bool,
    pub sources: Vec<EmailFeedSourceStatus>,
    pub counts: EmailFeedCounts,
    pub messages: Vec<EmailFeedHit>,
    pub next_before: Option<NaiveDate>,
    pub has_more: bool,
}

/// Read-only attachment summary returned by `SourceSyncEngine::get_source_email`.
#[derive(Debug, Clone, Serialize)]
pub struct EmailAttachmentInfo {
    pub filename: String,
    pub mime_type: String,
    pub size_bytes: usize,
    pub importable: bool,
    pub is_inline: bool,
}

/// Full read-only preview returned by `SourceSyncEngine::get_source_email` (zero DB writes).
#[derive(Debug, Clone, Serialize)]
pub struct GetEmailOutcome {
    pub source_id: Uuid,
    pub source_name: String,
    pub folder: String,
    pub uid: u32,
    pub uidvalidity: u32,
    pub from: String,
    pub to: Option<String>,
    pub cc: Option<String>,
    pub reply_to: Option<String>,
    pub subject: String,
    pub date: Option<DateTime<Utc>>,
    pub message_id: Option<String>,
    pub external_key: String,
    pub import_status: EmailImportStatus,
    pub existing_item_id: Option<Uuid>,
    pub existing_space: Option<String>,
    pub body: String,
    pub body_total_chars: usize,
    pub body_truncated: bool,
    pub attachments: Vec<EmailAttachmentInfo>,
}

/// Input parameters for `SourceSyncEngine::import_source_email`.
#[derive(Debug, Clone)]
pub struct ImportEmailRequest {
    pub source_id: Uuid,
    pub folder: String,
    pub uid: u32,
    pub uidvalidity: u32,
    /// Target space or active circle (defaults to `auth.db_role` if `None`).
    pub space: Option<String>,
    /// Optional title override (defaults to email subject).
    pub title: Option<String>,
    /// Extra lowercase tags merged with source defaults, matching rules, and `"email"`.
    pub tags: Vec<String>,
    /// Whether to save safe PDF/image attachments into `vault.files` (defaults to `true` if `None`).
    pub save_attachments: Option<bool>,
    /// Optional 0-based attachment indices (matching `GetEmailOutcome.attachments`) to import selectively.
    /// When `Some`, imports only the attachments at those indices (`Some(vec![])` imports none);
    /// when `None`, preserves existing `save_attachments` behavior.
    pub attachment_indices: Option<Vec<usize>>,
    /// Optional target item UUID to link via `context.item_links` (`from_id = email_item, to_id = link_to_id`).
    pub link_to_id: Option<Uuid>,
    /// Link relation slug when `link_to_id` is set (defaults to `"related_to"`).
    pub link_relation: Option<String>,
    /// Optional short note on the created link when `link_to_id` is set (max 500 chars).
    pub link_note: Option<String>,
    /// Audit reason recorded in `context.audit_log`.
    pub reason: String,
}

/// Outcome classification returned by `SourceSyncEngine::import_source_email`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportEmailStatus {
    Created,
    Existing,
    ArchivedSkip,
}

impl ImportEmailStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Existing => "existing",
            Self::ArchivedSkip => "archived_skip",
        }
    }
}

/// Result returned by `SourceSyncEngine::import_source_email`.
#[derive(Debug, Clone, Serialize)]
pub struct ImportEmailOutcome {
    pub outcome: ImportEmailStatus,
    pub item_id: Uuid,
    pub space: String,
    pub title: String,
    pub external_key: String,
    pub attachments_saved: u32,
    pub link_added: bool,
}

/// Read-only preview returned by `SourceSyncEngine::preview_paperless_document` (zero DB writes).
#[derive(Debug, Clone, Serialize)]
pub struct PaperlessPreviewOutcome {
    pub source_id: Uuid,
    pub source_name: String,
    pub doc_id: u64,
    pub title: String,
    pub correspondent: Option<String>,
    pub document_type: Option<String>,
    pub tags: Vec<String>,
    pub created: Option<DateTime<Utc>>,
    pub archive_serial_number: Option<i64>,
    pub original_file_name: Option<String>,
    pub external_key: String,
    pub external_uri: String,
    pub default_save_pdf: bool,
    pub import_status: EmailImportStatus,
    pub existing_item_id: Option<Uuid>,
    pub existing_space: Option<String>,
    pub content: String,
    pub content_total_chars: usize,
    pub content_truncated: bool,
}

/// Input parameters for `SourceSyncEngine::import_paperless_document`.
#[derive(Debug, Clone)]
pub struct ImportPaperlessRequest {
    pub source_id: Uuid,
    pub doc_id: u64,
    pub space: Option<String>,
    pub title: Option<String>,
    pub tags: Vec<String>,
    pub save_pdf: Option<bool>,
    pub link_to_id: Option<Uuid>,
    pub link_relation: Option<String>,
    pub link_note: Option<String>,
    pub reason: String,
}

/// Result returned by `SourceSyncEngine::import_paperless_document`.
#[derive(Debug, Clone, Serialize)]
pub struct ImportPaperlessOutcome {
    pub outcome: ImportEmailStatus,
    pub item_id: Uuid,
    pub space: String,
    pub title: String,
    pub external_key: String,
    pub external_uri: String,
    pub pdf_saved: bool,
    pub attachments_saved: u32,
    pub link_added: bool,
}

/// Result returned by `SourceSyncEngine::dismiss_paperless_document` / `undismiss_paperless_document`.
#[derive(Debug, Clone, Serialize)]
pub struct PaperlessTriageOutcome {
    pub source_id: Uuid,
    pub doc_id: u64,
    pub external_key: String,
    pub import_status: EmailImportStatus,
}

/// Summary of one recently imported email returned by `query_source_import_stats`.
#[derive(Debug, Clone, Serialize)]
pub struct SourceImportedEmailSummary {
    pub id: Uuid,
    pub title: String,
    pub space: String,
    pub updated_at: DateTime<Utc>,
    pub link_count: i64,
}

/// Per-source import counts and recent items returned by `query_source_import_stats`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SourceImportStats {
    pub imported_count: i64,
    pub recent_imported: Vec<SourceImportedEmailSummary>,
}

/// RAII guard for per-source single-flight locking inside this process.
/// Because `in_flight` uses `std::sync::Mutex`, dropping this guard on cancellation,
/// timeout, or panic synchronously releases `id` and never wedges the source.
struct InFlightGuard<'a> {
    set: &'a Mutex<HashSet<Uuid>>,
    id: Uuid,
}

impl<'a> InFlightGuard<'a> {
    fn try_acquire(set: &'a Mutex<HashSet<Uuid>>, id: Uuid) -> Option<Self> {
        let mut guard = set.lock().unwrap_or_else(|e| e.into_inner());
        if guard.insert(id) {
            Some(Self { set, id })
        } else {
            None
        }
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.set.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&self.id);
    }
}

/// Cross-process PostgreSQL session advisory lock guard preventing races between
/// `lifecontext-mcp serve` and `lifecontext-mcp sync-sources` for the same source.
struct PgAdvisoryLockGuard {
    conn: Option<sqlx::pool::PoolConnection<sqlx::Postgres>>,
    key: i64,
}

impl PgAdvisoryLockGuard {
    async fn try_acquire(pool: &sqlx::PgPool, source_id: Uuid) -> Result<Option<Self>> {
        let key = advisory_lock_key(source_id);
        let mut conn = pool
            .acquire()
            .await
            .context("failed acquiring DB connection for source sync advisory lock")?;
        let acquired: bool = sqlx::query_scalar("SELECT pg_catalog.pg_try_advisory_lock($1)")
            .bind(key)
            .fetch_one(&mut *conn)
            .await
            .context("failed executing pg_try_advisory_lock")?;
        if acquired {
            Ok(Some(Self {
                conn: Some(conn),
                key,
            }))
        } else {
            Ok(None)
        }
    }

    async fn release(mut self) {
        if let Some(mut conn) = self.conn.take() {
            let unlocked =
                sqlx::query_scalar::<_, bool>("SELECT pg_catalog.pg_advisory_unlock($1)")
                    .bind(self.key)
                    .fetch_one(&mut *conn)
                    .await
                    .unwrap_or(false);
            if !unlocked {
                // Never return a connection with a potentially held advisory lock to the pool.
                let _ = conn.close().await;
            }
        }
    }
}

impl Drop for PgAdvisoryLockGuard {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            // Cancelled or panicked before `release().await`: detach from the pool immediately
            // and close the backend asynchronously so Postgres drops the session advisory lock.
            let detached = conn.detach();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = detached.close().await;
                });
            }
        }
    }
}

fn advisory_lock_key(source_id: Uuid) -> i64 {
    let mut hasher = Sha256::new();
    hasher.update(b"lifecontext:source_sync:");
    hasher.update(source_id.as_bytes());
    let digest = hasher.finalize();
    i64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

enum EmailPreflight {
    AlreadyExists,
    ReadyToInsert { can_access_vault: bool },
}

enum StagedAttachment {
    Blob {
        filename: String,
        mime_type: &'static str,
        external_uri: String,
        checksum: String,
    },
    Inline {
        filename: String,
        mime_type: &'static str,
        bytes: Vec<u8>,
        checksum: String,
    },
}

struct UpsertEmailResult {
    inserted: bool,
    attached_files: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FeedCacheKey {
    owner_role: String,
    source_id: Option<Uuid>,
    kind: Option<SourceKind>,
    folder: Option<String>,
    query: Option<String>,
    from: Option<String>,
    subject: Option<String>,
    since: Option<NaiveDate>,
    before: Option<NaiveDate>,
    unseen_only: bool,
    limit: usize,
}

#[derive(Debug, Clone)]
enum RawFeedHitPayload {
    Imap {
        folder: String,
        uidvalidity: u32,
        hit: ImapSearchHit,
    },
    Paperless(PaperlessDocumentSummary),
}

/// Raw feed header hit stored inside the bounded in-memory feed cache (never bodies, credentials,
/// or stale `import_status` annotations).
#[derive(Debug, Clone)]
struct RawFeedHit {
    source_id: Uuid,
    source_name: String,
    payload: RawFeedHitPayload,
    external_key: Option<String>,
}

impl RawFeedHit {
    fn date(&self) -> Option<DateTime<Utc>> {
        match &self.payload {
            RawFeedHitPayload::Imap { hit, .. } => hit.date,
            RawFeedHitPayload::Paperless(doc) => doc.created,
        }
    }

    fn sort_id(&self) -> u64 {
        match &self.payload {
            RawFeedHitPayload::Imap { hit, .. } => u64::from(hit.uid),
            RawFeedHitPayload::Paperless(doc) => doc.doc_id,
        }
    }
}

#[derive(Debug, Clone)]
struct CachedFeedPayload {
    sources: Vec<EmailFeedSourceStatus>,
    hits: Vec<RawFeedHit>,
    any_source_has_more: bool,
    truncated_by_limit: bool,
}

struct CachedFeedEntry {
    payload: CachedFeedPayload,
    inserted_at: Instant,
    last_used_seq: u64,
}

/// Bounded, tenant-isolated in-memory TTL cache storing raw IMAP header hits ONLY.
/// Evicts expired entries first, enforces per-owner fairness cap (`max_per_owner`),
/// and bounds total global memory (`max_global`) via LRU eviction.
struct FeedHeaderCache {
    ttl: Duration,
    max_global: usize,
    max_per_owner: usize,
    seq: u64,
    entries: HashMap<FeedCacheKey, CachedFeedEntry>,
}

impl FeedHeaderCache {
    fn new(ttl: Duration, max_global: usize, max_per_owner: usize) -> Self {
        Self {
            ttl,
            max_global: max_global.max(1),
            max_per_owner: max_per_owner.max(1),
            seq: 0,
            entries: HashMap::new(),
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn purge_expired(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.entries
            .retain(|_, entry| now.saturating_duration_since(entry.inserted_at) < ttl);
    }

    fn get(&mut self, key: &FeedCacheKey, now: Instant) -> Option<CachedFeedPayload> {
        let is_fresh = self
            .entries
            .get(key)
            .is_some_and(|e| now.saturating_duration_since(e.inserted_at) < self.ttl);
        if !is_fresh {
            self.entries.remove(key);
            return None;
        }
        let next_seq = self.next_seq();
        let entry = self.entries.get_mut(key)?;
        entry.last_used_seq = next_seq;
        Some(entry.payload.clone())
    }

    fn insert(&mut self, key: FeedCacheKey, payload: CachedFeedPayload, now: Instant) {
        self.purge_expired(now);
        let next_seq = self.next_seq();

        if let Some(existing) = self.entries.get_mut(&key) {
            existing.payload = payload;
            existing.inserted_at = now;
            existing.last_used_seq = next_seq;
            return;
        }

        // Enforce per-owner fairness cap by evicting that owner's own LRU entry first.
        while self
            .entries
            .keys()
            .filter(|k| k.owner_role == key.owner_role)
            .count()
            >= self.max_per_owner
        {
            let victim = self
                .entries
                .iter()
                .filter(|(k, _)| k.owner_role == key.owner_role)
                .min_by_key(|(_, e)| e.last_used_seq)
                .map(|(k, _)| k.clone());
            match victim {
                Some(v) => {
                    self.entries.remove(&v);
                }
                None => break,
            }
        }

        // Enforce global cap via global LRU eviction.
        while self.entries.len() >= self.max_global {
            let victim = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_used_seq)
                .map(|(k, _)| k.clone());
            match victim {
                Some(v) => {
                    self.entries.remove(&v);
                }
                None => break,
            }
        }

        self.entries.insert(
            key,
            CachedFeedEntry {
                payload,
                inserted_at: now,
                last_used_seq: next_seq,
            },
        );
    }

    fn invalidate_owner(&mut self, owner_role: &str) {
        self.entries.retain(|k, _| k.owner_role != owner_role);
    }
}

/// Coordinates per-user connector syncing and on-demand feeds/imports (IMAP & Paperless-ngx).
pub struct SourceSyncEngine {
    config: Arc<Config>,
    pools: DbPools,
    blobs: Arc<dyn BlobStore>,
    cipher: Arc<SourceCipher>,
    transport: Arc<dyn ImapTransport>,
    paperless: Arc<dyn PaperlessTransport>,
    in_flight: Mutex<HashSet<Uuid>>,
    feed_cache: Mutex<FeedHeaderCache>,
    wake: Notify,
}

impl SourceSyncEngine {
    pub fn new(
        config: Arc<Config>,
        pools: DbPools,
        blobs: Arc<dyn BlobStore>,
        cipher: Arc<SourceCipher>,
    ) -> Self {
        Self::with_transports(
            config,
            pools,
            blobs,
            cipher,
            Arc::new(LiveImapTransport),
            Arc::new(LivePaperlessTransport),
        )
    }

    pub fn with_transport(
        config: Arc<Config>,
        pools: DbPools,
        blobs: Arc<dyn BlobStore>,
        cipher: Arc<SourceCipher>,
        transport: Arc<dyn ImapTransport>,
    ) -> Self {
        Self::with_transports(
            config,
            pools,
            blobs,
            cipher,
            transport,
            Arc::new(LivePaperlessTransport),
        )
    }

    pub fn with_transports(
        config: Arc<Config>,
        pools: DbPools,
        blobs: Arc<dyn BlobStore>,
        cipher: Arc<SourceCipher>,
        transport: Arc<dyn ImapTransport>,
        paperless: Arc<dyn PaperlessTransport>,
    ) -> Self {
        Self {
            config,
            pools,
            blobs,
            cipher,
            transport,
            paperless,
            in_flight: Mutex::new(HashSet::new()),
            feed_cache: Mutex::new(FeedHeaderCache::new(
                FEED_CACHE_TTL,
                FEED_CACHE_MAX_GLOBAL,
                FEED_CACHE_MAX_PER_OWNER,
            )),
            wake: Notify::new(),
        }
    }

    /// Purge all cached raw header entries for `owner_role` (called on logout and source changes).
    pub fn invalidate_feed_cache(&self, owner_role: &str) {
        let mut cache = self.feed_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.invalidate_owner(owner_role);
    }

    pub fn transport(&self) -> &dyn ImapTransport {
        self.transport.as_ref()
    }

    pub fn paperless(&self) -> &dyn PaperlessTransport {
        self.paperless.as_ref()
    }

    pub fn cipher(&self) -> &Arc<SourceCipher> {
        &self.cipher
    }

    pub fn wake_scheduler(&self) {
        self.wake.notify_one();
    }

    /// Background polling loop spawned by `lifecontext-mcp serve` when `sources.enabled = true`.
    pub async fn run_background_loop(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let tick = Duration::from_secs(self.config.sources.poll_tick_secs);
        tracing::info!(
            poll_tick_secs = self.config.sources.poll_tick_secs,
            "email sources background sync loop started"
        );

        loop {
            if *shutdown.borrow() {
                break;
            }

            if let Err(err) = self.sync_due_sources_with_shutdown(Some(&shutdown)).await {
                tracing::warn!(error = %err, "background email sources sweep encountered an error");
            }

            if *shutdown.borrow() {
                break;
            }

            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                () = self.wake.notified() => {}
                () = tokio::time::sleep(tick) => {}
            }
        }

        tracing::info!("email sources background sync loop stopped");
    }

    /// Sync all enabled sources whose `poll_interval_secs` has elapsed.
    pub async fn sync_due_sources(&self) -> Result<Vec<SyncOutcome>> {
        self.sync_due_sources_with_shutdown(None).await
    }

    async fn sync_due_sources_with_shutdown(
        &self,
        shutdown: Option<&watch::Receiver<bool>>,
    ) -> Result<Vec<SyncOutcome>> {
        let due = list_due_sources(self.pools.main_pool())
            .await
            .map_err(|e| anyhow!("failed listing due email sources: {e}"))?;

        // Run due source syncs with bounded concurrency and a per-source wall-clock deadline
        // so one slow/tarpit IMAP server cannot starve other users.
        use futures_util::StreamExt as _;
        const PER_SOURCE_DEADLINE: Duration = Duration::from_secs(180);
        const MAX_CONCURRENT_SCHEDULED_SYNCS: usize = 4;

        let results: Vec<Option<SyncOutcome>> = futures_util::stream::iter(due)
            .map(|source| async move {
                if shutdown.is_some_and(|s| *s.borrow()) {
                    return None;
                }
                let res = tokio::time::timeout(
                    PER_SOURCE_DEADLINE,
                    self.sync_source_record_with_shutdown(
                        &source,
                        shutdown,
                        SyncAuditContext {
                            actor: SourceAuditActor::Scheduler,
                            auth_key_id: None,
                            session_jti: None,
                        },
                    ),
                )
                .await;
                match res {
                    Ok(Ok(outcome)) => Some(outcome),
                    Ok(Err(err)) => {
                        tracing::warn!(
                            source_id = %source.id,
                            owner_role = %source.owner_role,
                            error = %format!("{err:#}"),
                            "scheduled email source sync failed"
                        );
                        None
                    }
                    Err(_) => {
                        tracing::warn!(
                            source_id = %source.id,
                            owner_role = %source.owner_role,
                            deadline_secs = PER_SOURCE_DEADLINE.as_secs(),
                            "scheduled email source sync timed out"
                        );
                        None
                    }
                }
            })
            .buffer_unordered(MAX_CONCURRENT_SCHEDULED_SYNCS)
            .collect()
            .await;

        let outcomes = results.into_iter().flatten().collect();
        Ok(outcomes)
    }

    /// Sync all enabled sources (used by `lifecontext-mcp sync-sources`).
    pub async fn sync_all_enabled(
        &self,
        owner_filter: Option<&str>,
    ) -> Result<Vec<(SourceRecord, Result<SyncOutcome>)>> {
        let sources = list_all_enabled_sources(self.pools.main_pool(), owner_filter)
            .await
            .map_err(|e| anyhow!("failed listing enabled email sources: {e}"))?;

        let mut results = Vec::with_capacity(sources.len());
        for source in sources {
            let outcome = self.sync_source_record(&source).await;
            results.push((source, outcome));
        }
        Ok(results)
    }

    /// Sync a specific source by ID (must belong to an enabled `mcp.users` entry).
    pub async fn sync_source_by_id(&self, source_id: Uuid) -> Result<SyncOutcome> {
        let source = get_enabled_source_for_sync(self.pools.main_pool(), source_id)
            .await
            .map_err(|e| anyhow!("failed loading source {source_id}: {e}"))?
            .ok_or_else(|| anyhow!("source {source_id} not found or owner is disabled"))?;
        self.sync_source_record(&source).await
    }

    /// Execute an incremental sync for one `SourceRecord` with in-process & cross-process single-flight protection.
    pub async fn sync_source_record(&self, source: &SourceRecord) -> Result<SyncOutcome> {
        self.sync_source_record_with_audit(
            source,
            SyncAuditContext {
                actor: SourceAuditActor::Cli,
                auth_key_id: None,
                session_jti: None,
            },
        )
        .await
    }

    /// Execute an incremental sync with explicit caller attribution for `ingest.audit_log`.
    pub async fn sync_source_record_with_audit(
        &self,
        source: &SourceRecord,
        audit: SyncAuditContext<'_>,
    ) -> Result<SyncOutcome> {
        self.sync_source_record_with_shutdown(source, None, audit)
            .await
    }

    async fn sync_source_record_with_shutdown(
        &self,
        source: &SourceRecord,
        shutdown: Option<&watch::Receiver<bool>>,
        audit: SyncAuditContext<'_>,
    ) -> Result<SyncOutcome> {
        let _in_flight_guard = InFlightGuard::try_acquire(&self.in_flight, source.id)
            .ok_or_else(|| anyhow!("sync is already in progress for source {:?}", source.name))?;

        let pg_lock = PgAdvisoryLockGuard::try_acquire(self.pools.main_pool(), source.id)
            .await?
            .ok_or_else(|| {
                anyhow!(
                    "sync is already in progress for source {:?} in another process",
                    source.name
                )
            })?;

        let res = self.sync_source_inner(source, shutdown).await;

        let out = match res {
            Ok((outcome, completed)) => {
                if completed {
                    let _ = record_sync_success(
                        self.pools.main_pool(),
                        source.id,
                        outcome.imported_items,
                        source.config.poll_interval_secs(),
                    )
                    .await;
                }
                insert_audit_event(
                    self.pools.main_pool(),
                    &AuditEvent {
                        owner_role: source.owner_role.as_str(),
                        source_id: Some(source.id),
                        action: SourceAuditAction::SourceSynced,
                        actor: audit.actor,
                        auth_key_id: audit.auth_key_id,
                        session_jti: audit.session_jti,
                        enc_key_id: Some(self.cipher.key_id()),
                        details: serde_json::json!({
                            "fetched_messages": outcome.fetched_messages,
                            "imported_items": outcome.imported_items,
                            "attached_files": outcome.attached_files,
                            "skipped_filtered": outcome.skipped_filtered,
                            "skipped_oversized": outcome.skipped_oversized,
                            "completed": completed,
                        }),
                    },
                )
                .await;
                self.invalidate_feed_cache(source.owner_role.as_str());
                Ok(outcome)
            }
            Err(err) => {
                let full_err = format!("{err:#}");
                let _ = record_sync_error(
                    self.pools.main_pool(),
                    source.id,
                    source.config.poll_interval_secs(),
                    source.consecutive_errors,
                    &full_err,
                )
                .await;
                let bounded_err: String = full_err.chars().take(200).collect();
                insert_audit_event(
                    self.pools.main_pool(),
                    &AuditEvent {
                        owner_role: source.owner_role.as_str(),
                        source_id: Some(source.id),
                        action: SourceAuditAction::SourceSyncFailed,
                        actor: audit.actor,
                        auth_key_id: audit.auth_key_id,
                        session_jti: audit.session_jti,
                        enc_key_id: Some(self.cipher.key_id()),
                        details: serde_json::json!({ "error": bounded_err }),
                    },
                )
                .await;
                Err(err)
            }
        };

        pg_lock.release().await;
        out
    }

    async fn sync_source_inner(
        &self,
        source: &SourceRecord,
        shutdown: Option<&watch::Receiver<bool>>,
    ) -> Result<(SyncOutcome, bool)> {
        let SourceConfig::Imap(imap_cfg) = &source.config else {
            return Err(anyhow!(
                "source {:?} ({}) operates on-demand and does not support background IMAP sync",
                source.name,
                source.kind.as_str()
            ));
        };

        let binding = source
            .endpoint_binding()
            .ok_or_else(|| anyhow!("missing IMAP endpoint binding for source {:?}", source.name))?;
        let creds = self.cipher.decrypt_for_endpoint(
            &binding,
            source.key_version,
            &source.credentials_enc,
            &source.credentials_nonce,
        )?;

        let mut outcome = SyncOutcome {
            source_id: source.id,
            source_name: source.name.clone(),
            owner_role: source.owner_role.as_str().to_string(),
            fetched_messages: 0,
            imported_items: 0,
            attached_files: 0,
            skipped_filtered: 0,
            skipped_oversized: 0,
        };

        let max_attachment_bytes = self
            .config
            .files
            .max_blob_bytes
            .min(self.config.sources.max_message_bytes as u64);

        let mut interrupted = false;
        for folder in &imap_cfg.folders {
            if shutdown.is_some_and(|s| *s.borrow()) {
                tracing::info!(
                    source_id = %source.id,
                    folder = %folder,
                    "stopping email source sync early between folders due to shutdown"
                );
                interrupted = true;
                break;
            }

            let cursor = get_imap_cursor(self.pools.main_pool(), source.id, folder)
                .await
                .map_err(|e| anyhow!("failed reading cursor for folder {folder:?}: {e}"))?;

            let fetched = self
                .transport
                .fetch_folder(
                    imap_cfg,
                    &creds,
                    folder,
                    cursor.as_ref(),
                    self.config.sources.max_message_bytes,
                    &self.config.sources.allowed_private_hosts,
                )
                .await
                .with_context(|| format!("IMAP fetch failed for folder {folder:?}"))?;

            outcome.skipped_oversized = outcome
                .skipped_oversized
                .saturating_add(fetched.skipped_oversized);

            let mut last_committed_uid = cursor
                .as_ref()
                .filter(|c| c.uidvalidity == fetched.uidvalidity && fetched.uidvalidity > 0)
                .map(|c| c.last_uid)
                .unwrap_or(0);

            for msg in fetched.messages {
                if shutdown.is_some_and(|s| *s.borrow()) {
                    tracing::info!(
                        source_id = %source.id,
                        folder = %folder,
                        uid = msg.uid,
                        "stopping email source sync early mid-folder due to shutdown"
                    );
                    interrupted = true;
                    break;
                }

                outcome.fetched_messages = outcome.fetched_messages.saturating_add(1);

                let raw_bytes = msg.raw_rfc822;
                let raw_len = raw_bytes.len();
                let save_attachments = imap_cfg.save_attachments;
                let parsed = tokio::task::spawn_blocking(move || {
                    parse_rfc5322(&raw_bytes, save_attachments, max_attachment_bytes)
                })
                .await
                .context("email parser task failed")?;

                if let Some(parsed) = parsed {
                    if let Some(prepared) = prepare_email_item(
                        source.id,
                        &source.name,
                        &creds.username,
                        folder,
                        imap_cfg,
                        parsed,
                    ) {
                        let upsert = self
                            .upsert_email_item(source, folder, prepared)
                            .await
                            .with_context(|| {
                                format!(
                                    "failed saving email UID {} from folder {folder:?}",
                                    msg.uid
                                )
                            })?;
                        if upsert.inserted {
                            outcome.imported_items = outcome.imported_items.saturating_add(1);
                        }
                        outcome.attached_files =
                            outcome.attached_files.saturating_add(upsert.attached_files);
                    } else {
                        outcome.skipped_filtered = outcome.skipped_filtered.saturating_add(1);
                    }
                } else {
                    tracing::warn!(
                        source_id = %source.id,
                        owner_role = %source.owner_role,
                        folder = %folder,
                        uid = msg.uid,
                        bytes = raw_len,
                        "skipping unparseable RFC 5322 email message"
                    );
                }

                last_committed_uid = last_committed_uid.max(msg.uid);
                upsert_imap_cursor(
                    self.pools.main_pool(),
                    source.id,
                    folder,
                    fetched.uidvalidity,
                    last_committed_uid,
                )
                .await
                .map_err(|e| anyhow!("failed updating IMAP cursor: {e}"))?;
            }

            if interrupted {
                break;
            }

            let validity_changed = cursor
                .as_ref()
                .is_none_or(|c| c.uidvalidity != fetched.uidvalidity);
            if fetched.highest_seen_uid > last_committed_uid || validity_changed {
                upsert_imap_cursor(
                    self.pools.main_pool(),
                    source.id,
                    folder,
                    fetched.uidvalidity,
                    fetched.highest_seen_uid.max(last_committed_uid),
                )
                .await
                .map_err(|e| anyhow!("failed updating IMAP cursor: {e}"))?;
            }
        }

        tracing::info!(
            source_id = %outcome.source_id,
            owner_role = %outcome.owner_role,
            fetched = outcome.fetched_messages,
            imported = outcome.imported_items,
            attached_files = outcome.attached_files,
            skipped_filtered = outcome.skipped_filtered,
            skipped_oversized = outcome.skipped_oversized,
            interrupted,
            "completed email source sync"
        );

        Ok((outcome, !interrupted))
    }

    /// Idempotently insert one prepared email AND its safe attachments into the owner's userspace
    /// (`space = owner_role`) under `SET LOCAL ROLE <owner_role>` in a single atomic DB transaction.
    ///
    /// - Read-only preflight checks whether `(space, external_key)` already exists (active or
    ///   soft-archived) and verifies `vault` schema privilege BEFORE writing any blobs to `blob_dir`.
    /// - Blobs are fsynced to `blob_dir` before opening the write transaction.
    /// - `context.items` + all `vault.files` rows commit together in ONE transaction (closing both
    ///   spoofed `Message-ID` attachment poisoning AND mid-sync crash attachment loss).
    async fn upsert_email_item(
        &self,
        source: &SourceRecord,
        folder: &str,
        item: PreparedEmailItem,
    ) -> Result<UpsertEmailResult> {
        let target_space = source.owner_role.as_str().to_string();
        let reason = format!("Synced email from {} ({folder})", source.name);
        let has_attachments = !item.attachments.is_empty();

        let item_title = item.title;
        let item_body = item.body;
        let item_tags = item.tags;
        let item_starts_on = item.starts_on;
        let item_external_key = item.external_key;
        let attachments = item.attachments;

        let preflight_ctx = TxContext::read_only(
            source.owner_role.clone(),
            "email-sync".to_string(),
            self.pools.default_statement_timeout_ms(),
        );
        let preflight_space = target_space.clone();
        let preflight_key = item_external_key.clone();
        let preflight = self
            .pools
            .with_user_tx(&preflight_ctx, move |tx| {
                Box::pin(async move {
                    let exists: bool = sqlx::query_scalar(
                        "SELECT EXISTS (
                           SELECT 1
                           FROM context.items
                           WHERE space = $1 AND external_key = $2
                         )",
                    )
                    .bind(&preflight_space)
                    .bind(&preflight_key)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    if exists {
                        return Ok(EmailPreflight::AlreadyExists);
                    }

                    // Split vault schema USAGE from `vault.files` table privilege check:
                    // resolving `'vault.files'` in `has_table_privilege` raises `42501`
                    // if the role lacks `USAGE` on schema `vault` (e.g. `kid1`).
                    let can_access_vault = if has_attachments {
                        let has_vault_schema: bool = sqlx::query_scalar(
                            "SELECT pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')",
                        )
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;

                        if has_vault_schema {
                            sqlx::query_scalar::<_, bool>(
                                "SELECT pg_catalog.has_table_privilege(current_user, 'vault.files', 'INSERT')",
                            )
                            .fetch_one(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?
                        } else {
                            false
                        }
                    } else {
                        false
                    };

                    Ok(EmailPreflight::ReadyToInsert { can_access_vault })
                })
            })
            .await
            .map_err(|e| anyhow!("database email preflight failed: {e}"))?;

        let can_access_vault = match preflight {
            EmailPreflight::AlreadyExists => {
                return Ok(UpsertEmailResult {
                    inserted: false,
                    attached_files: 0,
                });
            }
            EmailPreflight::ReadyToInsert { can_access_vault } => can_access_vault,
        };

        // Stage attachments only AFTER verifying `can_access_vault == true` and confirming
        // the email is new so restricted roles (e.g. `kid1`) and duplicate messages never create
        // orphan blobs in `blob_dir`.
        let inline_threshold = self
            .config
            .files
            .inline_threshold_bytes
            .min(MAX_INLINE_BYTEA_BYTES);

        let mut staged = Vec::new();
        let mut has_inline_bytea = false;
        if can_access_vault {
            for att in attachments {
                let len = att.bytes.len() as u64;
                if inline_threshold > 0 && len <= inline_threshold {
                    has_inline_bytea = true;
                    let checksum = sha256_hex(&att.bytes);
                    staged.push(StagedAttachment::Inline {
                        filename: att.filename,
                        mime_type: att.mime_type,
                        bytes: att.bytes,
                        checksum,
                    });
                } else {
                    // Content-addressed blob fsync BEFORE Postgres `vault.files` commit (RFC 0001).
                    let put = self
                        .blobs
                        .put(
                            Box::pin(Cursor::new(att.bytes)),
                            self.config.files.max_blob_bytes,
                        )
                        .await
                        .map_err(|e| anyhow!("failed writing attachment blob: {e}"))?;
                    staged.push(StagedAttachment::Blob {
                        filename: att.filename,
                        mime_type: att.mime_type,
                        external_uri: format!("blob:sha256/{}", put.sha256_hex),
                        checksum: put.sha256_hex,
                    });
                }
            }
        }

        // Single atomic transaction: insert `context.items` + all `vault.files` rows together.
        // Route through the dedicated file pool whenever any attachment uses inline `BYTEA`.
        let write_timeout_ms = if has_inline_bytea {
            self.pools.file_statement_timeout_ms()
        } else {
            self.pools.default_statement_timeout_ms()
        };
        let write_ctx = TxContext::read_write(
            source.owner_role.clone(),
            "email-sync".to_string(),
            Some(reason),
            write_timeout_ms,
        );

        let triage_clear_key = item_external_key.clone();
        let payload = AtomicEmailInsert {
            target_space,
            title: item_title,
            body: item_body,
            tags: item_tags,
            starts_on: item_starts_on,
            external_key: item_external_key,
            attachments: staged,
        };

        let result = if has_inline_bytea {
            self.pools
                .with_file_user_tx(&write_ctx, move |tx| {
                    Box::pin(insert_email_and_attachments_in_tx(tx, payload))
                })
                .await
        } else {
            self.pools
                .with_user_tx(&write_ctx, move |tx| {
                    Box::pin(insert_email_and_attachments_in_tx(tx, payload))
                })
                .await
        };

        let outcome = result.map_err(|e| anyhow!("database atomic email upsert failed: {e}"))?;
        if outcome.inserted
            && let Err(err) = undismiss_email(
                self.pools.main_pool(),
                source.owner_role.as_str(),
                source.id,
                &triage_clear_key,
            )
            .await
        {
            tracing::warn!(
                source_id = %source.id,
                owner_role = %source.owner_role,
                error = %err,
                "failed auto-clearing dismissed triage row after background email sync"
            );
        }
        Ok(outcome)
    }

    /// Test IMAP credentials and return discovered folder names (without persisting anything).
    pub async fn test_connection(
        &self,
        cfg: &store::ImapSourceConfig,
        creds: &crate::crypto::ImapCredentials,
    ) -> Result<Vec<String>> {
        self.transport
            .test_and_list_folders(cfg, creds, &self.config.sources.allowed_private_hosts)
            .await
    }

    /// Test Paperless-ngx API connectivity and return document count + tags.
    pub async fn test_paperless_connection(
        &self,
        cfg: &PaperlessSourceConfig,
        creds: &PaperlessCredentials,
    ) -> Result<PaperlessTestResult, AppError> {
        self.paperless
            .test_connection(cfg, creds, &self.config.sources.allowed_private_hosts)
            .await
    }

    async fn load_enabled_user_source(
        &self,
        auth: &AuthUser,
        source_id: Uuid,
    ) -> Result<(SourceRecord, store::ImapSourceConfig, ImapCredentials), AppError> {
        let Some(source) =
            get_user_source(self.pools.main_pool(), auth.db_role.as_str(), source_id).await?
        else {
            return Err(AppError::tool(
                McpErrorCode::NotFound,
                "Email source not found.",
            ));
        };
        let Some(imap_cfg) = source.imap_config().cloned() else {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                "Source is not an IMAP email connector.",
            ));
        };
        if !source.enabled {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                "Email source is disabled; enable it in /sources before accessing emails.",
            ));
        }
        let binding = source
            .endpoint_binding()
            .ok_or_else(|| AppError::Internal(anyhow!("missing IMAP endpoint binding")))?;
        let creds = self
            .cipher
            .decrypt_for_endpoint(
                &binding,
                source.key_version,
                &source.credentials_enc,
                &source.credentials_nonce,
            )
            .map_err(|e| {
                tracing::error!(error = %e, source_id = %source.id, "failed decrypting source credentials");
                AppError::Internal(anyhow!("Failed decrypting source credentials."))
            })?;
        Ok((source, imap_cfg, creds))
    }

    async fn load_enabled_paperless_source(
        &self,
        auth: &AuthUser,
        source_id: Uuid,
    ) -> Result<(SourceRecord, PaperlessSourceConfig, PaperlessCredentials), AppError> {
        let Some(source) =
            get_user_source(self.pools.main_pool(), auth.db_role.as_str(), source_id).await?
        else {
            return Err(AppError::tool(
                McpErrorCode::NotFound,
                "Paperless source not found.",
            ));
        };
        let Some(pl_cfg) = source.paperless_config().cloned() else {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                "Source is not a Paperless-ngx connector.",
            ));
        };
        if !source.enabled {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                "Paperless source is paused; enable it in Settings before accessing documents.",
            ));
        }
        let binding = source
            .paperless_endpoint_binding()
            .ok_or_else(|| AppError::Internal(anyhow!("missing Paperless endpoint binding")))?;
        let creds = self
            .cipher
            .decrypt_paperless_for_endpoint(
                &binding,
                source.key_version,
                &source.credentials_enc,
                &source.credentials_nonce,
            )
            .map_err(|e| {
                tracing::error!(error = %e, source_id = %source.id, "failed decrypting Paperless credentials");
                AppError::Internal(anyhow!("Failed decrypting Paperless credentials."))
            })?;
        Ok((source, pl_cfg, creds))
    }

    /// Batch-lookup caller-visible `context.items` (1 `with_user_tx`) and per-user
    /// `ingest.email_triage` (1 indexed query) for status annotation.
    async fn resolve_email_statuses(
        &self,
        auth: &AuthUser,
        unique_keys: &[String],
    ) -> Result<(HashMap<String, (Uuid, String, bool)>, HashSet<String>), AppError> {
        if unique_keys.is_empty() {
            return Ok((HashMap::new(), HashSet::new()));
        }

        let tx_ctx = TxContext::read_only(
            auth.db_role.clone(),
            auth.actor.clone(),
            self.pools.default_statement_timeout_ms(),
        );
        let keys_for_tx = unique_keys.to_vec();
        let existing_map = self
            .pools
            .with_user_tx(&tx_ctx, move |tx| {
                Box::pin(async move {
                    let rows = sqlx::query(
                        "SELECT id, space, external_key, (archived_at IS NOT NULL) AS archived
                         FROM context.items
                         WHERE external_key = ANY($1)
                         ORDER BY archived_at NULLS FIRST, updated_at DESC",
                    )
                    .bind(&keys_for_tx)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    let mut map: HashMap<String, (Uuid, String, bool)> = HashMap::new();
                    for row in rows {
                        let ek: String = row.get("external_key");
                        map.entry(ek).or_insert_with(|| {
                            (
                                row.get::<Uuid, _>("id"),
                                row.get::<String, _>("space"),
                                row.get::<bool, _>("archived"),
                            )
                        });
                    }
                    Ok(map)
                })
            })
            .await?;

        let dismissed_set =
            list_dismissed_keys(self.pools.main_pool(), auth.db_role.as_str(), unique_keys).await?;

        Ok((existing_map, dismissed_set))
    }

    /// Resolve the effective `EmailImportStatus` for a single `external_key` following strict
    /// precedence: `Imported > Archived > Dismissed > New`.
    pub async fn resolve_single_email_status(
        &self,
        auth: &AuthUser,
        external_key: &str,
    ) -> Result<EmailImportStatus, AppError> {
        let keys = [external_key.to_string()];
        let (existing_map, dismissed_set) = self.resolve_email_statuses(auth, &keys).await?;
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

    /// Unified multi-source live feed (`POST /api/sources/feed`) across IMAP and Paperless-ngx.
    ///
    /// - Caches **raw headers/summaries only** in a bounded, tenant-isolated 45s TTL cache
    ///   (skipped on partial source failure; bypassed when `req.refresh == true`).
    /// - Always runs fresh batch annotation from Postgres (`context.items` + `ingest.email_triage`)
    ///   on every call (cache hit or miss) so imports, archives, and dismiss/undismiss
    ///   are reflected with zero staleness.
    /// - Performs ZERO database writes.
    pub async fn fetch_email_feed(
        &self,
        auth: &AuthUser,
        req: &EmailFeedRequest,
    ) -> Result<EmailFeedOutcome, AppError> {
        let limit = if req.limit == 0 {
            DEFAULT_FEED_LIMIT
        } else {
            req.limit.clamp(1, MAX_FEED_LIMIT)
        };
        let norm_folder = req
            .folder
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_imap_folder)
            .transpose()?;
        let norm_query = req
            .query
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let norm_from = req
            .from
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let norm_subject = req
            .subject
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let (Some(s), Some(b)) = (req.since, req.before)
            && s >= b
        {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                "`since` must be earlier than `before`.",
            ));
        }

        // Verify ownership BEFORE checking cache when `source_id` is provided (uniform 404).
        let selected_sources: Vec<SourceRecord> = if let Some(source_id) = req.source_id {
            let Some(src) =
                get_user_source(self.pools.main_pool(), auth.db_role.as_str(), source_id).await?
            else {
                return Err(AppError::tool(McpErrorCode::NotFound, "Source not found."));
            };
            if req.kind.is_some_and(|k| k != src.kind) {
                Vec::new()
            } else if !src.enabled {
                let folder = match &src.config {
                    SourceConfig::Imap(cfg) => {
                        resolve_search_folder(norm_folder.as_deref().unwrap_or(""), &cfg.folders)
                    }
                    SourceConfig::Paperless(_) => String::new(),
                };
                return Ok(EmailFeedOutcome {
                    cached: false,
                    sources: vec![EmailFeedSourceStatus {
                        source_id: src.id,
                        source_name: src.name,
                        kind: src.kind,
                        folder,
                        uidvalidity: 0,
                        ok: false,
                        error: Some(
                            "Source is paused; enable it in Settings to browse live items."
                                .to_string(),
                        ),
                        hit_count: 0,
                        new_count: 0,
                    }],
                    counts: EmailFeedCounts::default(),
                    messages: Vec::new(),
                    next_before: None,
                    has_more: false,
                });
            } else {
                vec![src]
            }
        } else {
            list_user_sources(self.pools.main_pool(), auth.db_role.as_str())
                .await?
                .into_iter()
                .filter(|s| s.enabled && req.kind.is_none_or(|k| s.kind == k))
                .collect()
        };

        if selected_sources.is_empty() {
            return Ok(EmailFeedOutcome {
                cached: false,
                sources: Vec::new(),
                counts: EmailFeedCounts::default(),
                messages: Vec::new(),
                next_before: None,
                has_more: false,
            });
        }

        let cache_key = FeedCacheKey {
            owner_role: auth.db_role.as_str().to_string(),
            source_id: req.source_id,
            kind: req.kind,
            folder: norm_folder.clone(),
            query: norm_query.clone(),
            from: norm_from.clone(),
            subject: norm_subject.clone(),
            since: req.since,
            before: req.before,
            unseen_only: req.unseen_only,
            limit,
        };

        let cached_payload = if !req.refresh {
            let mut cache = self.feed_cache.lock().unwrap_or_else(|e| e.into_inner());
            cache.get(&cache_key, Instant::now())
        } else {
            None
        };

        let (payload, was_cached) = if let Some(hit_payload) = cached_payload {
            (hit_payload, true)
        } else {
            use futures_util::StreamExt as _;

            let source_count = selected_sources.len();
            let apply_fair_quota = req.source_id.is_none() && source_count >= 2;
            let per_source_limit = if apply_fair_quota {
                limit
                    .div_ceil(source_count)
                    .clamp(10, MAX_FEED_PER_SOURCE_LIMIT)
            } else {
                limit.min(MAX_FEED_PER_SOURCE_LIMIT)
            };
            let folder_opt = norm_folder.as_deref();
            let query_opt = norm_query.as_deref();
            let from_opt = norm_from.as_deref();
            let subject_opt = norm_subject.as_deref();
            let since_opt = req.since;
            let before_opt = req.before;
            let unseen_only = req.unseen_only;

            let per_source_results: Vec<(EmailFeedSourceStatus, Vec<RawFeedHit>, bool)> =
                futures_util::stream::iter(selected_sources)
                    .map(|src| async move {
                        match &src.config {
                            SourceConfig::Imap(imap_cfg) => {
                                let folder = resolve_search_folder(
                                    folder_opt.unwrap_or(""),
                                    &imap_cfg.folders,
                                );
                                let Some(binding) = src.endpoint_binding() else {
                                    return (
                                        EmailFeedSourceStatus {
                                            source_id: src.id,
                                            source_name: src.name,
                                            kind: SourceKind::Imap,
                                            folder,
                                            uidvalidity: 0,
                                            ok: false,
                                            error: Some(
                                                "Unable to unlock saved mailbox credentials."
                                                    .to_string(),
                                            ),
                                            hit_count: 0,
                                            new_count: 0,
                                        },
                                        Vec::new(),
                                        false,
                                    );
                                };
                                let creds = match self.cipher.decrypt_for_endpoint(
                                    &binding,
                                    src.key_version,
                                    &src.credentials_enc,
                                    &src.credentials_nonce,
                                ) {
                                    Ok(c) => c,
                                    Err(err) => {
                                        tracing::warn!(
                                            source_id = %src.id,
                                            owner_role = %auth.db_role,
                                            error = %err,
                                            "feed skipped IMAP source due to credential decryption error"
                                        );
                                        return (
                                            EmailFeedSourceStatus {
                                                source_id: src.id,
                                                source_name: src.name,
                                                kind: SourceKind::Imap,
                                                folder,
                                                uidvalidity: 0,
                                                ok: false,
                                                error: Some(
                                                    "Unable to unlock saved mailbox credentials."
                                                        .to_string(),
                                                ),
                                                hit_count: 0,
                                                new_count: 0,
                                            },
                                            Vec::new(),
                                            false,
                                        );
                                    }
                                };

                                let search_req = ImapSearchRequest {
                                    folder: folder.clone(),
                                    query: query_opt.map(str::to_string),
                                    from: from_opt.map(str::to_string),
                                    subject: subject_opt.map(str::to_string),
                                    since: since_opt,
                                    before: before_opt,
                                    unseen_only,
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
                                        let source_has_more =
                                            raw.total_matches > raw.messages.len();
                                        let hit_count = raw.messages.len();
                                        let raw_hits: Vec<RawFeedHit> = raw
                                            .messages
                                            .into_iter()
                                            .map(|hit| {
                                                let external_key =
                                                    hit.message_id.as_deref().and_then(|m| {
                                                        compute_external_key_from_message_id(
                                                            src.id, m,
                                                        )
                                                    });
                                                RawFeedHit {
                                                    source_id: src.id,
                                                    source_name: src.name.clone(),
                                                    payload: RawFeedHitPayload::Imap {
                                                        folder: raw.folder.clone(),
                                                        uidvalidity: raw.uidvalidity,
                                                        hit,
                                                    },
                                                    external_key,
                                                }
                                            })
                                            .collect();
                                        (
                                            EmailFeedSourceStatus {
                                                source_id: src.id,
                                                source_name: src.name,
                                                kind: SourceKind::Imap,
                                                folder: raw.folder,
                                                uidvalidity: raw.uidvalidity,
                                                ok: true,
                                                error: None,
                                                hit_count,
                                                new_count: 0,
                                            },
                                            raw_hits,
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
                                            EmailFeedSourceStatus {
                                                source_id: src.id,
                                                source_name: src.name,
                                                kind: SourceKind::Imap,
                                                folder,
                                                uidvalidity: 0,
                                                ok: false,
                                                error: Some(sanitize_feed_source_error(&err)),
                                                hit_count: 0,
                                                new_count: 0,
                                            },
                                            Vec::new(),
                                            false,
                                        )
                                    }
                                }
                            }
                            SourceConfig::Paperless(pl_cfg) => {
                                let Some(binding) = src.paperless_endpoint_binding() else {
                                    return (
                                        EmailFeedSourceStatus {
                                            source_id: src.id,
                                            source_name: src.name,
                                            kind: SourceKind::Paperless,
                                            folder: String::new(),
                                            uidvalidity: 0,
                                            ok: false,
                                            error: Some(
                                                "Unable to unlock saved Paperless credentials."
                                                    .to_string(),
                                            ),
                                            hit_count: 0,
                                            new_count: 0,
                                        },
                                        Vec::new(),
                                        false,
                                    );
                                };
                                let creds = match self.cipher.decrypt_paperless_for_endpoint(
                                    &binding,
                                    src.key_version,
                                    &src.credentials_enc,
                                    &src.credentials_nonce,
                                ) {
                                    Ok(c) => c,
                                    Err(err) => {
                                        tracing::warn!(
                                            source_id = %src.id,
                                            owner_role = %auth.db_role,
                                            error = %err,
                                            "feed skipped Paperless source due to credential decryption error"
                                        );
                                        return (
                                            EmailFeedSourceStatus {
                                                source_id: src.id,
                                                source_name: src.name,
                                                kind: SourceKind::Paperless,
                                                folder: String::new(),
                                                uidvalidity: 0,
                                                ok: false,
                                                error: Some(
                                                    "Unable to unlock saved Paperless credentials."
                                                        .to_string(),
                                                ),
                                                hit_count: 0,
                                                new_count: 0,
                                            },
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
                                        query_opt,
                                        per_source_limit,
                                        &self.config.sources.allowed_private_hosts,
                                    )
                                    .await
                                {
                                    Ok(list) => {
                                        let filtered: Vec<PaperlessDocumentSummary> = list
                                            .documents
                                            .into_iter()
                                            .filter(|doc| {
                                                if let Some(since) = since_opt
                                                    && doc
                                                        .created
                                                        .is_some_and(|dt| dt.date_naive() < since)
                                                {
                                                    return false;
                                                }
                                                if let Some(before) = before_opt
                                                    && doc
                                                        .created
                                                        .is_some_and(|dt| dt.date_naive() >= before)
                                                {
                                                    return false;
                                                }
                                                true
                                            })
                                            .collect();
                                        let hit_count = filtered.len();
                                        let raw_hits: Vec<RawFeedHit> = filtered
                                            .into_iter()
                                            .map(|doc| {
                                                let external_key = format_paperless_external_key(
                                                    src.id, doc.doc_id,
                                                );
                                                RawFeedHit {
                                                    source_id: src.id,
                                                    source_name: src.name.clone(),
                                                    payload: RawFeedHitPayload::Paperless(doc),
                                                    external_key: Some(external_key),
                                                }
                                            })
                                            .collect();
                                        (
                                            EmailFeedSourceStatus {
                                                source_id: src.id,
                                                source_name: src.name,
                                                kind: SourceKind::Paperless,
                                                folder: String::new(),
                                                uidvalidity: 0,
                                                ok: true,
                                                error: None,
                                                hit_count,
                                                new_count: 0,
                                            },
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
                                            EmailFeedSourceStatus {
                                                source_id: src.id,
                                                source_name: src.name,
                                                kind: SourceKind::Paperless,
                                                folder: String::new(),
                                                uidvalidity: 0,
                                                ok: false,
                                                error: Some(sanitize_paperless_feed_error(&err)),
                                                hit_count: 0,
                                                new_count: 0,
                                            },
                                            Vec::new(),
                                            false,
                                        )
                                    }
                                }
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
                if !status.ok {
                    all_sources_ok = false;
                }
                if src_more {
                    any_source_has_more = true;
                }
                sources.push(status);
                per_source_hits.push(src_hits);
            }

            let (hits, truncated_by_limit) =
                merge_feed_hits_with_fair_quota(per_source_hits, limit, apply_fair_quota);

            let fresh_payload = CachedFeedPayload {
                sources,
                hits,
                any_source_has_more,
                truncated_by_limit,
            };

            // Never cache responses where any source failed so transient blips recover on retry.
            if all_sources_ok {
                let mut cache = self.feed_cache.lock().unwrap_or_else(|e| e.into_inner());
                cache.insert(cache_key, fresh_payload.clone(), Instant::now());
            }

            (fresh_payload, false)
        };

        // ALWAYS annotate fresh status from Postgres (1 `with_user_tx` + 1 `ingest.email_triage`)
        let unique_keys: Vec<String> = {
            let mut seen = HashSet::new();
            payload
                .hits
                .iter()
                .filter_map(|h| h.external_key.as_ref())
                .filter(|k| seen.insert((*k).clone()))
                .cloned()
                .collect()
        };

        let (existing_map, dismissed_set) = self.resolve_email_statuses(auth, &unique_keys).await?;
        let (sources, counts, messages) =
            annotate_feed_payload(payload.sources, payload.hits, &existing_map, &dismissed_set);

        let (next_before, has_more) = compute_feed_pagination(
            messages.iter().map(|m| m.date),
            req.before,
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

    /// Read-only on-demand IMAP search (`EXAMINE` + `BODY.PEEK[HEADER]`), cross-referenced against
    /// caller-visible `context.items` and per-user `ingest.email_triage` to annotate each hit with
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

        let keys_per_hit: Vec<Option<String>> = raw_result
            .messages
            .iter()
            .map(|h| {
                h.message_id
                    .as_deref()
                    .and_then(|mid| compute_external_key_from_message_id(source.id, mid))
            })
            .collect();

        let unique_keys: Vec<String> = {
            let mut seen = HashSet::new();
            keys_per_hit
                .iter()
                .flatten()
                .filter(|k| seen.insert((*k).clone()))
                .cloned()
                .collect()
        };

        let (existing_map, dismissed_set) = self.resolve_email_statuses(auth, &unique_keys).await?;

        let mut messages = Vec::with_capacity(raw_result.messages.len());
        for (hit, ext_key) in raw_result.messages.into_iter().zip(keys_per_hit) {
            let (import_status, existing_item_id, existing_space) =
                classify_email_status(ext_key.as_deref(), &existing_map, &dismissed_set);
            messages.push(SearchEmailHit {
                uid: hit.uid,
                from: hit.from,
                to: hit.to,
                subject: hit.subject,
                date: hit.date,
                message_id: hit.message_id,
                size_bytes: hit.size_bytes,
                unseen: hit.unseen,
                has_attachments: hit.has_attachments,
                external_key: ext_key,
                import_status,
                existing_item_id,
                existing_space,
            });
        }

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

        let max_attachment_bytes = self
            .config
            .files
            .max_blob_bytes
            .min(self.config.sources.max_message_bytes as u64);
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
        let (existing_map, dismissed_set) = self.resolve_email_statuses(auth, &keys).await?;
        let (import_status, existing_item_id, existing_space) =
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
            existing_item_id,
            existing_space,
            body,
            body_total_chars,
            body_truncated,
            attachments,
        })
    }

    /// Selectively import a single IMAP email into `context.items` (+ optional safe PDF/image
    /// attachments into `vault.files` + optional `context.item_links` link) idempotently under
    /// `SET LOCAL ROLE <auth.db_role>`.
    ///
    /// - Never overwrites an already-imported active item (`outcome = Existing`, still applies
    ///   `link_to_id` idempotently when requested).
    /// - Never resurrects a soft-archived item (`outcome = ArchivedSkip`).
    /// - Verifies target space write access, optional link target, and vault privileges BEFORE
    ///   writing any bytes to `BlobStore::put` (zero orphan blobs).
    pub async fn import_source_email(
        &self,
        auth: &AuthUser,
        req: ImportEmailRequest,
    ) -> Result<ImportEmailOutcome, AppError> {
        self.import_source_email_with_audit(
            auth,
            req,
            SyncAuditContext {
                actor: SourceAuditActor::McpClient(&auth.actor),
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
    ) -> Result<ImportEmailOutcome, AppError> {
        let folder = normalize_imap_folder(&req.folder)?;
        let target_space = match req.space.as_deref() {
            Some(raw) => normalize_target_space(raw)?,
            None => auth.db_role.as_str().to_string(),
        };
        let link_spec = match req.link_to_id {
            Some(to_id) => {
                let rel = match req.link_relation.as_deref() {
                    Some(r) => validate_link_relation(r)?,
                    None => "related_to".to_string(),
                };
                let note = match req.link_note.as_deref() {
                    Some(n) => {
                        let trimmed = n.trim();
                        if trimmed.chars().count() > 500 {
                            return Err(AppError::tool(
                                McpErrorCode::InvalidInput,
                                "Link note must be <= 500 characters.",
                            ));
                        }
                        trimmed.to_string()
                    }
                    None => String::new(),
                };
                Some(LinkSpec {
                    to_id,
                    relation: rel,
                    note,
                })
            }
            None => None,
        };
        let normalized_attachment_indices = req
            .attachment_indices
            .as_deref()
            .map(normalize_attachment_indices)
            .transpose()?;
        let effective_save_attachments = match normalized_attachment_indices.as_deref() {
            Some(indices) => !indices.is_empty(),
            None => req.save_attachments.unwrap_or(true),
        };
        let reason = if req.reason.trim().is_empty() {
            "Imported email via MCP".to_string()
        } else {
            req.reason.trim().chars().take(200).collect()
        };

        let (source, imap_cfg, creds) = self.load_enabled_user_source(auth, req.source_id).await?;
        let fetched = self
            .transport
            .fetch_single_message(
                &imap_cfg,
                &creds,
                &folder,
                req.uid,
                req.uidvalidity,
                self.config.sources.max_message_bytes,
                &self.config.sources.allowed_private_hosts,
            )
            .await?;

        let save_attachments = req.save_attachments;
        let max_attachment_bytes = self
            .config
            .files
            .max_blob_bytes
            .min(self.config.sources.max_message_bytes as u64);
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
        .map_err(|e| AppError::Internal(anyhow!("email parser task failed: {e}")))??;

        let prepared = prepare_email_item_for_import(
            source.id,
            &source.name,
            &creds.username,
            &fetched.folder,
            &imap_cfg,
            parsed,
            req.title.as_deref(),
            &req.tags,
        );

        let has_attachments = !prepared.attachments.is_empty();
        let preflight_ctx = TxContext::read_only(
            auth.db_role.clone(),
            auth.actor.clone(),
            self.pools.default_statement_timeout_ms(),
        );
        let pf_key = prepared.external_key.clone();
        let pf_space = target_space.clone();
        let pf_role = auth.db_role.as_str().to_string();
        let pf_link_to = link_spec.as_ref().map(|l| l.to_id);

        enum ImportPreflight {
            Archived {
                id: Uuid,
                space: String,
                title: String,
            },
            Existing {
                id: Uuid,
                space: String,
                title: String,
            },
            ReadyToCreate {
                can_access_vault: bool,
            },
        }

        let preflight = self
            .pools
            .with_user_tx(&preflight_ctx, move |tx| {
                Box::pin(async move {
                    let existing = sqlx::query(
                        "SELECT id, space, title, (archived_at IS NOT NULL) AS archived, context.my_item_access(id) AS my_access
                         FROM context.items
                         WHERE external_key = $1
                         ORDER BY archived_at NULLS FIRST, updated_at DESC
                         LIMIT 1",
                    )
                    .bind(&pf_key)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    if let Some(row) = existing {
                        let id: Uuid = row.get("id");
                        let space: String = row.get("space");
                        let title: String = row.get("title");
                        let archived: bool = row.get("archived");
                        let my_access: i16 = row.get("my_access");
                        if archived {
                            return Ok(ImportPreflight::Archived { id, space, title });
                        }
                        if let Some(to_id) = pf_link_to {
                            if to_id == id {
                                return Err(AppError::tool(
                                    McpErrorCode::InvalidInput,
                                    "Cannot link an item to itself.",
                                ));
                            }
                            if my_access < 2 {
                                return Err(AppError::tool(
                                    McpErrorCode::WriteAccessDenied,
                                    "You have read-only access to the existing imported email and cannot add links from it.",
                                ));
                            }
                            let target_ok = sqlx::query("SELECT 1 FROM context.items WHERE id = $1")
                                .bind(to_id)
                                .fetch_optional(&mut **tx)
                                .await
                                .map_err(AppError::from_sqlx)?;
                            if target_ok.is_none() {
                                return Err(AppError::tool(
                                    McpErrorCode::NotFound,
                                    "Link target item not found or not accessible.",
                                ));
                            }
                        }
                        return Ok(ImportPreflight::Existing { id, space, title });
                    }

                    // New item: verify write permission in target space/circle BEFORE touching BlobStore
                    if pf_space != pf_role {
                        let circle_access: i16 =
                            sqlx::query_scalar("SELECT context.my_circle_access($1)")
                                .bind(&pf_space)
                                .fetch_one(&mut **tx)
                                .await
                                .map_err(AppError::from_sqlx)?;
                        if circle_access < 2 {
                            return Err(AppError::tool(
                                McpErrorCode::SpaceAccessDenied,
                                "Target space does not exist or you do not have write access to it.",
                            ));
                        }
                    }

                    if let Some(to_id) = pf_link_to {
                        let target_ok = sqlx::query("SELECT 1 FROM context.items WHERE id = $1")
                            .bind(to_id)
                            .fetch_optional(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?;
                        if target_ok.is_none() {
                            return Err(AppError::tool(
                                McpErrorCode::NotFound,
                                "Link target item not found or not accessible.",
                            ));
                        }
                    }

                    let can_access_vault = if has_attachments {
                        let has_vault_schema: bool = sqlx::query_scalar(
                            "SELECT pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')",
                        )
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                        if has_vault_schema {
                            sqlx::query_scalar::<_, bool>(
                                "SELECT pg_catalog.has_table_privilege(current_user, 'vault.files', 'INSERT')",
                            )
                            .fetch_one(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?
                        } else {
                            false
                        }
                    } else {
                        false
                    };

                    Ok(ImportPreflight::ReadyToCreate { can_access_vault })
                })
            })
            .await?;

        match preflight {
            ImportPreflight::Archived { id, space, title } => Ok(ImportEmailOutcome {
                outcome: ImportEmailStatus::ArchivedSkip,
                item_id: id,
                space,
                title,
                external_key: prepared.external_key,
                attachments_saved: 0,
                link_added: false,
            }),
            ImportPreflight::Existing { id, space, title } => {
                let link_added = if let Some(link) = link_spec {
                    let write_ctx = TxContext::read_write(
                        auth.db_role.clone(),
                        auth.actor.clone(),
                        Some(reason),
                        self.pools.default_statement_timeout_ms(),
                    );
                    self.pools
                        .with_user_tx(&write_ctx, move |tx| {
                            Box::pin(async move { upsert_item_link_in_tx(tx, id, &link).await })
                        })
                        .await?
                } else {
                    false
                };
                if let Err(err) = undismiss_email(
                    self.pools.main_pool(),
                    auth.db_role.as_str(),
                    source.id,
                    &prepared.external_key,
                )
                .await
                {
                    tracing::warn!(
                        source_id = %source.id,
                        owner_role = %auth.db_role,
                        error = %err,
                        "failed auto-clearing dismissed triage row on existing email import"
                    );
                }
                Ok(ImportEmailOutcome {
                    outcome: ImportEmailStatus::Existing,
                    item_id: id,
                    space,
                    title,
                    external_key: prepared.external_key,
                    attachments_saved: 0,
                    link_added,
                })
            }
            ImportPreflight::ReadyToCreate { can_access_vault } => {
                // Stage attachments AFTER preflight succeeds (zero orphan blobs on denied/existing imports)
                let inline_threshold = self
                    .config
                    .files
                    .inline_threshold_bytes
                    .min(MAX_INLINE_BYTEA_BYTES);
                let mut staged = Vec::new();
                let mut has_inline_bytea = false;
                if can_access_vault && effective_save_attachments {
                    for att in prepared.attachments {
                        let len = att.bytes.len() as u64;
                        if inline_threshold > 0 && len <= inline_threshold {
                            has_inline_bytea = true;
                            let checksum = sha256_hex(&att.bytes);
                            staged.push(StagedAttachment::Inline {
                                filename: att.filename,
                                mime_type: att.mime_type,
                                bytes: att.bytes,
                                checksum,
                            });
                        } else {
                            let put = self
                                .blobs
                                .put(
                                    Box::pin(Cursor::new(att.bytes)),
                                    self.config.files.max_blob_bytes,
                                )
                                .await?;
                            staged.push(StagedAttachment::Blob {
                                filename: att.filename,
                                mime_type: att.mime_type,
                                external_uri: format!("blob:sha256/{}", put.sha256_hex),
                                checksum: put.sha256_hex,
                            });
                        }
                    }
                }

                let write_timeout_ms = if has_inline_bytea {
                    self.pools.file_statement_timeout_ms()
                } else {
                    self.pools.default_statement_timeout_ms()
                };
                let write_ctx = TxContext::read_write(
                    auth.db_role.clone(),
                    auth.actor.clone(),
                    Some(reason),
                    write_timeout_ms,
                );
                let payload = OnDemandEmailInsert {
                    target_space,
                    title: prepared.title,
                    body: prepared.body,
                    tags: prepared.tags,
                    starts_on: prepared.starts_on,
                    external_key: prepared.external_key,
                    attachments: staged,
                    link: link_spec,
                };

                let outcome = if has_inline_bytea {
                    self.pools
                        .with_file_user_tx(&write_ctx, move |tx| {
                            Box::pin(insert_on_demand_email_in_tx(tx, payload))
                        })
                        .await?
                } else {
                    self.pools
                        .with_user_tx(&write_ctx, move |tx| {
                            Box::pin(insert_on_demand_email_in_tx(tx, payload))
                        })
                        .await?
                };

                if matches!(
                    outcome.outcome,
                    ImportEmailStatus::Created | ImportEmailStatus::Existing
                ) && let Err(err) = undismiss_email(
                    self.pools.main_pool(),
                    auth.db_role.as_str(),
                    source.id,
                    &outcome.external_key,
                )
                .await
                {
                    tracing::warn!(
                        source_id = %source.id,
                        owner_role = %auth.db_role,
                        error = %err,
                        "failed auto-clearing dismissed triage row after email import"
                    );
                }

                if outcome.outcome == ImportEmailStatus::Created {
                    insert_audit_event(
                        self.pools.main_pool(),
                        &AuditEvent {
                            owner_role: auth.db_role.as_str(),
                            source_id: Some(source.id),
                            action: SourceAuditAction::EmailImported,
                            actor: audit.actor,
                            auth_key_id: audit.auth_key_id,
                            session_jti: audit.session_jti,
                            enc_key_id: Some(self.cipher.key_id()),
                            details: serde_json::json!({
                                "item_id": outcome.item_id,
                                "space": outcome.space,
                                "folder": fetched.folder,
                                "uid": fetched.uid,
                                "attachments_saved": outcome.attachments_saved,
                                "link_added": outcome.link_added,
                            }),
                        },
                    )
                    .await;
                }

                Ok(outcome)
            }
        }
    }

    /// Read-only preview of a single Paperless-ngx document (zero DB writes).
    pub async fn preview_paperless_document(
        &self,
        auth: &AuthUser,
        source_id: Uuid,
        doc_id: u64,
        max_body_chars: usize,
    ) -> Result<PaperlessPreviewOutcome, AppError> {
        validate_paperless_doc_id(doc_id)?;
        let (source, pl_cfg, creds) = self.load_enabled_paperless_source(auth, source_id).await?;
        let doc = self
            .paperless
            .get_document(
                &pl_cfg,
                &creds,
                doc_id,
                &self.config.sources.allowed_private_hosts,
            )
            .await?;

        let external_key = format_paperless_external_key(source.id, doc.doc_id);
        let external_uri = format_paperless_external_uri(doc.doc_id);
        let keys = [external_key.clone()];
        let (existing_map, dismissed_set) = self.resolve_email_statuses(auth, &keys).await?;
        let (import_status, existing_item_id, existing_space) =
            classify_email_status(Some(&external_key), &existing_map, &dismissed_set);

        let limit_chars = max_body_chars.clamp(100, 50_000);
        let (content, content_total_chars, content_truncated) =
            truncate_preview_body(&doc.content, limit_chars);

        Ok(PaperlessPreviewOutcome {
            source_id: source.id,
            source_name: source.name,
            doc_id: doc.doc_id,
            title: doc.title,
            correspondent: doc.correspondent,
            document_type: doc.document_type,
            tags: doc.tags,
            created: doc.created,
            archive_serial_number: doc.archive_serial_number,
            original_file_name: doc.original_file_name,
            external_key,
            external_uri,
            default_save_pdf: pl_cfg.save_pdf,
            import_status,
            existing_item_id,
            existing_space,
            content,
            content_total_chars,
            content_truncated,
        })
    }

    /// Import a single Paperless-ngx document into `context.items` under `SET LOCAL ROLE <auth.db_role>`,
    /// attaching a `vault.files` row (`external_uri = "paperless:doc/<id>"`, plus optional inline PDF
    /// bytes when `save_pdf == true`), optional `context.item_links` link, and auto-clearing any
    /// dismissed triage row in `ingest.email_triage`.
    pub async fn import_paperless_document(
        &self,
        auth: &AuthUser,
        req: ImportPaperlessRequest,
        audit: SyncAuditContext<'_>,
    ) -> Result<ImportPaperlessOutcome, AppError> {
        validate_paperless_doc_id(req.doc_id)?;
        let target_space = match req.space.as_deref() {
            Some(raw) => normalize_target_space(raw)?,
            None => auth.db_role.as_str().to_string(),
        };
        let link_spec = match req.link_to_id {
            Some(to_id) => {
                let rel = match req.link_relation.as_deref() {
                    Some(r) => validate_link_relation(r)?,
                    None => "related_to".to_string(),
                };
                let note = match req.link_note.as_deref() {
                    Some(n) => {
                        let trimmed = n.trim();
                        if trimmed.chars().count() > 500 {
                            return Err(AppError::tool(
                                McpErrorCode::InvalidInput,
                                "Link note must be <= 500 characters.",
                            ));
                        }
                        trimmed.to_string()
                    }
                    None => String::new(),
                };
                Some(LinkSpec {
                    to_id,
                    relation: rel,
                    note,
                })
            }
            None => None,
        };
        let reason = if req.reason.trim().is_empty() {
            "Imported Paperless document via web console".to_string()
        } else {
            req.reason.trim().chars().take(200).collect()
        };

        let (source, pl_cfg, creds) = self
            .load_enabled_paperless_source(auth, req.source_id)
            .await?;
        let doc = self
            .paperless
            .get_document(
                &pl_cfg,
                &creds,
                req.doc_id,
                &self.config.sources.allowed_private_hosts,
            )
            .await?;

        let prepared = prepare_paperless_item_for_import(
            source.id,
            &source.name,
            &pl_cfg,
            &doc,
            req.title.as_deref(),
            &req.tags,
        );
        let effective_save_pdf = req.save_pdf.unwrap_or(pl_cfg.save_pdf);

        let preflight_ctx = TxContext::read_only(
            auth.db_role.clone(),
            auth.actor.clone(),
            self.pools.default_statement_timeout_ms(),
        );
        let pf_key = prepared.external_key.clone();
        let pf_space = target_space.clone();
        let pf_role = auth.db_role.as_str().to_string();
        let pf_link_to = link_spec.as_ref().map(|l| l.to_id);

        enum PaperlessPreflight {
            Archived {
                id: Uuid,
                space: String,
                title: String,
            },
            Existing {
                id: Uuid,
                space: String,
                title: String,
            },
            ReadyToCreate {
                can_access_vault: bool,
            },
        }

        let preflight = self
            .pools
            .with_user_tx(&preflight_ctx, move |tx| {
                Box::pin(async move {
                    let existing = sqlx::query(
                        "SELECT id, space, title, (archived_at IS NOT NULL) AS archived, context.my_item_access(id) AS my_access
                         FROM context.items
                         WHERE external_key = $1
                         ORDER BY archived_at NULLS FIRST, updated_at DESC
                         LIMIT 1",
                    )
                    .bind(&pf_key)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;

                    if let Some(row) = existing {
                        let id: Uuid = row.get("id");
                        let space: String = row.get("space");
                        let title: String = row.get("title");
                        let archived: bool = row.get("archived");
                        let my_access: i16 = row.get("my_access");
                        if archived {
                            return Ok(PaperlessPreflight::Archived { id, space, title });
                        }
                        if let Some(to_id) = pf_link_to {
                            if to_id == id {
                                return Err(AppError::tool(
                                    McpErrorCode::InvalidInput,
                                    "Cannot link an item to itself.",
                                ));
                            }
                            if my_access < 2 {
                                return Err(AppError::tool(
                                    McpErrorCode::WriteAccessDenied,
                                    "You have read-only access to the existing imported document and cannot add links from it.",
                                ));
                            }
                            let target_ok = sqlx::query("SELECT 1 FROM context.items WHERE id = $1")
                                .bind(to_id)
                                .fetch_optional(&mut **tx)
                                .await
                                .map_err(AppError::from_sqlx)?;
                            if target_ok.is_none() {
                                return Err(AppError::tool(
                                    McpErrorCode::NotFound,
                                    "Link target item not found or not accessible.",
                                ));
                            }
                        }
                        return Ok(PaperlessPreflight::Existing { id, space, title });
                    }

                    if pf_space != pf_role {
                        let circle_access: i16 =
                            sqlx::query_scalar("SELECT context.my_circle_access($1)")
                                .bind(&pf_space)
                                .fetch_one(&mut **tx)
                                .await
                                .map_err(AppError::from_sqlx)?;
                        if circle_access < 2 {
                            return Err(AppError::tool(
                                McpErrorCode::SpaceAccessDenied,
                                "Target space does not exist or you do not have write access to it.",
                            ));
                        }
                    }

                    if let Some(to_id) = pf_link_to {
                        let target_ok = sqlx::query("SELECT 1 FROM context.items WHERE id = $1")
                            .bind(to_id)
                            .fetch_optional(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?;
                        if target_ok.is_none() {
                            return Err(AppError::tool(
                                McpErrorCode::NotFound,
                                "Link target item not found or not accessible.",
                            ));
                        }
                    }

                    let has_vault_schema: bool = sqlx::query_scalar(
                        "SELECT pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')",
                    )
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    let can_access_vault = if has_vault_schema {
                        sqlx::query_scalar::<_, bool>(
                            "SELECT pg_catalog.has_table_privilege(current_user, 'vault.files', 'INSERT')",
                        )
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                    } else {
                        false
                    };

                    Ok(PaperlessPreflight::ReadyToCreate { can_access_vault })
                })
            })
            .await?;

        match preflight {
            PaperlessPreflight::Archived { id, space, title } => Ok(ImportPaperlessOutcome {
                outcome: ImportEmailStatus::ArchivedSkip,
                item_id: id,
                space,
                title,
                external_key: prepared.external_key,
                external_uri: prepared.external_uri,
                pdf_saved: false,
                attachments_saved: 0,
                link_added: false,
            }),
            PaperlessPreflight::Existing { id, space, title } => {
                let link_added = if let Some(link) = link_spec {
                    let write_ctx = TxContext::read_write(
                        auth.db_role.clone(),
                        auth.actor.clone(),
                        Some(reason),
                        self.pools.default_statement_timeout_ms(),
                    );
                    self.pools
                        .with_user_tx(&write_ctx, move |tx| {
                            Box::pin(async move { upsert_item_link_in_tx(tx, id, &link).await })
                        })
                        .await?
                } else {
                    false
                };
                if let Err(err) = undismiss_triage_key(
                    self.pools.main_pool(),
                    auth.db_role.as_str(),
                    source.id,
                    &prepared.external_key,
                )
                .await
                {
                    tracing::warn!(
                        source_id = %source.id,
                        owner_role = %auth.db_role,
                        error = %err,
                        "failed auto-clearing dismissed triage row on existing Paperless import"
                    );
                }
                Ok(ImportPaperlessOutcome {
                    outcome: ImportEmailStatus::Existing,
                    item_id: id,
                    space,
                    title,
                    external_key: prepared.external_key,
                    external_uri: prepared.external_uri,
                    pdf_saved: false,
                    attachments_saved: 0,
                    link_added,
                })
            }
            PaperlessPreflight::ReadyToCreate { can_access_vault } => {
                let (pdf_bytes, filename) = if can_access_vault && effective_save_pdf {
                    let downloaded = self
                        .paperless
                        .download_document_pdf(
                            &pl_cfg,
                            &creds,
                            doc.doc_id,
                            &self.config.sources.allowed_private_hosts,
                        )
                        .await?;
                    (Some(downloaded.bytes), downloaded.filename)
                } else {
                    (None, prepared.filename)
                };

                let has_inline_pdf = pdf_bytes.is_some();
                let write_timeout_ms = if has_inline_pdf {
                    self.pools.file_statement_timeout_ms()
                } else {
                    self.pools.default_statement_timeout_ms()
                };
                let write_ctx = TxContext::read_write(
                    auth.db_role.clone(),
                    auth.actor.clone(),
                    Some(reason),
                    write_timeout_ms,
                );
                let payload = OnDemandPaperlessInsert {
                    target_space,
                    title: prepared.title,
                    body: prepared.body,
                    tags: prepared.tags,
                    starts_on: prepared.starts_on,
                    external_key: prepared.external_key,
                    external_uri: prepared.external_uri,
                    filename,
                    can_access_vault,
                    pdf_bytes,
                    link: link_spec,
                };

                let outcome = if has_inline_pdf {
                    self.pools
                        .with_file_user_tx(&write_ctx, move |tx| {
                            Box::pin(insert_on_demand_paperless_in_tx(tx, payload))
                        })
                        .await?
                } else {
                    self.pools
                        .with_user_tx(&write_ctx, move |tx| {
                            Box::pin(insert_on_demand_paperless_in_tx(tx, payload))
                        })
                        .await?
                };

                if matches!(
                    outcome.outcome,
                    ImportEmailStatus::Created | ImportEmailStatus::Existing
                ) && let Err(err) = undismiss_triage_key(
                    self.pools.main_pool(),
                    auth.db_role.as_str(),
                    source.id,
                    &outcome.external_key,
                )
                .await
                {
                    tracing::warn!(
                        source_id = %source.id,
                        owner_role = %auth.db_role,
                        error = %err,
                        "failed auto-clearing dismissed triage row after Paperless import"
                    );
                }

                if outcome.outcome == ImportEmailStatus::Created {
                    insert_audit_event(
                        self.pools.main_pool(),
                        &AuditEvent {
                            owner_role: auth.db_role.as_str(),
                            source_id: Some(source.id),
                            action: SourceAuditAction::EmailImported,
                            actor: audit.actor,
                            auth_key_id: audit.auth_key_id,
                            session_jti: audit.session_jti,
                            enc_key_id: Some(self.cipher.key_id()),
                            details: serde_json::json!({
                                "kind": "paperless",
                                "item_id": outcome.item_id,
                                "space": outcome.space,
                                "doc_id": req.doc_id,
                                "pdf_saved": outcome.pdf_saved,
                                "attachments_saved": outcome.attachments_saved,
                                "link_added": outcome.link_added,
                            }),
                        },
                    )
                    .await;
                }

                Ok(outcome)
            }
        }
    }

    /// Dismiss a Paperless-ngx document in `ingest.email_triage` and return its effective status.
    pub async fn dismiss_paperless_document(
        &self,
        auth: &AuthUser,
        source_id: Uuid,
        doc_id: u64,
        audit_meta: SourceAuditMeta<'_>,
    ) -> Result<PaperlessTriageOutcome, AppError> {
        self.mutate_paperless_triage(auth, source_id, doc_id, audit_meta, true)
            .await
    }

    /// Remove a dismissed Paperless-ngx document from `ingest.email_triage` and return its effective status.
    pub async fn undismiss_paperless_document(
        &self,
        auth: &AuthUser,
        source_id: Uuid,
        doc_id: u64,
        audit_meta: SourceAuditMeta<'_>,
    ) -> Result<PaperlessTriageOutcome, AppError> {
        self.mutate_paperless_triage(auth, source_id, doc_id, audit_meta, false)
            .await
    }

    async fn mutate_paperless_triage(
        &self,
        auth: &AuthUser,
        source_id: Uuid,
        doc_id: u64,
        audit_meta: SourceAuditMeta<'_>,
        dismiss: bool,
    ) -> Result<PaperlessTriageOutcome, AppError> {
        // Verify source ownership BEFORE validating doc_id so cross-user probes return uniform 404.
        let Some(src) =
            get_user_source(self.pools.main_pool(), auth.db_role.as_str(), source_id).await?
        else {
            return Err(AppError::tool(
                McpErrorCode::NotFound,
                "Paperless source not found.",
            ));
        };
        if src.kind != SourceKind::Paperless {
            return Err(AppError::tool(
                McpErrorCode::InvalidInput,
                "Source is not a Paperless-ngx connector.",
            ));
        }
        validate_paperless_doc_id(doc_id)?;
        let external_key = format_paperless_external_key(source_id, doc_id);

        if dismiss {
            dismiss_triage_key_with_audit(
                self.pools.main_pool(),
                auth.db_role.as_str(),
                source_id,
                &external_key,
                audit_meta,
            )
            .await?;
        } else {
            let _ = undismiss_triage_key_with_audit(
                self.pools.main_pool(),
                auth.db_role.as_str(),
                source_id,
                &external_key,
                audit_meta,
            )
            .await?;
        }

        let import_status = self
            .resolve_single_email_status(auth, &external_key)
            .await?;

        Ok(PaperlessTriageOutcome {
            source_id,
            doc_id,
            external_key,
            import_status,
        })
    }
}

/// Query imported-item counts and up to 5 most recent active imported items per source
/// across all caller-visible spaces (`email:<src32>:%` and `paperless:<src32>:%`), respecting full RLS.
pub async fn query_source_import_stats(
    pools: &DbPools,
    auth: &AuthUser,
    source_ids: &[Uuid],
) -> Result<HashMap<Uuid, SourceImportStats>, AppError> {
    if source_ids.is_empty() {
        return Ok(HashMap::new());
    }

    let mut prefix_to_id: HashMap<String, Uuid> = HashMap::with_capacity(source_ids.len());
    let mut patterns: Vec<String> = Vec::with_capacity(source_ids.len() * 2);
    for &id in source_ids {
        let src32 = id.simple().to_string();
        if prefix_to_id.insert(src32.clone(), id).is_none() {
            patterns.push(format!("email:{src32}:%"));
            patterns.push(format!("paperless:{src32}:%"));
        }
    }

    let tx_ctx = TxContext::read_only(
        auth.db_role.clone(),
        auth.actor.clone(),
        pools.default_statement_timeout_ms(),
    );

    let (counts, recents) = pools
        .with_user_tx(&tx_ctx, move |tx| {
            Box::pin(async move {
                let count_rows = sqlx::query(
                    "SELECT split_part(external_key, ':', 2) AS src32, COUNT(*)::BIGINT AS cnt
                     FROM context.active_items
                     WHERE external_key LIKE ANY($1)
                     GROUP BY 1",
                )
                .bind(&patterns)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let mut counts: HashMap<String, i64> = HashMap::with_capacity(count_rows.len());
                for row in count_rows {
                    let src32: String = row.get("src32");
                    let cnt: i64 = row.get("cnt");
                    counts.insert(src32, cnt);
                }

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
                           FROM context.item_links l
                           WHERE l.from_id = i.id OR l.to_id = i.id
                         ) AS link_count,
                         ROW_NUMBER() OVER (
                           PARTITION BY split_part(i.external_key, ':', 2)
                           ORDER BY i.updated_at DESC
                         ) AS rn
                       FROM context.active_items i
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
                .map_err(AppError::from_sqlx)?;

                let mut recents: HashMap<String, Vec<SourceImportedEmailSummary>> = HashMap::new();
                for row in recent_rows {
                    let src32: String = row.get("src32");
                    recents
                        .entry(src32)
                        .or_default()
                        .push(SourceImportedEmailSummary {
                            id: row.get("id"),
                            title: row.get("title"),
                            space: row.get("space"),
                            updated_at: row.get("updated_at"),
                            link_count: row.get("link_count"),
                        });
                }

                Ok((counts, recents))
            })
        })
        .await?;

    let mut out: HashMap<Uuid, SourceImportStats> = HashMap::with_capacity(prefix_to_id.len());
    for (src32, id) in prefix_to_id {
        let imported_count = counts.get(&src32).copied().unwrap_or(0);
        let recent_imported = recents.get(&src32).cloned().unwrap_or_default();
        out.insert(
            id,
            SourceImportStats {
                imported_count,
                recent_imported,
            },
        );
    }
    Ok(out)
}

struct LinkSpec {
    to_id: Uuid,
    relation: String,
    note: String,
}

struct OnDemandEmailInsert {
    target_space: String,
    title: String,
    body: String,
    tags: Vec<String>,
    starts_on: Option<DateTime<Utc>>,
    external_key: String,
    attachments: Vec<StagedAttachment>,
    link: Option<LinkSpec>,
}

async fn upsert_item_link_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    from_id: Uuid,
    link: &LinkSpec,
) -> Result<bool, AppError> {
    if from_id == link.to_id {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Cannot link an item to itself.",
        ));
    }
    let existing_note: Option<String> = sqlx::query_scalar(
        "SELECT note FROM context.item_links WHERE from_id = $1 AND to_id = $2 AND relation = $3",
    )
    .bind(from_id)
    .bind(link.to_id)
    .bind(&link.relation)
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    sqlx::query(
        "INSERT INTO context.item_links (from_id, to_id, relation, note)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (from_id, to_id, relation) DO UPDATE SET note = EXCLUDED.note",
    )
    .bind(from_id)
    .bind(link.to_id)
    .bind(&link.relation)
    .bind(&link.note)
    .execute(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    Ok(existing_note.as_deref() != Some(link.note.as_str()))
}

async fn insert_on_demand_email_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    payload: OnDemandEmailInsert,
) -> Result<ImportEmailOutcome, AppError> {
    // Re-check across all visible spaces inside the write tx to handle concurrent imports cleanly.
    let existing = sqlx::query(
        "SELECT id, space, title, (archived_at IS NOT NULL) AS archived, context.my_item_access(id) AS my_access
         FROM context.items
         WHERE external_key = $1
         ORDER BY archived_at NULLS FIRST, updated_at DESC
         LIMIT 1",
    )
    .bind(&payload.external_key)
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    if let Some(row) = existing {
        let id: Uuid = row.get("id");
        let space: String = row.get("space");
        let title: String = row.get("title");
        let archived: bool = row.get("archived");
        let my_access: i16 = row.get("my_access");
        if archived {
            return Ok(ImportEmailOutcome {
                outcome: ImportEmailStatus::ArchivedSkip,
                item_id: id,
                space,
                title,
                external_key: payload.external_key,
                attachments_saved: 0,
                link_added: false,
            });
        }
        let link_added = if let Some(ref link) = payload.link {
            if my_access < 2 {
                return Err(AppError::tool(
                    McpErrorCode::WriteAccessDenied,
                    "You have read-only access to the existing imported email and cannot add links from it.",
                ));
            }
            upsert_item_link_in_tx(tx, id, link).await?
        } else {
            false
        };
        return Ok(ImportEmailOutcome {
            outcome: ImportEmailStatus::Existing,
            item_id: id,
            space,
            title,
            external_key: payload.external_key,
            attachments_saved: 0,
            link_added,
        });
    }

    let inserted_row = sqlx::query(
        "INSERT INTO context.items (space, title, body, tags, starts_on, external_key)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (space, external_key)
           WHERE external_key IS NOT NULL AND archived_at IS NULL
         DO NOTHING
         RETURNING id, space, title",
    )
    .bind(&payload.target_space)
    .bind(&payload.title)
    .bind(&payload.body)
    .bind(&payload.tags)
    .bind(payload.starts_on)
    .bind(&payload.external_key)
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let Some(inserted_row) = inserted_row else {
        // Concurrent import or background sync won the unique active (space, external_key) race.
        // Re-select the winning visible active row and return idempotent `existing` (applying
        // optional link if caller has write access).
        let winner = sqlx::query(
            "SELECT id, space, title, context.my_item_access(id) AS my_access
             FROM context.items
             WHERE external_key = $1 AND archived_at IS NULL
             ORDER BY updated_at DESC
             LIMIT 1",
        )
        .bind(&payload.external_key)
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;

        let Some(row) = winner else {
            return Err(AppError::Conflict(
                "Email was concurrently imported in this space; retry to inspect the existing item."
                    .to_string(),
            ));
        };
        let id: Uuid = row.get("id");
        let space: String = row.get("space");
        let title: String = row.get("title");
        let my_access: i16 = row.get("my_access");
        let link_added = if let Some(ref link) = payload.link {
            if my_access < 2 {
                return Err(AppError::tool(
                    McpErrorCode::WriteAccessDenied,
                    "You have read-only access to the existing imported email and cannot add links from it.",
                ));
            }
            upsert_item_link_in_tx(tx, id, link).await?
        } else {
            false
        };
        return Ok(ImportEmailOutcome {
            outcome: ImportEmailStatus::Existing,
            item_id: id,
            space,
            title,
            external_key: payload.external_key,
            attachments_saved: 0,
            link_added,
        });
    };

    let item_id: Uuid = inserted_row.get("id");
    let space: String = inserted_row.get("space");
    let title: String = inserted_row.get("title");

    let mut attachments_saved = 0u32;
    for att in payload.attachments {
        let rows_affected = match att {
            StagedAttachment::Blob {
                filename,
                mime_type,
                external_uri,
                checksum,
            } => sqlx::query(
                "INSERT INTO vault.files (item_id, filename, description, mime_type, external_uri, checksum)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (item_id, external_uri)
                   WHERE external_uri IS NOT NULL AND archived_at IS NULL
                 DO NOTHING",
            )
            .bind(item_id)
            .bind(&filename)
            .bind("Email attachment")
            .bind(mime_type)
            .bind(&external_uri)
            .bind(&checksum)
            .execute(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?
            .rows_affected(),
            StagedAttachment::Inline {
                filename,
                mime_type,
                bytes,
                checksum,
            } => sqlx::query(
                "INSERT INTO vault.files (item_id, filename, description, mime_type, data)
                 SELECT $1::uuid, $2::text, $3::text, $4::text, $5::bytea
                 WHERE NOT EXISTS (
                   SELECT 1
                   FROM vault.files
                   WHERE item_id = $1
                     AND checksum = $6
                     AND archived_at IS NULL
                 )",
            )
            .bind(item_id)
            .bind(&filename)
            .bind("Email attachment")
            .bind(mime_type)
            .bind(bytes.as_slice())
            .bind(&checksum)
            .execute(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?
            .rows_affected(),
        };
        if rows_affected > 0 {
            attachments_saved = attachments_saved.saturating_add(1);
        }
    }

    let link_added = if let Some(ref link) = payload.link {
        upsert_item_link_in_tx(tx, item_id, link).await?
    } else {
        false
    };

    Ok(ImportEmailOutcome {
        outcome: ImportEmailStatus::Created,
        item_id,
        space,
        title,
        external_key: payload.external_key,
        attachments_saved,
        link_added,
    })
}

struct OnDemandPaperlessInsert {
    target_space: String,
    title: String,
    body: String,
    tags: Vec<String>,
    starts_on: Option<DateTime<Utc>>,
    external_key: String,
    external_uri: String,
    filename: String,
    can_access_vault: bool,
    pdf_bytes: Option<Vec<u8>>,
    link: Option<LinkSpec>,
}

async fn insert_on_demand_paperless_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    payload: OnDemandPaperlessInsert,
) -> Result<ImportPaperlessOutcome, AppError> {
    let existing = sqlx::query(
        "SELECT id, space, title, (archived_at IS NOT NULL) AS archived, context.my_item_access(id) AS my_access
         FROM context.items
         WHERE external_key = $1
         ORDER BY archived_at NULLS FIRST, updated_at DESC
         LIMIT 1",
    )
    .bind(&payload.external_key)
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    if let Some(row) = existing {
        let id: Uuid = row.get("id");
        let space: String = row.get("space");
        let title: String = row.get("title");
        let archived: bool = row.get("archived");
        let my_access: i16 = row.get("my_access");
        if archived {
            return Ok(ImportPaperlessOutcome {
                outcome: ImportEmailStatus::ArchivedSkip,
                item_id: id,
                space,
                title,
                external_key: payload.external_key,
                external_uri: payload.external_uri,
                pdf_saved: false,
                attachments_saved: 0,
                link_added: false,
            });
        }
        let link_added = if let Some(ref link) = payload.link {
            if my_access < 2 {
                return Err(AppError::tool(
                    McpErrorCode::WriteAccessDenied,
                    "You have read-only access to the existing imported document and cannot add links from it.",
                ));
            }
            upsert_item_link_in_tx(tx, id, link).await?
        } else {
            false
        };
        return Ok(ImportPaperlessOutcome {
            outcome: ImportEmailStatus::Existing,
            item_id: id,
            space,
            title,
            external_key: payload.external_key,
            external_uri: payload.external_uri,
            pdf_saved: false,
            attachments_saved: 0,
            link_added,
        });
    }

    let inserted_row = sqlx::query(
        "INSERT INTO context.items (space, title, body, tags, starts_on, external_key)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (space, external_key)
           WHERE external_key IS NOT NULL AND archived_at IS NULL
         DO NOTHING
         RETURNING id, space, title",
    )
    .bind(&payload.target_space)
    .bind(&payload.title)
    .bind(&payload.body)
    .bind(&payload.tags)
    .bind(payload.starts_on)
    .bind(&payload.external_key)
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let Some(inserted_row) = inserted_row else {
        let winner = sqlx::query(
            "SELECT id, space, title, context.my_item_access(id) AS my_access
             FROM context.items
             WHERE external_key = $1 AND archived_at IS NULL
             ORDER BY updated_at DESC
             LIMIT 1",
        )
        .bind(&payload.external_key)
        .fetch_optional(&mut **tx)
        .await
        .map_err(AppError::from_sqlx)?;

        let Some(row) = winner else {
            return Err(AppError::Conflict(
                "Paperless document was concurrently imported in this space; retry to inspect the existing item."
                    .to_string(),
            ));
        };
        let id: Uuid = row.get("id");
        let space: String = row.get("space");
        let title: String = row.get("title");
        let my_access: i16 = row.get("my_access");
        let link_added = if let Some(ref link) = payload.link {
            if my_access < 2 {
                return Err(AppError::tool(
                    McpErrorCode::WriteAccessDenied,
                    "You have read-only access to the existing imported document and cannot add links from it.",
                ));
            }
            upsert_item_link_in_tx(tx, id, link).await?
        } else {
            false
        };
        return Ok(ImportPaperlessOutcome {
            outcome: ImportEmailStatus::Existing,
            item_id: id,
            space,
            title,
            external_key: payload.external_key,
            external_uri: payload.external_uri,
            pdf_saved: false,
            attachments_saved: 0,
            link_added,
        });
    };

    let item_id: Uuid = inserted_row.get("id");
    let space: String = inserted_row.get("space");
    let title: String = inserted_row.get("title");

    let mut attachments_saved = 0u32;
    let mut pdf_saved = false;
    if payload.can_access_vault {
        let rows_affected = if let Some(ref bytes) = payload.pdf_bytes {
            sqlx::query(
                "INSERT INTO vault.files (item_id, filename, description, mime_type, external_uri, data)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (item_id, external_uri)
                   WHERE external_uri IS NOT NULL AND archived_at IS NULL
                 DO NOTHING",
            )
            .bind(item_id)
            .bind(&payload.filename)
            .bind("Paperless-ngx PDF copy")
            .bind("application/pdf")
            .bind(&payload.external_uri)
            .bind(bytes.as_slice())
            .execute(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?
            .rows_affected()
        } else {
            sqlx::query(
                "INSERT INTO vault.files (item_id, filename, description, mime_type, external_uri)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (item_id, external_uri)
                   WHERE external_uri IS NOT NULL AND archived_at IS NULL
                 DO NOTHING",
            )
            .bind(item_id)
            .bind(&payload.filename)
            .bind("Paperless-ngx document reference")
            .bind("application/pdf")
            .bind(&payload.external_uri)
            .execute(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?
            .rows_affected()
        };
        if rows_affected > 0 {
            attachments_saved = 1;
            pdf_saved = payload.pdf_bytes.is_some();
        }
    }

    let link_added = if let Some(ref link) = payload.link {
        upsert_item_link_in_tx(tx, item_id, link).await?
    } else {
        false
    };

    Ok(ImportPaperlessOutcome {
        outcome: ImportEmailStatus::Created,
        item_id,
        space,
        title,
        external_key: payload.external_key,
        external_uri: payload.external_uri,
        pdf_saved,
        attachments_saved,
        link_added,
    })
}

fn resolve_search_folder(requested: &str, configured_folders: &[String]) -> String {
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
/// `context.items` active -> `Imported` > archived -> `Archived` > `ingest.email_triage` -> `Dismissed` > `New`.
fn classify_email_status(
    ext_key: Option<&str>,
    existing_map: &HashMap<String, (Uuid, String, bool)>,
    dismissed_set: &HashSet<String>,
) -> (EmailImportStatus, Option<Uuid>, Option<String>) {
    let Some(key) = ext_key else {
        return (EmailImportStatus::New, None, None);
    };
    if let Some((id, space, archived)) = existing_map.get(key) {
        if *archived {
            return (EmailImportStatus::Archived, Some(*id), Some(space.clone()));
        }
        return (EmailImportStatus::Imported, Some(*id), Some(space.clone()));
    }
    if dismissed_set.contains(key) {
        return (EmailImportStatus::Dismissed, None, None);
    }
    (EmailImportStatus::New, None, None)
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
fn merge_feed_hits_with_fair_quota(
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

/// Annotate merged raw feed hits against live Postgres status maps and compute per-source
/// `hit_count` and `new_count` alongside overall `EmailFeedCounts`.
fn annotate_feed_payload(
    mut sources: Vec<EmailFeedSourceStatus>,
    hits: Vec<RawFeedHit>,
    existing_map: &HashMap<String, (Uuid, String, bool)>,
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
        let (import_status, existing_item_id, existing_space) =
            classify_email_status(raw.external_key.as_deref(), existing_map, dismissed_set);
        *hit_count_by_source.entry(raw.source_id).or_insert(0) += 1;
        match import_status {
            EmailImportStatus::New => {
                counts.new += 1;
                *new_count_by_source.entry(raw.source_id).or_insert(0) += 1;
            }
            EmailImportStatus::Imported => counts.imported += 1,
            EmailImportStatus::Dismissed => counts.dismissed += 1,
            EmailImportStatus::Archived => counts.archived += 1,
        }
        counts.total += 1;
        let hit = match raw.payload {
            RawFeedHitPayload::Imap {
                folder,
                uidvalidity,
                hit,
            } => EmailFeedHit {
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
                external_key: raw.external_key,
                import_status,
                existing_item_id,
                existing_space,
                doc_id: None,
                correspondent: None,
                document_type: None,
                paperless_tags: None,
                original_file_name: None,
                external_uri: None,
                archive_serial_number: None,
            },
            RawFeedHitPayload::Paperless(doc) => {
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
                    existing_item_id,
                    existing_space,
                    doc_id: Some(doc.doc_id),
                    correspondent: doc.correspondent,
                    document_type: doc.document_type,
                    paperless_tags: Some(doc.tags),
                    original_file_name: doc.original_file_name,
                    external_uri: Some(external_uri),
                    archive_serial_number: doc.archive_serial_number,
                }
            }
        };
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
fn compute_feed_pagination(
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
fn sanitize_feed_source_error(err: &AppError) -> String {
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

fn truncate_preview_body(raw: &str, max_chars: usize) -> (String, usize, bool) {
    let trimmed = raw.trim();
    let total = trimmed.chars().count();
    if total <= max_chars {
        (trimmed.to_string(), total, false)
    } else {
        let truncated: String = trimmed.chars().take(max_chars).collect();
        (truncated, total, true)
    }
}

fn normalize_target_space(raw: &str) -> Result<String, AppError> {
    let norm = raw.trim().to_ascii_lowercase();
    let mut bytes = norm.bytes();
    let valid = !norm.is_empty()
        && norm.len() <= 63
        && bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'));
    if !valid {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Invalid space name (expected lowercase identifier such as 'alice', 'home', or 'family').",
        ));
    }
    Ok(norm)
}

fn validate_link_relation(raw: &str) -> Result<String, AppError> {
    let norm = raw.trim().to_ascii_lowercase();
    let mut bytes = norm.bytes();
    let valid = !norm.is_empty()
        && norm.len() <= 32
        && bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !valid {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            "Invalid link_relation (expected lowercase slug like 'part_of', 'evidence_for', 'supersedes', or 'related_to').",
        ));
    }
    Ok(norm)
}

fn normalize_attachment_indices(indices: &[usize]) -> Result<Vec<usize>, AppError> {
    if indices.len() > MAX_ATTACHMENT_INDICES {
        return Err(AppError::tool(
            McpErrorCode::InvalidInput,
            format!("Too many attachment_indices: maximum is {MAX_ATTACHMENT_INDICES}."),
        ));
    }
    let mut out = indices.to_vec();
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

fn parse_email_for_import(
    raw_bytes: &[u8],
    save_attachments: Option<bool>,
    attachment_indices: Option<&[usize]>,
    max_attachment_bytes: u64,
) -> Result<ParsedEmail, AppError> {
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
        Err(ParseEmailWithSelectionError::MalformedMessage) => Err(AppError::UnprocessableEntity(
            "Unable to parse RFC 5322 email message.".to_string(),
        )),
        Err(ParseEmailWithSelectionError::InvalidAttachmentIndex { index, count }) => {
            Err(AppError::tool(
                McpErrorCode::InvalidInput,
                format!("Invalid attachment index {index}: email has {count} attachment(s)."),
            ))
        }
    }
}

struct AtomicEmailInsert {
    target_space: String,
    title: String,
    body: String,
    tags: Vec<String>,
    starts_on: Option<chrono::DateTime<chrono::Utc>>,
    external_key: String,
    attachments: Vec<StagedAttachment>,
}

async fn insert_email_and_attachments_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    payload: AtomicEmailInsert,
) -> Result<UpsertEmailResult, AppError> {
    // Re-check archived rows inside the write tx in case an item was archived concurrently.
    let archived_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
           SELECT 1
           FROM context.items
           WHERE space = $1 AND external_key = $2 AND archived_at IS NOT NULL
         )",
    )
    .bind(&payload.target_space)
    .bind(&payload.external_key)
    .fetch_one(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    if archived_exists {
        return Ok(UpsertEmailResult {
            inserted: false,
            attached_files: 0,
        });
    }

    let inserted_row = sqlx::query(
        "INSERT INTO context.items (space, title, body, tags, starts_on, external_key)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (space, external_key)
           WHERE external_key IS NOT NULL AND archived_at IS NULL
         DO NOTHING
         RETURNING id",
    )
    .bind(&payload.target_space)
    .bind(&payload.title)
    .bind(&payload.body)
    .bind(&payload.tags)
    .bind(payload.starts_on)
    .bind(&payload.external_key)
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;

    let Some(row) = inserted_row else {
        // Concurrent sync already inserted this `(space, external_key)`; skip attachments.
        return Ok(UpsertEmailResult {
            inserted: false,
            attached_files: 0,
        });
    };
    let item_id: Uuid = row.get("id");

    let mut attached_files = 0u32;
    for att in payload.attachments {
        let rows_affected = match att {
            StagedAttachment::Blob {
                filename,
                mime_type,
                external_uri,
                checksum,
            } => sqlx::query(
                "INSERT INTO vault.files (item_id, filename, description, mime_type, external_uri, checksum)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (item_id, external_uri)
                   WHERE external_uri IS NOT NULL AND archived_at IS NULL
                 DO NOTHING",
            )
            .bind(item_id)
            .bind(&filename)
            .bind("Email attachment")
            .bind(mime_type)
            .bind(&external_uri)
            .bind(&checksum)
            .execute(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?
            .rows_affected(),
            StagedAttachment::Inline {
                filename,
                mime_type,
                bytes,
                checksum,
            } => sqlx::query(
                "INSERT INTO vault.files (item_id, filename, description, mime_type, data)
                 SELECT $1::uuid, $2::text, $3::text, $4::text, $5::bytea
                 WHERE NOT EXISTS (
                   SELECT 1
                   FROM vault.files
                   WHERE item_id = $1
                     AND checksum = $6
                     AND archived_at IS NULL
                 )",
            )
            .bind(item_id)
            .bind(&filename)
            .bind("Email attachment")
            .bind(mime_type)
            .bind(bytes.as_slice())
            .bind(&checksum)
            .execute(&mut **tx)
            .await
            .map_err(AppError::from_sqlx)?
            .rows_affected(),
        };
        if rows_affected > 0 {
            attached_files = attached_files.saturating_add(1);
        }
    }

    Ok(UpsertEmailResult {
        inserted: true,
        attached_files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_flight_guard_enforces_single_flight_and_releases_on_error_and_panic() -> anyhow::Result<()>
    {
        let set = Mutex::new(HashSet::new());
        let id = Uuid::now_v7();

        // 1. Acquire blocks concurrent re-entry, drop releases cleanly
        {
            let _guard =
                InFlightGuard::try_acquire(&set, id).context("initial acquire succeeds")?;
            assert!(
                InFlightGuard::try_acquire(&set, id).is_none(),
                "second acquire while held must fail"
            );
        }
        assert!(
            InFlightGuard::try_acquire(&set, id).is_some(),
            "acquire after drop must succeed"
        );

        // 2. Early error return drops guard
        let err_run = || -> Result<()> {
            let _guard =
                InFlightGuard::try_acquire(&set, id).ok_or_else(|| anyhow!("already in flight"))?;
            Err(anyhow!("simulated sync error"))
        };
        assert!(err_run().is_err());
        assert!(
            InFlightGuard::try_acquire(&set, id).is_some(),
            "acquire after error return must succeed"
        );

        // 3. Panic while holding guard still releases ID without wedging mutex
        let guard = InFlightGuard::try_acquire(&set, id).context("acquire before panic")?;
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _guard = guard;
            panic!("simulated sync panic");
        }));
        assert!(panicked.is_err());
        assert!(
            InFlightGuard::try_acquire(&set, id).is_some(),
            "acquire after panic must succeed"
        );
        Ok(())
    }

    #[tokio::test]
    async fn in_flight_guard_releases_on_async_cancellation_and_timeout() -> anyhow::Result<()> {
        let set = Arc::new(Mutex::new(HashSet::new()));
        let id = Uuid::now_v7();

        let set_clone = set.clone();
        let timed_out = tokio::time::timeout(Duration::from_millis(20), async move {
            let _guard = InFlightGuard::try_acquire(&set_clone, id)
                .context("acquire inside cancellable future")?;
            assert!(InFlightGuard::try_acquire(&set_clone, id).is_none());
            tokio::time::sleep(Duration::from_secs(60)).await;
            Ok::<(), anyhow::Error>(())
        })
        .await;
        if let Ok(inner) = timed_out {
            inner?;
            anyhow::bail!("future should time out and be dropped");
        }

        // Guard must have been dropped synchronously on cancellation.
        assert!(
            InFlightGuard::try_acquire(&set, id).is_some(),
            "source must not remain wedged after timeout/cancellation"
        );
        Ok(())
    }

    #[test]
    fn advisory_lock_key_is_deterministic_and_distinct_for_close_uuidv7s() {
        let a = Uuid::now_v7();
        let b = Uuid::now_v7();
        assert_eq!(advisory_lock_key(a), advisory_lock_key(a));
        assert_ne!(advisory_lock_key(a), advisory_lock_key(b));
    }

    #[test]
    fn preview_body_truncation_and_link_relation_validation_work() -> anyhow::Result<()> {
        let (body, total, trunc) = truncate_preview_body("  hello world  ", 20);
        assert_eq!(body, "hello world");
        assert_eq!(total, 11);
        assert!(!trunc);

        let (body_ru, total_ru, trunc_ru) = truncate_preview_body("Привет мир", 6);
        assert_eq!(body_ru, "Привет");
        assert_eq!(total_ru, 10);
        assert!(trunc_ru);

        assert_eq!(validate_link_relation("Evidence_For")?, "evidence_for");
        assert!(validate_link_relation("bad-dash").is_err());
        assert!(validate_link_relation("1invalid").is_err());
        assert_eq!(normalize_target_space("  Home ")?, "home");
        assert!(normalize_target_space("bad space").is_err());

        // resolve_search_folder honors explicit folder, else first configured folder, else INBOX
        let configured = vec!["[Gmail]/All Mail".to_string(), "INBOX".to_string()];
        assert_eq!(resolve_search_folder("", &configured), "[Gmail]/All Mail");
        assert_eq!(
            resolve_search_folder("   ", &configured),
            "[Gmail]/All Mail"
        );
        assert_eq!(resolve_search_folder("Receipts", &configured), "Receipts");
        assert_eq!(resolve_search_folder("", &[]), "INBOX");

        // 100-char lower bound matches MCP get_email(max_body_chars: 100)
        let long_body = "x".repeat(250);
        let (short, total_long, trunc_long) =
            truncate_preview_body(&long_body, 100usize.clamp(100, 40_000));
        assert_eq!(short.len(), 100);
        assert_eq!(total_long, 250);
        assert!(trunc_long);
        Ok(())
    }

    fn dummy_cached_payload(tag: &str) -> CachedFeedPayload {
        CachedFeedPayload {
            sources: vec![EmailFeedSourceStatus {
                source_id: Uuid::now_v7(),
                source_name: tag.to_string(),
                kind: SourceKind::Imap,
                folder: "INBOX".to_string(),
                uidvalidity: 1,
                ok: true,
                error: None,
                hit_count: 0,
                new_count: 0,
            }],
            hits: Vec::new(),
            any_source_has_more: false,
            truncated_by_limit: false,
        }
    }

    fn feed_key(owner: &str, query: Option<&str>, limit: usize) -> FeedCacheKey {
        FeedCacheKey {
            owner_role: owner.to_string(),
            source_id: None,
            kind: None,
            folder: None,
            query: query.map(str::to_string),
            from: None,
            subject: None,
            since: None,
            before: None,
            unseen_only: false,
            limit,
        }
    }

    #[test]
    fn feed_header_cache_enforces_tenant_isolation_ttl_caps_and_invalidation() -> Result<()> {
        let ttl = Duration::from_secs(45);
        let mut cache = FeedHeaderCache::new(ttl, 64, 16);
        let t0 = Instant::now();

        // 1. Tenant isolation: identical query for alice vs bob never collides
        let alice_k = feed_key("alice", Some("invoice"), 30);
        let bob_k = feed_key("bob", Some("invoice"), 30);
        cache.insert(alice_k.clone(), dummy_cached_payload("alice-src"), t0);
        cache.insert(bob_k.clone(), dummy_cached_payload("bob-src"), t0);

        let alice_cached = cache
            .get(&alice_k, t0 + Duration::from_secs(10))
            .ok_or_else(|| anyhow!("missing alice cache entry"))?;
        assert_eq!(alice_cached.sources[0].source_name, "alice-src");
        let bob_cached = cache
            .get(&bob_k, t0 + Duration::from_secs(10))
            .ok_or_else(|| anyhow!("missing bob cache entry"))?;
        assert_eq!(bob_cached.sources[0].source_name, "bob-src");

        // 2. TTL expiry: returns None at/after 45s and removes stale entry
        assert!(cache.get(&alice_k, t0 + Duration::from_secs(45)).is_none());
        assert!(cache.get(&bob_k, t0 + Duration::from_secs(46)).is_none());

        // 3. Per-owner cap (<= 16): filling alice's 17th entry evicts alice's LRU ONLY, never bob's!
        let t1 = t0 + Duration::from_secs(50);
        let bob_keep = feed_key("bob", Some("keep"), 30);
        cache.insert(bob_keep.clone(), dummy_cached_payload("bob-keep"), t1);
        for i in 0..16 {
            let k = feed_key("alice", Some(&format!("q{i}")), 30);
            cache.insert(k, dummy_cached_payload(&format!("a{i}")), t1);
        }
        // Touch q0 so q1 becomes Alice's LRU
        assert!(cache.get(&feed_key("alice", Some("q0"), 30), t1).is_some());
        cache.insert(
            feed_key("alice", Some("q16"), 30),
            dummy_cached_payload("a16"),
            t1,
        );

        assert!(
            cache.get(&bob_keep, t1).is_some(),
            "per-owner eviction for alice must never evict bob's entry"
        );
        assert!(
            cache.get(&feed_key("alice", Some("q0"), 30), t1).is_some(),
            "recently accessed q0 must survive per-owner LRU eviction"
        );
        assert!(
            cache.get(&feed_key("alice", Some("q1"), 30), t1).is_none(),
            "least recently used q1 must be evicted when alice exceeds 16 entries"
        );
        assert!(cache.get(&feed_key("alice", Some("q16"), 30), t1).is_some());

        // 4. invalidate_owner clears only target owner
        cache.invalidate_owner("alice");
        assert!(cache.get(&feed_key("alice", Some("q0"), 30), t1).is_none());
        assert!(cache.get(&bob_keep, t1).is_some());

        // 5. Global cap (<= 64): evicts expired entries first, then global LRU
        let mut small = FeedHeaderCache::new(ttl, 3, 2);
        let k_exp = feed_key("u1", Some("old"), 30);
        small.insert(k_exp.clone(), dummy_cached_payload("old"), t0);
        let k_u2 = feed_key("u2", Some("a"), 30);
        let k_u3 = feed_key("u3", Some("a"), 30);
        let t_fresh = t0 + Duration::from_secs(40);
        small.insert(k_u2.clone(), dummy_cached_payload("u2"), t_fresh);
        small.insert(k_u3.clone(), dummy_cached_payload("u3"), t_fresh);
        // At t0 + 46s, k_exp is expired; inserting k_u4 must purge k_exp and keep k_u2 & k_u3!
        let k_u4 = feed_key("u4", Some("a"), 30);
        let t_after_exp = t0 + Duration::from_secs(46);
        small.insert(k_u4.clone(), dummy_cached_payload("u4"), t_after_exp);
        assert!(small.get(&k_exp, t_after_exp).is_none());
        assert!(small.get(&k_u2, t_after_exp).is_some());
        assert!(small.get(&k_u3, t_after_exp).is_some());
        assert!(small.get(&k_u4, t_after_exp).is_some());
        // Inserting k_u5 with all 3 fresh evicts global LRU (k_u2 was touched above before k_u3/k_u4)
        let k_u5 = feed_key("u5", Some("a"), 30);
        small.insert(k_u5.clone(), dummy_cached_payload("u5"), t_after_exp);
        assert_eq!(small.entries.len(), 3);
        assert!(small.get(&k_u2, t_after_exp).is_none());
        assert!(small.get(&k_u5, t_after_exp).is_some());
        Ok(())
    }

    #[test]
    fn compute_feed_pagination_advances_strictly_and_prevents_loops() -> Result<()> {
        let d_dec12 = DateTime::parse_from_rfc3339("2026-12-12T10:00:00Z")?.with_timezone(&Utc);
        let d_dec10 = DateTime::parse_from_rfc3339("2026-12-10T08:00:00Z")?.with_timezone(&Utc);

        // No more available -> None, false
        assert_eq!(
            compute_feed_pagination([Some(d_dec12), Some(d_dec10)], None, false),
            (None, false)
        );

        // First page with more available -> oldest date
        assert_eq!(
            compute_feed_pagination([Some(d_dec12), Some(d_dec10)], None, true),
            (NaiveDate::from_ymd_opt(2026, 12, 10), true)
        );

        // Subsequent page strictly earlier than requested_before -> advances
        assert_eq!(
            compute_feed_pagination([Some(d_dec10)], NaiveDate::from_ymd_opt(2026, 12, 12), true,),
            (NaiveDate::from_ymd_opt(2026, 12, 10), true)
        );

        // Guard against loop: oldest_date >= requested_before -> (None, false)
        assert_eq!(
            compute_feed_pagination([Some(d_dec10)], NaiveDate::from_ymd_opt(2026, 12, 10), true,),
            (None, false)
        );

        // Undated messages -> (None, false)
        assert_eq!(
            compute_feed_pagination([None, None], None, true),
            (None, false)
        );
        Ok(())
    }

    #[test]
    fn classify_email_status_enforces_imported_archived_dismissed_new_precedence() {
        let item_id = Uuid::now_v7();
        let mut existing = HashMap::new();
        existing.insert("k_imp".to_string(), (item_id, "alice".to_string(), false));
        existing.insert("k_arch".to_string(), (item_id, "family".to_string(), true));

        let mut dismissed = HashSet::new();
        dismissed.insert("k_imp".to_string());
        dismissed.insert("k_arch".to_string());
        dismissed.insert("k_dis".to_string());

        // Imported overrides Dismissed
        let (st, id, sp) = classify_email_status(Some("k_imp"), &existing, &dismissed);
        assert_eq!(st, EmailImportStatus::Imported);
        assert_eq!(id, Some(item_id));
        assert_eq!(sp.as_deref(), Some("alice"));

        // Archived overrides Dismissed
        let (st, id, sp) = classify_email_status(Some("k_arch"), &existing, &dismissed);
        assert_eq!(st, EmailImportStatus::Archived);
        assert_eq!(id, Some(item_id));
        assert_eq!(sp.as_deref(), Some("family"));

        // Dismissed when not in context.items
        let (st, id, sp) = classify_email_status(Some("k_dis"), &existing, &dismissed);
        assert_eq!(st, EmailImportStatus::Dismissed);
        assert!(id.is_none());
        assert!(sp.is_none());

        // Unknown or missing key -> New
        assert_eq!(
            classify_email_status(Some("k_new"), &existing, &dismissed).0,
            EmailImportStatus::New
        );
        assert_eq!(
            classify_email_status(None, &existing, &dismissed).0,
            EmailImportStatus::New
        );
    }

    #[test]
    fn sanitize_feed_source_error_never_leaks_secrets_ips_or_sql() {
        let cases = [
            AppError::ServiceUnavailable(
                "IMAP connection failed: tcp connect to 10.0.0.42:993 timed out".into(),
            ),
            AppError::ServiceUnavailable(
                "IMAP login failed for alice@gmail.com password=secret-pw".into(),
            ),
            AppError::ServiceUnavailable("IMAP TLS handshake failed: invalid cert".into()),
            AppError::Internal(anyhow!(
                "sqlx: relation ingest.sources password leak 192.168.1.5"
            )),
        ];
        for err in cases {
            let msg = sanitize_feed_source_error(&err);
            assert!(!msg.contains("10.0.0.42"));
            assert!(!msg.contains("192.168.1.5"));
            assert!(!msg.contains("secret-pw"));
            assert!(!msg.contains("sqlx"));
            assert!(!msg.contains("alice@gmail.com"));
        }
    }

    #[test]
    fn email_feed_request_debug_redacts_query_from_and_subject() {
        let req = EmailFeedRequest {
            source_id: None,
            kind: None,
            folder: Some("INBOX".to_string()),
            query: Some("secret-passport-number".to_string()),
            from: Some("doctor@clinic.example".to_string()),
            subject: Some("Confidential lab results".to_string()),
            since: NaiveDate::from_ymd_opt(2026, 1, 1),
            before: NaiveDate::from_ymd_opt(2026, 12, 31),
            unseen_only: true,
            limit: 20,
            refresh: false,
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("secret-passport-number"));
        assert!(!dbg.contains("doctor@clinic.example"));
        assert!(!dbg.contains("Confidential lab results"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(dbg.contains("INBOX"));
        assert!(dbg.contains("unseen_only: true"));
    }

    fn make_raw_hit(
        source_id: Uuid,
        source_name: &str,
        uid: u32,
        day: u32,
        ext_key: &str,
    ) -> Result<RawFeedHit> {
        let dt = DateTime::parse_from_rfc3339(&format!("2026-12-{day:02}T12:00:00Z"))?
            .with_timezone(&Utc);
        Ok(RawFeedHit {
            source_id,
            source_name: source_name.to_string(),
            payload: RawFeedHitPayload::Imap {
                folder: "INBOX".to_string(),
                uidvalidity: 100,
                hit: ImapSearchHit {
                    uid,
                    from: "sender@example.com".to_string(),
                    to: "alice@example.com".to_string(),
                    subject: format!("{source_name} msg {uid}"),
                    date: Some(dt),
                    message_id: Some(format!("<{ext_key}@example.com>")),
                    size_bytes: 512,
                    unseen: true,
                    has_attachments: false,
                },
            },
            external_key: Some(ext_key.to_string()),
        })
    }

    #[test]
    fn fair_per_source_quota_preserves_quiet_mailbox_and_computes_accurate_new_counts() -> Result<()>
    {
        let noisy_id = Uuid::now_v7();
        let quiet_id = Uuid::now_v7();

        // 20 newer hits in noisy source (Dec 11..Dec 30)
        let noisy_hits: Vec<RawFeedHit> = (11u32..=30)
            .map(|day| make_raw_hit(noisy_id, "Work", 100 + day, day, &format!("noisy-{day}")))
            .collect::<Result<Vec<_>>>()?;

        // 2 older hits in quiet source (Dec 1, Dec 2) - would be starved without fair quota!
        let quiet_hits = vec![
            make_raw_hit(quiet_id, "Family", 1, 1, "quiet-1")?,
            make_raw_hit(quiet_id, "Family", 2, 2, "quiet-2")?,
        ];

        let (selected, truncated) =
            merge_feed_hits_with_fair_quota(vec![noisy_hits, quiet_hits], 10, true);
        assert!(truncated);
        assert_eq!(selected.len(), 10);

        // Quiet source's 2 older hits MUST both be preserved; noisy gets 8 newest (Dec 23..30)
        let quiet_selected: Vec<u64> = selected
            .iter()
            .filter(|h| h.source_id == quiet_id)
            .map(RawFeedHit::sort_id)
            .collect();
        let noisy_selected: Vec<u64> = selected
            .iter()
            .filter(|h| h.source_id == noisy_id)
            .map(RawFeedHit::sort_id)
            .collect();
        assert_eq!(quiet_selected, vec![2, 1]);
        assert_eq!(noisy_selected, vec![130, 129, 128, 127, 126, 125, 124, 123]);

        // Final order must be strictly newest-first `(date DESC NULLS LAST, uid DESC)`
        for pair in selected.windows(2) {
            assert!(
                pair[0].date() >= pair[1].date(),
                "selected hits must be sorted newest-first"
            );
        }

        // Annotate against live statuses: 1 noisy imported, 1 noisy dismissed -> noisy has 6 new, quiet has 2 new
        let mut existing = HashMap::new();
        existing.insert(
            "noisy-30".to_string(),
            (Uuid::now_v7(), "alice".to_string(), false),
        );
        let mut dismissed = HashSet::new();
        dismissed.insert("noisy-29".to_string());

        let initial_sources = vec![
            EmailFeedSourceStatus {
                source_id: noisy_id,
                source_name: "Work".to_string(),
                kind: SourceKind::Imap,
                folder: "INBOX".to_string(),
                uidvalidity: 100,
                ok: true,
                error: None,
                hit_count: 20,
                new_count: 0,
            },
            EmailFeedSourceStatus {
                source_id: quiet_id,
                source_name: "Family".to_string(),
                kind: SourceKind::Imap,
                folder: "INBOX".to_string(),
                uidvalidity: 100,
                ok: true,
                error: None,
                hit_count: 2,
                new_count: 0,
            },
        ];

        let (sources, counts, messages) =
            annotate_feed_payload(initial_sources, selected, &existing, &dismissed);
        assert_eq!(messages.len(), 10);
        assert_eq!(counts.total, 10);
        assert_eq!(counts.new, 8);
        assert_eq!(counts.imported, 1);
        assert_eq!(counts.dismissed, 1);
        assert_eq!(counts.archived, 0);

        let noisy_status = sources
            .iter()
            .find(|s| s.source_id == noisy_id)
            .ok_or_else(|| anyhow!("missing noisy source status"))?;
        assert_eq!(noisy_status.hit_count, 8);
        assert_eq!(noisy_status.new_count, 6);

        let quiet_status = sources
            .iter()
            .find(|s| s.source_id == quiet_id)
            .ok_or_else(|| anyhow!("missing quiet source status"))?;
        assert_eq!(quiet_status.hit_count, 2);
        assert_eq!(quiet_status.new_count, 2);

        // Edge case: N = 4 sources with limit = 10 (floor = 3, 4 * 3 = 12 > 10) must never exceed limit
        let four_sources: Vec<Vec<RawFeedHit>> = (0..4)
            .map(|idx| {
                let sid = Uuid::now_v7();
                (1u32..=6)
                    .map(|d| {
                        make_raw_hit(
                            sid,
                            &format!("S{idx}"),
                            d,
                            d + idx * 5,
                            &format!("s{idx}-{d}"),
                        )
                    })
                    .collect::<Result<Vec<_>>>()
            })
            .collect::<Result<Vec<_>>>()?;
        let (bounded, trunc4) = merge_feed_hits_with_fair_quota(four_sources, 10, true);
        assert!(trunc4);
        assert_eq!(bounded.len(), 10);
        Ok(())
    }

    #[test]
    fn selective_attachment_indices_filtering_validation_and_backward_compat() -> Result<()> {
        // 1. Validation & deterministic deduplication
        assert_eq!(normalize_attachment_indices(&[2, 0, 2, 1])?, vec![0, 1, 2]);
        assert_eq!(normalize_attachment_indices(&[])?, Vec::<usize>::new());
        assert_eq!(normalize_attachment_indices(&[0; 64])?, vec![0]);
        let Err(over_err) = normalize_attachment_indices(&[0; 65]) else {
            anyhow::bail!("expected 400 for > 64 attachment_indices");
        };
        assert_eq!(over_err.status_code().as_u16(), 400);

        // 2. Email with: [0] tool.exe (non-importable), [1] logo.png (inline), [2] receipt.pdf (regular)
        let raw_multi = concat!(
            "From: Vendor <billing@vendor.example>\r\n",
            "To: Alice <alice@example.com>\r\n",
            "Subject: Order Receipt\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=\"B\"\r\n",
            "\r\n",
            "--B\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n\r\n",
            "Thanks for your order.\r\n",
            "--B\r\n",
            "Content-Type: application/octet-stream; name=\"tool.exe\"\r\n",
            "Content-Disposition: attachment; filename=\"tool.exe\"\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\n",
            "TVqQAAMAAAA=\r\n",
            "--B\r\n",
            "Content-Type: image/png; name=\"logo.png\"\r\n",
            "Content-Disposition: inline; filename=\"logo.png\"\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\n",
            "iVBORw0KGgo=\r\n",
            "--B\r\n",
            "Content-Type: application/pdf; name=\"receipt.pdf\"\r\n",
            "Content-Disposition: attachment; filename=\"receipt.pdf\"\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\n",
            "JVBERi0xLjQKJSB0ZXN0Cg==\r\n",
            "--B--\r\n"
        );

        // Select only regular PDF at index 2 (skipping inline logo at index 1)
        let parsed_pdf_only = parse_email_for_import(raw_multi.as_bytes(), None, Some(&[2]), 1024)?;
        assert_eq!(parsed_pdf_only.attachments.len(), 1);
        assert_eq!(parsed_pdf_only.attachments[0].filename, "receipt.pdf");
        assert!(!parsed_pdf_only.attachments[0].is_inline);

        // Duplicate & unordered indices deduplicate into deterministic MIME order
        let parsed_dedup =
            parse_email_for_import(raw_multi.as_bytes(), None, Some(&[2, 1, 2]), 1024)?;
        let names_dedup: Vec<&str> = parsed_dedup
            .attachments
            .iter()
            .map(|a| a.filename.as_str())
            .collect();
        assert_eq!(names_dedup, vec!["logo.png", "receipt.pdf"]);

        // Selecting disallowed .exe at index 0 still enforces magic-byte safety guard (0 saved)
        let parsed_exe = parse_email_for_import(raw_multi.as_bytes(), None, Some(&[0]), 1024)?;
        assert!(parsed_exe.attachments.is_empty());

        // Some(vec![]) imports zero attachments even when save_attachments is None or Some(true)
        let parsed_empty_none =
            parse_email_for_import(raw_multi.as_bytes(), None, Some(&[]), 1024)?;
        assert!(parsed_empty_none.attachments.is_empty());
        let parsed_empty_true =
            parse_email_for_import(raw_multi.as_bytes(), Some(true), Some(&[]), 1024)?;
        assert!(parsed_empty_true.attachments.is_empty());

        // Out-of-range index returns 400 Bad Request with "Invalid attachment index"
        let Err(oor_err) = parse_email_for_import(raw_multi.as_bytes(), None, Some(&[3]), 1024)
        else {
            anyhow::bail!("expected 400 for out-of-range attachment index");
        };
        assert_eq!(oor_err.status_code().as_u16(), 400);
        assert!(
            oor_err.to_string().contains("Invalid attachment index"),
            "unexpected error message: {oor_err}"
        );

        // Zero-attachment email: Some(&[]) succeeds; Some(&[0]) fails with 400
        let raw_plain = "From: a@example.com\r\nSubject: Plain\r\n\r\nHello.\r\n";
        assert!(
            parse_email_for_import(raw_plain.as_bytes(), None, Some(&[]), 1024)?
                .attachments
                .is_empty()
        );
        let Err(plain_oor) = parse_email_for_import(raw_plain.as_bytes(), None, Some(&[0]), 1024)
        else {
            anyhow::bail!("expected 400 for index 0 on email without attachments");
        };
        assert_eq!(plain_oor.status_code().as_u16(), 400);
        assert!(plain_oor.to_string().contains("Invalid attachment index"));

        // Backward-compatible None preserves save_attachments (None/true -> all importable, false -> none)
        let parsed_compat_default = parse_email_for_import(raw_multi.as_bytes(), None, None, 1024)?;
        assert_eq!(parsed_compat_default.attachments.len(), 2);
        let parsed_compat_true =
            parse_email_for_import(raw_multi.as_bytes(), Some(true), None, 1024)?;
        assert_eq!(parsed_compat_true.attachments.len(), 2);
        let parsed_compat_false =
            parse_email_for_import(raw_multi.as_bytes(), Some(false), None, 1024)?;
        assert!(parsed_compat_false.attachments.is_empty());

        // EmailAttachmentInfo serializes is_inline
        let info_json = serde_json::to_value(EmailAttachmentInfo {
            filename: "logo.png".to_string(),
            mime_type: "image/png".to_string(),
            size_bytes: 8,
            importable: true,
            is_inline: true,
        })?;
        assert_eq!(info_json["is_inline"], true);
        Ok(())
    }

    #[test]
    fn unified_feed_merges_and_annotates_imap_and_paperless_hits() -> Result<()> {
        let imap_id = Uuid::now_v7();
        let pl_id = Uuid::now_v7();
        let dt_pl = DateTime::parse_from_rfc3339("2026-12-20T09:00:00Z")?.with_timezone(&Utc);
        let pl_key = format_paperless_external_key(pl_id, 418);

        let imap_hit = make_raw_hit(imap_id, "Personal Gmail", 5, 18, "imap-key-5")?;
        let pl_hit = RawFeedHit {
            source_id: pl_id,
            source_name: "Home Paperless".to_string(),
            payload: RawFeedHitPayload::Paperless(PaperlessDocumentSummary {
                doc_id: 418,
                title: "2025 Federal Tax Return".to_string(),
                correspondent: Some("IRS".to_string()),
                document_type: Some("Tax Return".to_string()),
                tags: vec!["Taxes".to_string()],
                created: Some(dt_pl),
                archive_serial_number: Some(1042),
                original_file_name: Some("form_1040.pdf".to_string()),
            }),
            external_key: Some(pl_key.clone()),
        };

        let (merged, _) =
            merge_feed_hits_with_fair_quota(vec![vec![imap_hit], vec![pl_hit]], 10, true);
        let sources = vec![
            EmailFeedSourceStatus {
                source_id: imap_id,
                source_name: "Personal Gmail".to_string(),
                kind: SourceKind::Imap,
                folder: "INBOX".to_string(),
                uidvalidity: 100,
                ok: true,
                error: None,
                hit_count: 1,
                new_count: 0,
            },
            EmailFeedSourceStatus {
                source_id: pl_id,
                source_name: "Home Paperless".to_string(),
                kind: SourceKind::Paperless,
                folder: String::new(),
                uidvalidity: 0,
                ok: true,
                error: None,
                hit_count: 1,
                new_count: 0,
            },
        ];

        let mut dismissed = HashSet::new();
        dismissed.insert(pl_key);
        let (out_sources, counts, messages) =
            annotate_feed_payload(sources, merged, &HashMap::new(), &dismissed);

        assert_eq!(out_sources.len(), 2);
        assert_eq!(counts.total, 2);
        assert_eq!(counts.new, 1);
        assert_eq!(counts.dismissed, 1);
        assert_eq!(messages[0].kind, SourceKind::Paperless);
        assert_eq!(messages[0].doc_id, Some(418));
        assert_eq!(messages[0].correspondent.as_deref(), Some("IRS"));
        assert_eq!(
            messages[0].external_uri.as_deref(),
            Some("paperless:doc/418")
        );
        assert_eq!(messages[0].from, "IRS");
        assert_eq!(messages[0].subject, "2025 Federal Tax Return");
        assert!(messages[0].has_attachments);
        assert_eq!(messages[0].import_status, EmailImportStatus::Dismissed);
        assert_eq!(messages[1].kind, SourceKind::Imap);
        assert_eq!(messages[1].import_status, EmailImportStatus::New);
        Ok(())
    }
}
