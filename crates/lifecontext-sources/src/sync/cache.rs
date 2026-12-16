use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use chrono::{DateTime, NaiveDate, Utc};
use lifecontext_core::validated::UserId;
use uuid::Uuid;

use super::types::EmailFeedSourceStatus;
use crate::imap::ImapSearchHit;
use crate::paperless::PaperlessDocumentSummary;
use crate::store::SourceKind;

pub const FEED_CACHE_TTL: Duration = Duration::from_secs(45);
pub const FEED_CACHE_MAX_GLOBAL: usize = 64;
pub const FEED_CACHE_MAX_PER_OWNER: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FeedCacheKey {
    pub owner_user_id: UserId,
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
}

#[derive(Debug, Clone)]
pub struct ExistingItemInfo {
    pub id: Uuid,
    pub space: String,
    pub archived: bool,
    pub covered_keys: HashSet<String>,
}

#[derive(Debug, Clone)]
pub struct RawImapMember {
    pub folder: String,
    pub uidvalidity: u32,
    pub hit: ImapSearchHit,
    pub external_key: Option<String>,
    pub matched: bool,
}

#[derive(Debug, Clone)]
pub enum RawFeedHitPayload {
    Imap {
        folder: String,
        uidvalidity: u32,
        hit: ImapSearchHit,
    },
    ImapThread {
        thread_id: String,
        participants: Vec<String>,
        /// Chronologically sorted (`oldest -> newest`), `len >= 2`.
        members: Vec<RawImapMember>,
    },
    Paperless(PaperlessDocumentSummary),
}

/// Raw feed header hit stored inside the bounded in-memory feed cache (never bodies, credentials,
/// or stale `import_status` annotations).
#[derive(Debug, Clone)]
pub struct RawFeedHit {
    pub source_id: Uuid,
    pub source_name: String,
    pub payload: RawFeedHitPayload,
    pub external_key: Option<String>,
}

impl RawFeedHit {
    pub fn date(&self) -> Option<DateTime<Utc>> {
        match &self.payload {
            RawFeedHitPayload::Imap { hit, .. } => hit.date,
            RawFeedHitPayload::ImapThread { members, .. } => {
                members.last().and_then(|m| m.hit.date)
            }
            RawFeedHitPayload::Paperless(doc) => doc.created,
        }
    }

    pub fn sort_id(&self) -> u64 {
        match &self.payload {
            RawFeedHitPayload::Imap { hit, .. } => u64::from(hit.uid),
            RawFeedHitPayload::ImapThread { members, .. } => {
                members.last().map(|m| u64::from(m.hit.uid)).unwrap_or(0)
            }
            RawFeedHitPayload::Paperless(doc) => doc.doc_id,
        }
    }

    pub fn collect_lookup_keys(&self, seen: &mut HashSet<String>, out: &mut Vec<String>) {
        match &self.payload {
            RawFeedHitPayload::Imap { .. } | RawFeedHitPayload::Paperless(_) => {
                if let Some(ref k) = self.external_key
                    && seen.insert(k.clone())
                {
                    out.push(k.clone());
                }
            }
            RawFeedHitPayload::ImapThread {
                thread_id, members, ..
            } => {
                if seen.insert(thread_id.clone()) {
                    out.push(thread_id.clone());
                }
                for m in members {
                    if let Some(ref k) = m.external_key
                        && seen.insert(k.clone())
                    {
                        out.push(k.clone());
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SourceContextCacheKey {
    pub owner_user_id: UserId,
    pub source_id: Uuid,
    pub folder: String,
}

struct CachedSourceContext {
    pub uidvalidity: u32,
    hits: Vec<RawImapMember>,
    inserted_at: Instant,
    last_used_seq: u64,
}

#[derive(Debug, Clone)]
pub struct CachedFeedPayload {
    pub sources: Vec<EmailFeedSourceStatus>,
    pub hits: Vec<RawFeedHit>,
    pub any_source_has_more: bool,
    pub truncated_by_limit: bool,
}

struct CachedFeedEntry {
    payload: CachedFeedPayload,
    inserted_at: Instant,
    last_used_seq: u64,
}

/// Bounded, tenant-isolated in-memory TTL cache storing raw IMAP header hits ONLY.
/// Evicts expired entries first, enforces per-owner fairness cap (`max_per_owner`),
/// and bounds total global memory (`max_global`) via LRU eviction.
pub struct FeedHeaderCache {
    ttl: Duration,
    max_global: usize,
    max_per_owner: usize,
    seq: u64,
    entries: HashMap<FeedCacheKey, CachedFeedEntry>,
    source_contexts: HashMap<SourceContextCacheKey, CachedSourceContext>,
}

fn evict_lru_caps<K, V>(
    map: &mut HashMap<K, V>,
    owner_user_id: UserId,
    max_per_owner: usize,
    max_global: usize,
    key_owner: impl Fn(&K) -> UserId,
    last_used: impl Fn(&V) -> u64,
) where
    K: Eq + std::hash::Hash + Clone,
{
    while map.keys().filter(|k| key_owner(k) == owner_user_id).count() >= max_per_owner {
        let Some(victim) = map
            .iter()
            .filter(|(k, _)| key_owner(k) == owner_user_id)
            .min_by_key(|(_, e)| last_used(e))
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        map.remove(&victim);
    }
    while map.len() >= max_global {
        let Some(victim) = map
            .iter()
            .min_by_key(|(_, e)| last_used(e))
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        map.remove(&victim);
    }
}

impl FeedHeaderCache {
    pub fn new(ttl: Duration, max_global: usize, max_per_owner: usize) -> Self {
        Self {
            ttl,
            max_global: max_global.max(1),
            max_per_owner: max_per_owner.max(1),
            seq: 0,
            entries: HashMap::new(),
            source_contexts: HashMap::new(),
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
        self.source_contexts
            .retain(|_, entry| now.saturating_duration_since(entry.inserted_at) < ttl);
    }

    pub fn get(&mut self, key: &FeedCacheKey, now: Instant) -> Option<CachedFeedPayload> {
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

    pub fn insert(&mut self, key: FeedCacheKey, payload: CachedFeedPayload, now: Instant) {
        self.purge_expired(now);
        let next_seq = self.next_seq();

        if let Some(existing) = self.entries.get_mut(&key) {
            existing.payload = payload;
            existing.inserted_at = now;
            existing.last_used_seq = next_seq;
            return;
        }

        evict_lru_caps(
            &mut self.entries,
            key.owner_user_id,
            self.max_per_owner,
            self.max_global,
            |k| k.owner_user_id,
            |e| e.last_used_seq,
        );

        self.entries.insert(
            key,
            CachedFeedEntry {
                payload,
                inserted_at: now,
                last_used_seq: next_seq,
            },
        );
    }

    pub fn get_source_context(
        &mut self,
        owner_user_id: UserId,
        source_id: Uuid,
        folder: &str,
        uidvalidity: u32,
        now: Instant,
    ) -> Option<Vec<RawImapMember>> {
        let key = SourceContextCacheKey {
            owner_user_id,
            source_id,
            folder: folder.to_string(),
        };
        let is_fresh = self
            .source_contexts
            .get(&key)
            .is_some_and(|e| now.saturating_duration_since(e.inserted_at) < self.ttl);
        if !is_fresh {
            self.source_contexts.remove(&key);
            return None;
        }
        let next_seq = self.next_seq();
        let entry = self.source_contexts.get_mut(&key)?;
        if uidvalidity > 0 && entry.uidvalidity != uidvalidity {
            return None;
        }
        entry.last_used_seq = next_seq;
        Some(entry.hits.clone())
    }

    pub fn insert_source_context(
        &mut self,
        owner_user_id: UserId,
        source_id: Uuid,
        folder: &str,
        uidvalidity: u32,
        hits: Vec<RawImapMember>,
        now: Instant,
    ) {
        self.purge_expired(now);
        let next_seq = self.next_seq();
        let key = SourceContextCacheKey {
            owner_user_id,
            source_id,
            folder: folder.to_string(),
        };

        if let Some(existing) = self.source_contexts.get_mut(&key) {
            existing.uidvalidity = uidvalidity;
            existing.hits = hits;
            existing.inserted_at = now;
            existing.last_used_seq = next_seq;
            return;
        }

        evict_lru_caps(
            &mut self.source_contexts,
            key.owner_user_id,
            self.max_per_owner,
            self.max_global,
            |k| k.owner_user_id,
            |e| e.last_used_seq,
        );

        self.source_contexts.insert(
            key,
            CachedSourceContext {
                uidvalidity,
                hits,
                inserted_at: now,
                last_used_seq: next_seq,
            },
        );
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn invalidate_owner(&mut self, owner_user_id: UserId) {
        self.entries.retain(|k, _| k.owner_user_id != owner_user_id);
        self.source_contexts
            .retain(|k, _| k.owner_user_id != owner_user_id);
    }
}
