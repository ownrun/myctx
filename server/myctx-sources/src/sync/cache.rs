use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use jiff::Timestamp;
use jiff::civil::Date;
use myctx_plugin_imap::ImapSearchHit;
use myctx_plugin_paperless::PaperlessDocumentSummary;
use myctx_types::{
    ExternalKey, ImapFolder, ImapUidValidity, RecordUuid, SourceName, SourceUuid, SpaceName, UserId,
};

use super::types::EmailFeedSourceStatus;
use crate::store::SourceKind;

pub const FEED_CACHE_TTL: Duration = Duration::from_secs(45);
pub const FEED_CACHE_MAX_GLOBAL: usize = 64;
pub const FEED_CACHE_MAX_PER_OWNER: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FeedCacheKey {
    pub revisions: Vec<(SourceUuid, Timestamp)>,
    pub owner_user_id: UserId,
    pub source_id: Option<SourceUuid>,
    pub kind: Option<SourceKind>,
    pub folder: Option<ImapFolder>,
    pub query: Option<String>,
    pub from: Option<String>,
    pub subject: Option<String>,
    pub since: Option<Date>,
    pub before: Option<Date>,
    pub unseen_only: bool,
    pub limit: usize,
}

#[derive(Debug, Clone)]
pub struct ExistingDocumentInfo {
    pub id: RecordUuid,
    pub space: SpaceName,
    pub archived: bool,
    /// The messages that a saved thread lists in its text. `None` for other records, and if the caller may not read it.
    pub covered_keys: Option<HashSet<String>>,
}

#[derive(Debug, Clone)]
pub struct RawImapMember {
    pub folder: ImapFolder,
    pub uidvalidity: ImapUidValidity,
    pub hit: ImapSearchHit,
    pub external_key: Option<ExternalKey>,
    pub matched: bool,
}

#[derive(Debug, Clone)]
pub enum RawFeedHitPayload {
    Imap {
        folder: ImapFolder,
        uidvalidity: ImapUidValidity,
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
    pub source_id: SourceUuid,
    pub source_name: SourceName,
    pub payload: RawFeedHitPayload,
    pub external_key: Option<ExternalKey>,
}

impl RawFeedHit {
    pub fn date(&self) -> Option<Timestamp> {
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
            RawFeedHitPayload::Imap { hit, .. } => u64::from(hit.uid.get()),
            RawFeedHitPayload::ImapThread { members, .. } => {
                members.last().map_or(0, |m| u64::from(m.hit.uid.get()))
            }
            RawFeedHitPayload::Paperless(doc) => doc.doc_id.get(),
        }
    }

    pub fn collect_lookup_keys(&self, seen: &mut HashSet<String>, out: &mut Vec<String>) {
        match &self.payload {
            RawFeedHitPayload::Imap { .. } | RawFeedHitPayload::Paperless(_) => {
                if let Some(ref k) = self.external_key
                    && seen.insert(k.as_str().to_owned())
                {
                    out.push(k.as_str().to_owned());
                }
            }
            RawFeedHitPayload::ImapThread {
                thread_id, members, ..
            } => {
                if seen.insert(thread_id.clone()) {
                    out.push(thread_id.clone());
                }
                members.iter().for_each(|m| {
                    if let Some(ref k) = m.external_key
                        && seen.insert(k.as_str().to_owned())
                    {
                        out.push(k.as_str().to_owned());
                    }
                });
            }
        }
    }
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
    let victims = |map: &HashMap<K, V>, owner: Option<UserId>, max: usize| -> Vec<K> {
        let mut entries: Vec<_> = map
            .iter()
            .filter(|(k, _)| owner.is_none_or(|owner| key_owner(k) == owner))
            .collect();
        let excess = (entries.len() + 1).saturating_sub(max);
        entries.sort_by_key(|(_, e)| last_used(e));
        entries
            .into_iter()
            .take(excess)
            .map(|(k, _)| k.clone())
            .collect()
    };
    victims(map, Some(owner_user_id), max_per_owner)
        .iter()
        .for_each(|key| {
            map.remove(key);
        });
    victims(map, None, max_global).iter().for_each(|key| {
        map.remove(key);
    });
}

impl FeedHeaderCache {
    pub fn new(ttl: Duration, max_global: usize, max_per_owner: usize) -> Self {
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

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn invalidate_owner(&mut self, owner_user_id: UserId) {
        self.entries.retain(|k, _| k.owner_user_id != owner_user_id);
    }
}
