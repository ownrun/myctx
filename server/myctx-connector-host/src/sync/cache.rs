use std::collections::HashMap;
use std::time::{Duration, Instant};

use jiff::Timestamp;
use jiff::civil::Date;
use myctx_connector_api::ListedItem;
use myctx_types::{ConnectedAccountName, ConnectedAccountUuid, ConnectorKind, SyncPart, UserId};
use serde_json::Value;

use crate::sync::feed_types::EmailFeedConnectedAccountStatus;

pub const FEED_CACHE_TTL: Duration = Duration::from_secs(45);
pub const FEED_CACHE_MAX_GLOBAL: usize = 64;
pub const FEED_CACHE_MAX_PER_OWNER: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FeedCacheKey {
    pub revisions: Vec<(ConnectedAccountUuid, Timestamp)>,
    pub owner_user_id: UserId,
    pub connected_account_id: Option<ConnectedAccountUuid>,
    pub kind: Option<ConnectorKind>,
    pub folder: Option<SyncPart>,
    pub query: Option<String>,
    pub from: Option<String>,
    pub since: Option<Date>,
    pub before: Option<Date>,
    pub cursor: Option<String>,
    pub limit: usize,
}

/// One row of a list, as its connector gave it. It never has a text or whether the item is saved.
#[derive(Debug, Clone)]
pub struct FeedItem {
    pub connected_account_id: ConnectedAccountUuid,
    pub connected_account_name: ConnectedAccountName,
    pub kind: ConnectorKind,
    pub item: ListedItem,
}

/// Where a page starts in one connected account. `None` is its newest item.
pub type Place = (ConnectedAccountUuid, Option<Value>);

#[derive(Debug, Clone)]
pub struct CachedFeedPayload {
    pub connected_accounts: Vec<EmailFeedConnectedAccountStatus>,
    pub hits: Vec<FeedItem>,
    /// Where the next page of each connected account starts, except of those at their end.
    pub next: Vec<Place>,
}

struct CachedFeedEntry {
    payload: CachedFeedPayload,
    inserted_at: Instant,
    last_used_seq: u64,
}

/// Bounded, tenant-isolated in-memory TTL cache storing raw rows of lists ONLY.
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

#[cfg(test)]
mod tests {
    use anyhow::Result;
    use uuid::Uuid;

    use super::*;

    fn dummy_cached_payload(tag: &str) -> Result<CachedFeedPayload> {
        Ok(CachedFeedPayload {
            connected_accounts: vec![EmailFeedConnectedAccountStatus::ok(
                ConnectedAccountUuid::now_v7(),
                ConnectedAccountName::try_new(tag)?,
                ConnectorKind::Imap,
                Some(SyncPart::try_new("INBOX")?),
                0,
            )],
            hits: Vec::new(),
            next: Vec::new(),
        })
    }

    fn test_owner_id(tag: u128) -> Result<UserId> {
        Ok(UserId::from_non_nil(Uuid::from_u128(
            0x0190_0000_0000_7000_8000_0000_0000_0000 | tag,
        ))?)
    }

    fn feed_key(owner: UserId, query: Option<&str>, limit: usize) -> FeedCacheKey {
        FeedCacheKey {
            revisions: vec![],
            owner_user_id: owner,
            connected_account_id: None,
            kind: None,
            folder: None,
            query: query.map(str::to_string),
            from: None,
            since: None,
            before: None,
            cursor: None,
            limit,
        }
    }

    #[test]
    fn feed_header_cache_enforces_tenant_isolation_ttl_caps_and_invalidation() -> Result<()> {
        let ttl = Duration::from_secs(45);
        let mut cache = FeedHeaderCache::new(ttl, 64, 16);
        let t0 = Instant::now();
        let alice = test_owner_id(1)?;
        let bob = test_owner_id(2)?;
        let u1 = test_owner_id(11)?;
        let u2 = test_owner_id(12)?;
        let u3 = test_owner_id(13)?;
        let u4 = test_owner_id(14)?;
        let u5 = test_owner_id(15)?;

        // 1. Tenant isolation: identical query for alice vs bob never collides
        let alice_k = feed_key(alice, Some("invoice"), 30);
        let bob_k = feed_key(bob, Some("invoice"), 30);
        cache.insert(alice_k.clone(), dummy_cached_payload("alice-src")?, t0);
        cache.insert(bob_k.clone(), dummy_cached_payload("bob-src")?, t0);

        let mut edited = alice_k.clone();
        edited
            .revisions
            .push((ConnectedAccountUuid::now_v7(), Timestamp::now()));
        assert!(cache.get(&edited, t0).is_none());
        cache.insert(edited.clone(), dummy_cached_payload("new mailbox")?, t0);
        let later = edited.revisions[0].1 + jiff::SignedDuration::from_secs(1);
        edited.revisions[0].1 = later;
        assert!(cache.get(&edited, t0).is_none());

        let alice_cached = cache
            .get(&alice_k, t0 + Duration::from_secs(10))
            .ok_or_else(|| anyhow::anyhow!("missing alice cache entry"))?;
        assert_eq!(
            alice_cached.connected_accounts[0].connected_account_name,
            "alice-src"
        );
        let bob_cached = cache
            .get(&bob_k, t0 + Duration::from_secs(10))
            .ok_or_else(|| anyhow::anyhow!("missing bob cache entry"))?;
        assert_eq!(
            bob_cached.connected_accounts[0].connected_account_name,
            "bob-src"
        );

        // 2. TTL expiry: returns None at/after 45s and removes stale entry
        assert!(cache.get(&alice_k, t0 + Duration::from_secs(45)).is_none());
        assert!(cache.get(&bob_k, t0 + Duration::from_secs(46)).is_none());

        // 3. Per-owner cap (<= 16): filling alice's 17th entry evicts alice's LRU ONLY, never bob's!
        let t1 = t0 + Duration::from_secs(50);
        let bob_keep = feed_key(bob, Some("keep"), 30);
        cache.insert(bob_keep.clone(), dummy_cached_payload("bob-keep")?, t1);
        (0..16).try_for_each(|i| -> Result<()> {
            let k = feed_key(alice, Some(&format!("q{i}")), 30);
            cache.insert(k, dummy_cached_payload(&format!("a{i}"))?, t1);
            Ok(())
        })?;
        // Touch q0 so q1 becomes Alice's LRU
        assert!(cache.get(&feed_key(alice, Some("q0"), 30), t1).is_some());
        cache.insert(
            feed_key(alice, Some("q16"), 30),
            dummy_cached_payload("a16")?,
            t1,
        );

        assert!(
            cache.get(&bob_keep, t1).is_some(),
            "per-owner eviction for alice must never evict bob's entry"
        );
        assert!(
            cache.get(&feed_key(alice, Some("q0"), 30), t1).is_some(),
            "recently accessed q0 must survive per-owner LRU eviction"
        );
        assert!(
            cache.get(&feed_key(alice, Some("q1"), 30), t1).is_none(),
            "least recently used q1 must be evicted when alice exceeds 16 entries"
        );
        assert!(cache.get(&feed_key(alice, Some("q16"), 30), t1).is_some());

        // 4. invalidate_owner clears only target owner
        cache.invalidate_owner(alice);
        assert!(cache.get(&feed_key(alice, Some("q0"), 30), t1).is_none());
        assert!(cache.get(&bob_keep, t1).is_some());

        // 5. Global cap (<= 64): evicts expired entries first, then global LRU
        let mut small = FeedHeaderCache::new(ttl, 3, 2);
        let k_exp = feed_key(u1, Some("old"), 30);
        small.insert(k_exp.clone(), dummy_cached_payload("old")?, t0);
        let k_u2 = feed_key(u2, Some("a"), 30);
        let k_u3 = feed_key(u3, Some("a"), 30);
        let t_fresh = t0 + Duration::from_secs(40);
        small.insert(k_u2.clone(), dummy_cached_payload("u2")?, t_fresh);
        small.insert(k_u3.clone(), dummy_cached_payload("u3")?, t_fresh);
        // At t0 + 46s, k_exp is expired; inserting k_u4 must purge k_exp and keep k_u2 & k_u3!
        let k_u4 = feed_key(u4, Some("a"), 30);
        let t_after_exp = t0 + Duration::from_secs(46);
        small.insert(k_u4.clone(), dummy_cached_payload("u4")?, t_after_exp);
        assert!(small.get(&k_exp, t_after_exp).is_none());
        assert!(small.get(&k_u2, t_after_exp).is_some());
        assert!(small.get(&k_u3, t_after_exp).is_some());
        assert!(small.get(&k_u4, t_after_exp).is_some());
        // Inserting k_u5 with all 3 fresh evicts global LRU (k_u2 was touched above before k_u3/k_u4)
        let k_u5 = feed_key(u5, Some("a"), 30);
        small.insert(k_u5.clone(), dummy_cached_payload("u5")?, t_after_exp);
        assert_eq!(small.len(), 3);
        assert!(small.get(&k_u2, t_after_exp).is_none());
        assert!(small.get(&k_u5, t_after_exp).is_some());
        Ok(())
    }
}
