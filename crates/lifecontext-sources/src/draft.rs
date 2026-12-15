use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use lifecontext_core::types::generate_random_token;
use lifecontext_core::validated::UserId;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::store::{ImapTlsMode, SourceKind, SyncMode};

/// Lifetime of a single-use agent-assisted source setup draft link (`15` minutes).
pub const DRAFT_TTL: Duration = Duration::from_secs(15 * 60);

/// Hard cap on total in-memory drafts across all users.
const MAX_DRAFTS: usize = 200;

/// Hard cap on concurrent in-memory drafts per user.
const MAX_DRAFTS_PER_USER: usize = 20;

/// Non-secret pre-filled source configuration created by an AI agent via `create_source_setup_link`.
/// Passwords and API tokens are NEVER accepted or stored here - the user enters secrets in `/sources`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourceDraft {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<SourceKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_tags: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub save_pdf: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_mode: Option<ImapTlsMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folders: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_tags: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_rules_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub only_matching_rules: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub save_attachments: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_initial_messages: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub poll_interval_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_mode: Option<SyncMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

struct StoredDraft {
    owner_user_id: UserId,
    draft: SourceDraft,
    created_at: Instant,
    expires_at: Instant,
}

/// In-memory store for single-use, owner-bound, short-lived `/sources?draft=<tok>` prefill drafts.
/// Tokens are stored as SHA-256 hashes only; raw tokens are returned once to the caller.
#[derive(Default)]
pub struct SourceDraftStore {
    entries: Mutex<HashMap<[u8; 32], StoredDraft>>,
}

impl SourceDraftStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mint a 256-bit single-use setup draft token bound to `owner_user_id` (expires in 15 minutes).
    pub fn mint(&self, owner_user_id: UserId, draft: SourceDraft) -> (String, DateTime<Utc>) {
        self.mint_with_ttl(owner_user_id, draft, DRAFT_TTL)
    }

    fn mint_with_ttl(
        &self,
        owner_user_id: UserId,
        draft: SourceDraft,
        ttl: Duration,
    ) -> (String, DateTime<Utc>) {
        let token = generate_random_token();
        let hash = hash_draft_token(&token);
        let now = Instant::now();
        let expires_at = now + ttl;
        let expires_at_utc =
            Utc::now() + chrono::Duration::from_std(ttl).unwrap_or(chrono::Duration::minutes(15));

        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, v| v.expires_at > now);

        // Enforce per-user cap (evict oldest draft for this user).
        while map
            .values()
            .filter(|v| v.owner_user_id == owner_user_id)
            .count()
            >= MAX_DRAFTS_PER_USER
        {
            if let Some(oldest_key) = map
                .iter()
                .filter(|(_, v)| v.owner_user_id == owner_user_id)
                .min_by_key(|(_, v)| v.created_at)
                .map(|(k, _)| *k)
            {
                map.remove(&oldest_key);
            } else {
                break;
            }
        }

        // Enforce global cap (evict globally oldest draft).
        while map.len() >= MAX_DRAFTS {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, v)| v.created_at)
                .map(|(k, _)| *k)
            {
                map.remove(&oldest_key);
            } else {
                break;
            }
        }

        map.insert(
            hash,
            StoredDraft {
                owner_user_id,
                draft,
                created_at: now,
                expires_at,
            },
        );

        (token, expires_at_utc)
    }

    /// Atomically consume a draft token if it exists, is unexpired, and belongs to `owner_user_id`.
    /// Wrong-owner lookups return `None` without burning the legitimate owner's token.
    pub fn consume(&self, owner_user_id: UserId, token: &str) -> Option<SourceDraft> {
        let trimmed = token.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return None;
        }
        let hash = hash_draft_token(trimmed);
        let now = Instant::now();

        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, v| v.expires_at > now);

        let is_owner = map
            .get(&hash)
            .is_some_and(|entry| entry.owner_user_id == owner_user_id && entry.expires_at > now);
        if !is_owner {
            return None;
        }
        map.remove(&hash).map(|entry| entry.draft)
    }
}

fn hash_draft_token(token: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"lifecontext:source-draft:v1:");
    hasher.update(token.as_bytes());
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;

    use super::*;

    #[test]
    fn mint_and_consume_is_single_use_and_owner_bound() -> anyhow::Result<()> {
        let store = SourceDraftStore::new();
        let alice_id = UserId::from_non_nil(Uuid::now_v7())?;
        let bob_id = UserId::from_non_nil(Uuid::now_v7())?;
        let draft = SourceDraft {
            name: Some("Personal Gmail".to_string()),
            host: Some("imap.gmail.com".to_string()),
            port: Some(993),
            tls_mode: Some(ImapTlsMode::Implicit),
            username: Some("alice@gmail.com".to_string()),
            ..Default::default()
        };

        let (tok, exp) = store.mint(alice_id, draft.clone());
        assert_eq!(tok.len(), 43);
        assert!(exp > Utc::now());

        // Another user CANNOT consume or burn alice's draft token.
        assert!(store.consume(bob_id, &tok).is_none());

        // Alice consumes it once and gets the exact draft.
        let got = store
            .consume(alice_id, &tok)
            .context("alice should consume draft")?;
        assert_eq!(got, draft);

        // Replaying the consumed token fails closed.
        assert!(store.consume(alice_id, &tok).is_none());
        Ok(())
    }

    #[test]
    fn expired_draft_is_rejected() -> anyhow::Result<()> {
        let store = SourceDraftStore::new();
        let alice_id = UserId::from_non_nil(Uuid::now_v7())?;
        let (tok, _) = store.mint_with_ttl(alice_id, SourceDraft::default(), Duration::ZERO);
        assert!(store.consume(alice_id, &tok).is_none());
        Ok(())
    }

    #[test]
    fn per_user_capacity_cap_evicts_oldest() -> anyhow::Result<()> {
        let store = SourceDraftStore::new();
        let alice_id = UserId::from_non_nil(Uuid::now_v7())?;
        let mut tokens = Vec::new();
        for i in 0..=MAX_DRAFTS_PER_USER {
            let (tok, _) = store.mint(
                alice_id,
                SourceDraft {
                    name: Some(format!("Source {i}")),
                    ..Default::default()
                },
            );
            tokens.push(tok);
        }
        // Oldest token was evicted; newest survives.
        assert!(store.consume(alice_id, &tokens[0]).is_none());
        let last_token = tokens.last().context("expected at least one token")?;
        let surviving = store
            .consume(alice_id, last_token)
            .context("newest draft should survive")?;
        assert_eq!(surviving.name.as_deref(), Some("Source 20"));
        Ok(())
    }
}
