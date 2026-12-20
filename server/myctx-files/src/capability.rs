use std::collections::{HashMap, VecDeque};
use std::sync::RwLock;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use myctx_core::config::{DbRole, FilesConfig};
use myctx_core::error::AppError;
use myctx_core::types::{
    ApprovedDownload, CapabilityStore, DownloadCap, DownloadState, MintUploadRequest, UploadCap,
    UploadState,
};
use myctx_core::validated::{AuditReason, EffectiveScopes, ShortDescription, UserId};
use rand::Rng;
use uuid::Uuid;

/// Per-user upload link minting limit (RFC Sec 7.4: 10 links / 60 seconds).
const MAX_UPLOAD_MINTS_PER_MINUTE: usize = 10;
/// Per-user download link minting limit (60 links / 60 seconds).
const MAX_DOWNLOAD_MINTS_PER_MINUTE: usize = 60;
/// Maximum failed upload attempts before an upload capability token is permanently consumed.
const MAX_UPLOAD_ATTEMPTS: u8 = 5;

fn is_valid_cap_token(token: &str) -> bool {
    token.len() == 43
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub use myctx_core::types::generate_random_token as generate_token_256;

/// Generate a 128-bit CSPRNG nonce encoded as 22-character base64url (no padding).
pub fn generate_nonce_128() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

struct StoreInner {
    downloads: HashMap<String, DownloadCap>,
    uploads: HashMap<String, UploadCap>,
    upload_mints_per_user: HashMap<UserId, VecDeque<DateTime<Utc>>>,
    download_mints_per_user: HashMap<UserId, VecDeque<DateTime<Utc>>>,
}

/// Bounded in-memory CSPRNG capability store for `/f/{tok}` and `/u/{tok}`.
pub struct InMemoryCapabilityStore {
    download_ttl: Duration,
    upload_ttl: Duration,
    max_entries: usize,
    inner: RwLock<StoreInner>,
}

impl InMemoryCapabilityStore {
    /// Create a capability store using configured TTLs and max entry limit (`files.max_capabilities`).
    pub fn from_config(config: &FilesConfig) -> Self {
        Self::new(
            Duration::from_secs(config.download_ttl_secs),
            Duration::from_secs(config.upload_ttl_secs),
            config.max_capabilities,
        )
    }

    /// Create a capability store with explicit TTLs and capacity (useful in unit tests).
    pub fn new(download_ttl: Duration, upload_ttl: Duration, max_entries: usize) -> Self {
        Self {
            download_ttl,
            upload_ttl,
            max_entries: max_entries.max(1),
            inner: RwLock::new(StoreInner {
                downloads: HashMap::new(),
                uploads: HashMap::new(),
                upload_mints_per_user: HashMap::new(),
                download_mints_per_user: HashMap::new(),
            }),
        }
    }

    fn prune_expired(inner: &mut StoreInner, now: DateTime<Utc>) {
        inner.downloads.retain(|_, cap| cap.expires_at > now);
        inner.uploads.retain(|_, cap| cap.expires_at > now);
        let cutoff = now - chrono::TimeDelta::seconds(60);
        for map in [
            &mut inner.upload_mints_per_user,
            &mut inner.download_mints_per_user,
        ] {
            map.retain(|_, times| {
                while times.front().is_some_and(|t| *t < cutoff) {
                    times.pop_front();
                }
                !times.is_empty()
            });
        }
    }
}

impl CapabilityStore for InMemoryCapabilityStore {
    fn mint_download(
        &self,
        file_id: Uuid,
        user_id: UserId,
        db_role: DbRole,
        actor: String,
        scopes: EffectiveScopes,
        approval: Option<ApprovedDownload>,
    ) -> Result<(String, DateTime<Utc>), AppError> {
        let now = Utc::now();
        let expires_at = now
            + chrono::TimeDelta::from_std(self.download_ttl)
                .unwrap_or_else(|_| chrono::TimeDelta::seconds(900));

        let mut inner = self
            .inner
            .write()
            .map_err(|_| AppError::Internal(anyhow::anyhow!("capability store lock poisoned")))?;
        Self::prune_expired(&mut inner, now);

        // Per-user download mint rate limit: max 60 download links per 60s window
        let dl_history = inner.download_mints_per_user.entry(user_id).or_default();
        if dl_history.len() >= MAX_DOWNLOAD_MINTS_PER_MINUTE {
            return Err(AppError::TooManyRequests(
                "Download link rate limit exceeded. Please wait a moment.".to_string(),
            ));
        }
        dl_history.push_back(now);

        if inner.downloads.len() + inner.uploads.len() >= self.max_entries {
            // Evict only the caller's own oldest download entry before rejecting so one user
            // cannot exhaust the shared capability store for other family members.
            let own_oldest = inner
                .downloads
                .iter()
                .filter(|(_, c)| c.user_id == user_id)
                .min_by_key(|(_, c)| c.expires_at)
                .map(|(k, _)| k.clone());
            if let Some(evict_key) = own_oldest {
                inner.downloads.remove(&evict_key);
            } else {
                return Err(AppError::TooManyRequests(
                    "Too many active file links; please retry shortly.".to_string(),
                ));
            }
        }

        let token = generate_token_256();
        inner.downloads.insert(
            token.clone(),
            DownloadCap {
                approval,
                file_id,
                user_id,
                db_role,
                actor,
                scopes,
                issued_at: now,
                state: DownloadState::Pending,
                expires_at,
            },
        );
        Ok((token, expires_at))
    }

    fn has_secret_download(&self, token: &str) -> bool {
        is_valid_cap_token(token)
            && self.inner.read().is_ok_and(|inner| {
                inner
                    .downloads
                    .get(token)
                    .is_some_and(|cap| cap.approval.is_some() && cap.expires_at > Utc::now())
            })
    }

    fn take_secret_download(&self, token: &str) -> Option<DownloadCap> {
        if !is_valid_cap_token(token) {
            return None;
        }
        let mut inner = self.inner.write().ok()?;
        let cap = inner.downloads.get(token)?;
        cap.approval.as_ref()?;
        inner
            .downloads
            .remove(token)
            .filter(|cap| cap.expires_at > Utc::now())
    }

    fn get_download(&self, token: &str) -> Option<DownloadCap> {
        if !is_valid_cap_token(token) {
            return None;
        }
        let now = Utc::now();
        let inner = self.inner.read().ok()?;
        let cap = inner.downloads.get(token)?;
        if cap.expires_at > now && cap.approval.is_none() {
            Some(cap.clone())
        } else {
            None
        }
    }

    fn activate_download(&self, token: &str, nonce: String) -> Result<DownloadCap, AppError> {
        if !is_valid_cap_token(token) {
            return Err(AppError::NotFound(
                "Download link is invalid or expired.".to_string(),
            ));
        }
        let now = Utc::now();
        // Fast read-lock existence check so unauthenticated bogus-token floods don't take the write lock.
        {
            let inner = self.inner.read().map_err(|_| {
                AppError::Internal(anyhow::anyhow!("capability store lock poisoned"))
            })?;
            if !inner
                .downloads
                .get(token)
                .is_some_and(|cap| cap.expires_at > now && cap.approval.is_none())
            {
                return Err(AppError::NotFound(
                    "Download link is invalid or expired.".to_string(),
                ));
            }
        }
        let mut inner = self
            .inner
            .write()
            .map_err(|_| AppError::Internal(anyhow::anyhow!("capability store lock poisoned")))?;
        let Some(cap) = inner.downloads.get_mut(token) else {
            return Err(AppError::NotFound(
                "Download link is invalid or expired.".to_string(),
            ));
        };
        if cap.expires_at <= now {
            inner.downloads.remove(token);
            return Err(AppError::NotFound(
                "Download link is invalid or expired.".to_string(),
            ));
        }
        cap.state = DownloadState::Activated {
            browser_nonce: nonce,
        };
        Ok(cap.clone())
    }

    fn mint_upload(&self, req: MintUploadRequest) -> Result<(String, DateTime<Utc>), AppError> {
        let description = ShortDescription::try_new(req.description)?;
        let reason = AuditReason::try_optional(Some(&req.reason))?;
        let now = Utc::now();
        let expires_at = now
            + chrono::TimeDelta::from_std(self.upload_ttl)
                .unwrap_or_else(|_| chrono::TimeDelta::seconds(600));

        let mut inner = self
            .inner
            .write()
            .map_err(|_| AppError::Internal(anyhow::anyhow!("capability store lock poisoned")))?;
        Self::prune_expired(&mut inner, now);

        if inner.downloads.len() + inner.uploads.len() >= self.max_entries {
            return Err(AppError::TooManyRequests(
                "Too many active file links; please retry shortly.".to_string(),
            ));
        }

        // Per-user rate limit: max 10 upload links per 60s window
        let history = inner.upload_mints_per_user.entry(req.user_id).or_default();
        if history.len() >= MAX_UPLOAD_MINTS_PER_MINUTE {
            return Err(AppError::TooManyRequests(
                "Upload link rate limit exceeded (max 10 per minute). Please wait a moment."
                    .to_string(),
            ));
        }
        history.push_back(now);

        let token = generate_token_256();
        inner.uploads.insert(
            token.clone(),
            UploadCap {
                document_id: req.document_id,
                document_title: req.document_title,
                space: req.space,
                user_id: req.user_id,
                db_role: req.db_role,
                actor: req.actor,
                scopes: req.scopes,
                issued_at: now,
                description,
                target: req.target,
                reason,
                state: UploadState::Idle { failed_attempts: 0 },
                expires_at,
            },
        );
        Ok((token, expires_at))
    }

    fn get_upload(&self, token: &str) -> Option<UploadCap> {
        if !is_valid_cap_token(token) {
            return None;
        }
        let now = Utc::now();
        let inner = self.inner.read().ok()?;
        let cap = inner.uploads.get(token)?;
        if cap.expires_at > now {
            Some(cap.clone())
        } else {
            None
        }
    }

    fn try_begin_upload(&self, token: &str) -> Result<UploadCap, AppError> {
        if !is_valid_cap_token(token) {
            return Err(AppError::NotFound(
                "Upload link is invalid or expired.".to_string(),
            ));
        }
        let now = Utc::now();
        // Fast read-lock existence check so unauthenticated bogus-token floods don't take the write lock.
        {
            let inner = self.inner.read().map_err(|_| {
                AppError::Internal(anyhow::anyhow!("capability store lock poisoned"))
            })?;
            if !inner
                .uploads
                .get(token)
                .is_some_and(|cap| cap.expires_at > now)
            {
                return Err(AppError::NotFound(
                    "Upload link is invalid or expired.".to_string(),
                ));
            }
        }
        let mut inner = self
            .inner
            .write()
            .map_err(|_| AppError::Internal(anyhow::anyhow!("capability store lock poisoned")))?;
        let Some(cap) = inner.uploads.get_mut(token) else {
            return Err(AppError::NotFound(
                "Upload link is invalid or expired.".to_string(),
            ));
        };
        if cap.expires_at <= now {
            inner.uploads.remove(token);
            return Err(AppError::NotFound(
                "Upload link is invalid or expired.".to_string(),
            ));
        }
        match cap.state {
            UploadState::Idle { failed_attempts } => {
                cap.state = UploadState::InFlight { failed_attempts };
                Ok(cap.clone())
            }
            UploadState::InFlight { .. } => Err(AppError::Conflict(
                "An upload is already in progress for this link.".to_string(),
            )),
            UploadState::Consumed => Err(AppError::Conflict(
                "This upload link has already been used.".to_string(),
            )),
        }
    }

    fn revert_upload(&self, token: &str) {
        if let Ok(mut inner) = self.inner.write()
            && let Some(cap) = inner.uploads.get_mut(token)
            && let UploadState::InFlight { failed_attempts } = cap.state
        {
            let next_attempts = failed_attempts.saturating_add(1);
            cap.state = if next_attempts >= MAX_UPLOAD_ATTEMPTS {
                UploadState::Consumed
            } else {
                UploadState::Idle {
                    failed_attempts: next_attempts,
                }
            };
        }
    }

    fn complete_upload(&self, token: &str) {
        if let Ok(mut inner) = self.inner.write()
            && let Some(cap) = inner.uploads.get_mut(token)
        {
            cap.state = UploadState::Consumed;
        }
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;

    use super::*;

    fn test_user_id(role: &str) -> anyhow::Result<UserId> {
        let raw = match role {
            "alice" => "01900000-0000-7000-8000-000000000001",
            "bob" => "01900000-0000-7000-8000-000000000002",
            _ => return Ok(UserId::from_non_nil(Uuid::now_v7())?),
        };
        Ok(UserId::parse(raw)?)
    }

    fn vault_read_scopes() -> anyhow::Result<EffectiveScopes> {
        Ok(EffectiveScopes::from_scopes([
            myctx_core::validated::AuthScope::VaultRead,
        ])?)
    }

    fn vault_rw_scopes() -> anyhow::Result<EffectiveScopes> {
        Ok(EffectiveScopes::from_scopes([
            myctx_core::validated::AuthScope::VaultRead,
            myctx_core::validated::AuthScope::VaultWrite,
        ])?)
    }

    fn sample_upload_req(role: &str) -> anyhow::Result<MintUploadRequest> {
        Ok(MintUploadRequest {
            document_id: Uuid::now_v7(),
            document_title: "Alice Passport".to_string(),
            space: "family".to_string(),
            user_id: test_user_id(role)?,
            db_role: DbRole::parse(role)?,
            actor: "claude-mcp".to_string(),
            scopes: vault_rw_scopes()?,
            description: "Front page".to_string(),
            target: myctx_core::types::UploadTarget::AttachNew,
            reason: "Mobile scan".to_string(),
        })
    }

    #[test]
    fn token_is_256_bit_43_char_base64url() {
        let tok = generate_token_256();
        assert_eq!(tok.len(), 43);
        assert!(
            tok.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        let nonce = generate_nonce_128();
        assert_eq!(nonce.len(), 22);
    }

    #[test]
    fn download_cap_mint_activate_and_expiry() -> anyhow::Result<()> {
        let store =
            InMemoryCapabilityStore::new(Duration::from_secs(60), Duration::from_secs(60), 10);
        let file_id = Uuid::now_v7();
        let alice_id = test_user_id("alice")?;
        let role = DbRole::parse("alice")?;
        let (tok, _) = store.mint_download(
            file_id,
            alice_id,
            role,
            "claude-mcp".to_string(),
            vault_read_scopes()?,
            None,
        )?;

        let cap = store.get_download(&tok).context("download cap missing")?;
        assert_eq!(cap.file_id, file_id);
        assert_eq!(cap.state, DownloadState::Pending);
        assert!(cap.scopes.has(myctx_core::validated::AuthScope::VaultRead));
        assert!(cap.issued_at <= cap.expires_at);

        let activated = store.activate_download(&tok, "nonce-123".to_string())?;
        assert_eq!(
            activated.state,
            DownloadState::Activated {
                browser_nonce: "nonce-123".to_string(),
            }
        );
        assert_eq!(
            store
                .get_download(&tok)
                .context("download cap missing")?
                .state,
            DownloadState::Activated {
                browser_nonce: "nonce-123".to_string(),
            }
        );

        // Zero TTL expires immediately
        let expired_store =
            InMemoryCapabilityStore::new(Duration::from_secs(0), Duration::from_secs(60), 10);
        let (exp_tok, _) = expired_store.mint_download(
            file_id,
            alice_id,
            DbRole::parse("alice")?,
            "a".to_string(),
            vault_read_scopes()?,
            None,
        )?;
        assert!(expired_store.get_download(&exp_tok).is_none());
        assert!(matches!(
            expired_store.activate_download(&exp_tok, "n".to_string()),
            Err(AppError::NotFound(_))
        ));
        Ok(())
    }

    #[test]
    fn upload_links_require_a_valid_description_at_minting() -> anyhow::Result<()> {
        let store =
            InMemoryCapabilityStore::new(Duration::from_secs(60), Duration::from_secs(60), 10);
        for description in [
            "bad\ntext".to_owned(),
            "x".repeat(ShortDescription::MAX_CHARS + 1),
        ] {
            let mut req = sample_upload_req("alice")?;
            req.description = description;
            assert!(matches!(
                store.mint_upload(req),
                Err(AppError::Validation(_))
            ));
        }
        let mut req = sample_upload_req("alice")?;
        req.description = "  Scan  ".into();
        let (token, _) = store.mint_upload(req)?;
        let cap = store.get_upload(&token).context("missing upload")?;
        assert_eq!(cap.description.as_str(), "Scan");
        Ok(())
    }

    #[test]
    fn upload_reason_is_checked_when_minting_and_defaults_only_when_blank() -> anyhow::Result<()> {
        let store =
            InMemoryCapabilityStore::new(Duration::from_secs(60), Duration::from_secs(60), 10);
        let mut req = sample_upload_req("alice")?;
        req.reason = "bad\nreason".into();
        assert!(matches!(
            store.mint_upload(req),
            Err(AppError::Validation(_))
        ));
        for (raw, expected) in [(" \t ", "fallback"), ("  scanned  ", "scanned")] {
            let mut req = sample_upload_req("alice")?;
            req.reason = raw.into();
            let (token, _) = store.mint_upload(req)?;
            let cap = store.get_upload(&token).context("missing upload")?;
            assert_eq!(cap.reason_or("fallback"), expected);
        }
        Ok(())
    }

    #[test]
    fn upload_two_phase_lock_transitions_cleanly() -> anyhow::Result<()> {
        let store =
            InMemoryCapabilityStore::new(Duration::from_secs(60), Duration::from_secs(60), 10);
        let (tok, _) = store.mint_upload(sample_upload_req("alice")?)?;

        // Idle -> InFlight
        let cap = store.try_begin_upload(&tok)?;
        assert_eq!(cap.state, UploadState::InFlight { failed_attempts: 0 });

        // Double-tap rejected while InFlight
        assert!(matches!(
            store.try_begin_upload(&tok),
            Err(AppError::Conflict(_))
        ));

        // Revert on validation/network error: InFlight -> Idle (attempts incremented)
        store.revert_upload(&tok);
        assert_eq!(
            store.get_upload(&tok).context("upload cap missing")?.state,
            UploadState::Idle { failed_attempts: 1 }
        );

        // Retry succeeds -> InFlight -> Consumed
        let _ = store.try_begin_upload(&tok)?;
        store.complete_upload(&tok);
        assert_eq!(
            store.get_upload(&tok).context("upload cap missing")?.state,
            UploadState::Consumed
        );

        // Cannot reuse after Consumed; revert does not undo Consumed
        store.revert_upload(&tok);
        assert!(matches!(
            store.try_begin_upload(&tok),
            Err(AppError::Conflict(_))
        ));
        Ok(())
    }

    #[test]
    fn capacity_cap_and_per_user_rate_limit_enforced() -> anyhow::Result<()> {
        let store =
            InMemoryCapabilityStore::new(Duration::from_secs(60), Duration::from_secs(60), 2);
        let alice_id = test_user_id("alice")?;
        let bob_id = test_user_id("bob")?;
        let alice = DbRole::parse("alice")?;
        let bob = DbRole::parse("bob")?;
        let (t1, _) = store.mint_download(
            Uuid::now_v7(),
            alice_id,
            alice.clone(),
            "a".into(),
            vault_read_scopes()?,
            None,
        )?;
        let _ = store.mint_download(
            Uuid::now_v7(),
            alice_id,
            alice.clone(),
            "a".into(),
            vault_read_scopes()?,
            None,
        )?;
        // Minting a 3rd download for alice evicts alice's own oldest download cleanly...
        let _ = store.mint_download(
            Uuid::now_v7(),
            alice_id,
            alice,
            "a".into(),
            vault_read_scopes()?,
            None,
        )?;
        assert!(store.get_download(&t1).is_none());
        // ...while bob cannot evict alice's entries when global cap is full.
        assert!(matches!(
            store.mint_download(
                Uuid::now_v7(),
                bob_id,
                bob,
                "b".into(),
                vault_read_scopes()?,
                None,
            ),
            Err(AppError::TooManyRequests(_))
        ));

        // Failed upload retries exhaust after MAX_UPLOAD_ATTEMPTS
        let retry_store =
            InMemoryCapabilityStore::new(Duration::from_secs(60), Duration::from_secs(60), 10);
        let (utok, _) = retry_store.mint_upload(sample_upload_req("alice")?)?;
        for _ in 0..MAX_UPLOAD_ATTEMPTS {
            retry_store.try_begin_upload(&utok)?;
            retry_store.revert_upload(&utok);
        }
        assert!(matches!(
            retry_store.try_begin_upload(&utok),
            Err(AppError::Conflict(_))
        ));

        // Per-user 10/min upload rate limit
        let rate_store =
            InMemoryCapabilityStore::new(Duration::from_secs(60), Duration::from_secs(60), 500);
        for _ in 0..MAX_UPLOAD_MINTS_PER_MINUTE {
            rate_store.mint_upload(sample_upload_req("alice")?)?;
        }
        assert!(matches!(
            rate_store.mint_upload(sample_upload_req("alice")?),
            Err(AppError::TooManyRequests(_))
        ));
        // Another user is unaffected
        assert!(rate_store.mint_upload(sample_upload_req("bob")?).is_ok());
        Ok(())
    }
}
