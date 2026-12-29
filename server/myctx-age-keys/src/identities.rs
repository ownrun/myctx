use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io::Read as _;
use std::path::Path;
use std::str::FromStr as _;

use anyhow::{Context as _, Result};
use secrecy::{ExposeSecret as _, SecretString};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::AgeRecipient;

/// Maximum byte size of an `age` identities file or inline identities payload (`64 KiB`, RFC 0006 Section 2.1).
pub const MAX_IDENTITIES_BYTES: usize = 64 * 1024;

/// Parsed private `age` identities loaded temporarily during startup or CLI operations.
///
/// Underlying `age::pq::Identity` and legacy `age::x25519::Identity` values zeroize on drop.
pub struct ParsedIdentities {
    pq: Vec<age::pq::Identity>,
    classical: Vec<age::x25519::Identity>,
}

impl fmt::Debug for ParsedIdentities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedIdentities")
            .field("pq_count", &self.pq.len())
            .field("classical_count", &self.classical.len())
            .finish()
    }
}

impl ParsedIdentities {
    /// Parse `AGE-SECRET-KEY-PQ-1...` lines (and classical `AGE-SECRET-KEY-1...` ONLY when
    /// `allow_legacy_classical == true`), ignoring blank and `#` comment lines and deduplicating.
    pub fn parse(contents: &str, allow_legacy_classical: bool) -> Result<Self> {
        if contents.len() > MAX_IDENTITIES_BYTES {
            anyhow::bail!(
                "age identities payload exceeds maximum size of {MAX_IDENTITIES_BYTES} bytes"
            );
        }

        let mut pq = Vec::new();
        let mut classical = Vec::new();
        let mut seen: HashSet<[u8; 32]> = HashSet::new();

        contents.lines().enumerate().try_for_each(|(idx, raw_line)| {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                return anyhow::Ok(());
            }
            let normalized = Zeroizing::new(line.to_ascii_uppercase());
            let dedup_digest: [u8; 32] = Sha256::digest(normalized.as_bytes()).into();
            drop(normalized);
            if !seen.insert(dedup_digest) {
                return anyhow::Ok(());
            }

            if line.starts_with("AGE-SECRET-KEY-PQ-1") {
                let id = age::pq::Identity::from_str(line).map_err(|e| {
                    anyhow::anyhow!("invalid post-quantum age identity on line {}: {e}", idx + 1)
                })?;
                pq.push(id);
            } else if line.starts_with("AGE-SECRET-KEY-1") {
                if !allow_legacy_classical {
                    anyhow::bail!(
                        "classical age identity on line {} is disallowed under recipient_policy = \"pq-required\" (expected AGE-SECRET-KEY-PQ-1...)",
                        idx + 1
                    );
                }
                let id = age::x25519::Identity::from_str(line)
                    .map_err(|e| anyhow::anyhow!("invalid classical age x25519 identity: {e}"))
                    .with_context(|| {
                        format!("invalid classical age identity on line {}", idx + 1)
                    })?;
                classical.push(id);
            } else {
                anyhow::bail!(
                    "unrecognized age identity format on line {} (expected AGE-SECRET-KEY-PQ-1...)",
                    idx + 1
                );
            }
            anyhow::Ok(())
        })?;

        if pq.is_empty() && classical.is_empty() {
            anyhow::bail!(
                "no age private identities found (expected at least one AGE-SECRET-KEY-PQ-1...)"
            );
        }

        Ok(Self { pq, classical })
    }

    /// The public parts of the post-quantum identities.
    pub fn recipients(&self) -> Result<Vec<AgeRecipient>> {
        self.pq
            .iter()
            .map(|identity| Ok(AgeRecipient::try_new_pq(identity.to_public().to_string())?))
            .collect()
    }

    /// Read an owner-only (`mode & 0o077 == 0`) age identities file bounded to 64 KiB via a
    /// single opened file descriptor (`fstat` + bounded read, eliminating stat/read TOCTOU).
    pub fn read_secret_file(path: &Path) -> Result<SecretString> {
        let file = fs::File::open(path)
            .with_context(|| format!("failed opening age identities file {}", path.display()))?;
        let meta = file
            .metadata()
            .with_context(|| format!("failed to stat age identities file {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                anyhow::bail!(
                    "age identities file {} has overly permissive mode {:04o}; expected 0600 or 0400 (no group/world permissions)",
                    path.display(),
                    mode
                );
            }
        }
        let max_bytes = MAX_IDENTITIES_BYTES as u64;
        if meta.len() > max_bytes {
            anyhow::bail!(
                "age identities file {} exceeds maximum size of {MAX_IDENTITIES_BYTES} bytes",
                path.display()
            );
        }
        let mut raw = Zeroizing::new(String::new());
        file.take(max_bytes + 1)
            .read_to_string(&mut raw)
            .with_context(|| format!("failed to read age identities file {}", path.display()))?;
        if raw.len() > MAX_IDENTITIES_BYTES {
            anyhow::bail!(
                "age identities file {} exceeds maximum size of {MAX_IDENTITIES_BYTES} bytes",
                path.display()
            );
        }
        Ok(SecretString::from(raw.to_string()))
    }

    /// Load and parse an owner-only (`mode & 0o077 == 0`) identities file bounded to 64 KiB.
    pub fn from_file(path: &Path, allow_legacy_classical: bool) -> Result<Self> {
        let secret = Self::read_secret_file(path)?;
        Self::parse(secret.expose_secret(), allow_legacy_classical)
    }

    /// Total number of deduplicated identities loaded.
    pub fn len(&self) -> usize {
        self.pq.len() + self.classical.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn pq_count(&self) -> usize {
        self.pq.len()
    }

    pub fn classical_count(&self) -> usize {
        self.classical.len()
    }

    /// The post-quantum private keys as text, in the order of the file.
    pub fn secrets(&self) -> Vec<SecretString> {
        self.pq.iter().map(age::pq::Identity::to_string).collect()
    }

    pub fn as_dyn_identities(&self) -> Vec<&dyn age::Identity> {
        self.pq
            .iter()
            .map(|id| id as &dyn age::Identity)
            .chain(self.classical.iter().map(|id| id as &dyn age::Identity))
            .collect()
    }
}
