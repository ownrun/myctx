use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::str::FromStr;

use age::{Decryptor, Encryptor};
use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use jiff::Timestamp;
use myctx_config::{MAX_IDENTITIES_BYTES, MAX_STORE_RECIPIENTS, RecipientPolicy};
use myctx_types::{AgeRecipient, GenerationCommitment, GenerationCommitmentError, StoreId};
use rand::Rng as _;
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Current Tier 1 JSON generation KEK envelope schema version (RFC 0006 Section 2.1).
pub const GEN_KEK_ENVELOPE_VERSION: u32 = 3;

/// Canonical algorithm tag stored in Tier 1 generation KEK envelopes (RFC 0006 Section 2.1).
pub const GEN_KEK_ENVELOPE_ALGORITHM: &str = "lcb2-xchacha20poly1305-v1";

/// Domain tag for the SHA-256 generation KEK commitment.
pub const GEN_KEK_COMMITMENT_DOMAIN: &[u8] = b"myctx-gen-kek-v1";

/// Hard upper bound (`64 KiB`) on `<prefix>/keys/gen-<N>.age` ciphertexts and decrypted JSON.
pub const MAX_GEN_ENVELOPE_BYTES: usize = 64 * 1024;

/// Plaintext JSON envelope encrypted inside `<prefix>/keys/gen-<N>.age`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenKekEnvelope {
    pub version: u32,
    pub store_id: StoreId,
    pub gen_id: u32,
    pub algorithm: String,
    pub created_at: Timestamp,
    pub kek_b64: String,
}

impl fmt::Debug for GenKekEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GenKekEnvelope")
            .field("version", &self.version)
            .field("store_id", &self.store_id)
            .field("gen_id", &self.gen_id)
            .field("algorithm", &self.algorithm)
            .field("created_at", &self.created_at)
            .field("kek_b64", &"[REDACTED]")
            .finish()
    }
}

impl Drop for GenKekEnvelope {
    fn drop(&mut self) {
        self.kek_b64.zeroize();
    }
}

impl GenKekEnvelope {
    /// Construct a new Tier 1 generation KEK envelope from an explicit 32-byte KEK.
    pub fn new(store_id: StoreId, gen_id: u32, gen_kek: &[u8; 32]) -> Result<Self> {
        if gen_id == 0 {
            anyhow::bail!("generation id must be >= 1");
        }
        Ok(Self {
            version: GEN_KEK_ENVELOPE_VERSION,
            store_id,
            gen_id,
            algorithm: GEN_KEK_ENVELOPE_ALGORITHM.to_string(),
            created_at: Timestamp::now(),
            kek_b64: BASE64_STANDARD.encode(gen_kek),
        })
    }

    /// Generate a fresh 32-byte OS CSPRNG generation KEK, its envelope, and its SHA-256 commitment.
    pub fn generate(
        store_id: StoreId,
        gen_id: u32,
    ) -> Result<(Self, Zeroizing<[u8; 32]>, GenerationCommitment)> {
        let mut kek = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(&mut *kek);
        let env = Self::new(store_id, gen_id, &kek)?;
        let commitment = compute_gen_kek_commitment(store_id, gen_id, &kek)?;
        Ok((env, kek, commitment))
    }

    /// Validate metadata fields and decode the 32-byte generation KEK into zeroizing memory.
    pub fn decode_kek(&self) -> Result<Zeroizing<[u8; 32]>> {
        if self.version != GEN_KEK_ENVELOPE_VERSION {
            anyhow::bail!(
                "unsupported generation KEK envelope version {} (expected {GEN_KEK_ENVELOPE_VERSION})",
                self.version
            );
        }
        if self.gen_id == 0 {
            anyhow::bail!("generation KEK envelope gen_id must be >= 1");
        }
        if self.algorithm != GEN_KEK_ENVELOPE_ALGORITHM {
            anyhow::bail!(
                "unsupported generation KEK envelope algorithm {:?} (expected {:?})",
                self.algorithm,
                GEN_KEK_ENVELOPE_ALGORITHM
            );
        }
        let decoded = Zeroizing::new(
            BASE64_STANDARD
                .decode(self.kek_b64.trim())
                .context("invalid base64 in generation KEK envelope")?,
        );
        if decoded.len() != 32 {
            anyhow::bail!(
                "generation KEK must be exactly 32 bytes (decoded {} bytes)",
                decoded.len()
            );
        }
        let mut kek = Zeroizing::new([0u8; 32]);
        kek.copy_from_slice(&decoded);
        Ok(kek)
    }
}

/// Compute the SHA-256 commitment for a generation KEK:
/// `SHA-256("myctx-gen-kek-v1" || store_id[16] || gen_id_be32 || gen_kek[32])`.
pub fn compute_gen_kek_commitment(
    store_id: StoreId,
    gen_id: u32,
    gen_kek: &[u8; 32],
) -> Result<GenerationCommitment, GenerationCommitmentError> {
    let digest = Sha256::new()
        .chain_update(GEN_KEK_COMMITMENT_DOMAIN)
        .chain_update(store_id.as_bytes())
        .chain_update(gen_id.to_be_bytes())
        .chain_update(gen_kek)
        .finalize()
        .into();
    GenerationCommitment::try_from_bytes(digest)
}

/// Constant-time check that `(store_id, gen_id, gen_kek)` matches `expected`.
pub fn verify_gen_kek_commitment(
    store_id: StoreId,
    gen_id: u32,
    gen_kek: &[u8; 32],
    expected: &GenerationCommitment,
) -> Result<bool, GenerationCommitmentError> {
    let actual = compute_gen_kek_commitment(store_id, gen_id, gen_kek)?;
    let actual_bytes = actual.try_as_bytes()?;
    let expected_bytes = expected.try_as_bytes()?;
    Ok(bool::from(actual_bytes.ct_eq(&expected_bytes)))
}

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

/// Encrypt a Tier 1 `GenKekEnvelope` to 1..=16 hybrid post-quantum `age 0.13` recipients.
///
/// Strictly forbids `RecipientPolicy::LegacyReadOnly` as a writer and rejects classical or mixed
/// classical+PQ recipient sets.
pub fn encrypt_gen_kek_envelope(
    envelope: &GenKekEnvelope,
    recipients: &[AgeRecipient],
    policy: RecipientPolicy,
) -> Result<Vec<u8>> {
    if policy == RecipientPolicy::LegacyReadOnly {
        anyhow::bail!(
            "stores with recipient_policy = \"legacy-read-only\" are strictly forbidden from encrypting or writing generation KEK envelopes"
        );
    }
    if recipients.is_empty() || recipients.len() > MAX_STORE_RECIPIENTS {
        anyhow::bail!(
            "generation KEK encryption requires 1..={MAX_STORE_RECIPIENTS} PQ recipients (got {})",
            recipients.len()
        );
    }

    // Validate envelope fields before encryption
    let _kek = envelope.decode_kek()?;

    let pq_recipients = recipients.iter().map(|recipient| {
        if !recipient.is_post_quantum() {
            anyhow::bail!(
                "classical age recipient is forbidden under recipient_policy = \"pq-required\" (mixing PQ and classical recipients is prohibited)"
            );
        }
        let parsed = age::pq::Recipient::from_str(recipient.as_str()).map_err(|e| {
            anyhow::anyhow!("invalid post-quantum age recipient {recipient:?}: {e}")
        })?;
        Ok(parsed)
    }).collect::<Result<Vec<_>>>()?;

    let plaintext = Zeroizing::new(
        serde_json::to_vec(envelope).context("failed to serialize generation KEK envelope")?,
    );
    let encryptor =
        Encryptor::with_recipients(pq_recipients.iter().map(|r| r as &dyn age::Recipient))
            .map_err(|e| anyhow::anyhow!("failed to initialize age PQ encryptor: {e}"))?;

    let mut ciphertext = Vec::with_capacity(pq_recipients.len() * 1700 + 512);
    let mut writer = encryptor
        .wrap_output(&mut ciphertext)
        .context("failed to wrap age encryption stream")?;
    writer
        .write_all(&plaintext)
        .context("failed to write generation KEK envelope plaintext")?;
    writer
        .finish()
        .context("failed to finish age encryption stream")?;
    Ok(ciphertext)
}

/// Bootstrap-only decryption of a `keys/gen-<N>.age` envelope without a pre-pinned `store_id` or
/// commitment (RFC 0008 Section 5.5).
///
/// Strictly intended for `keys init --recover-existing` and `keys inspect` when reconstructing the
/// initial trust-on-first-use TOML snippet after an interrupted `keys init` or lost terminal
/// output. Runtime openers MUST use [`decrypt_gen_kek_envelope`] with pinned `store_id` and
/// SHA-256 commitment.
pub fn decrypt_gen_kek_envelope_bootstrap(
    ciphertext: &[u8],
    identities: &ParsedIdentities,
    expected_gen_id: Option<u32>,
) -> Result<(GenKekEnvelope, Zeroizing<[u8; 32]>, GenerationCommitment)> {
    if ciphertext.is_empty() {
        anyhow::bail!("generation KEK envelope is empty");
    }
    if ciphertext.len() > MAX_GEN_ENVELOPE_BYTES {
        anyhow::bail!(
            "generation KEK envelope exceeds maximum size of {MAX_GEN_ENVELOPE_BYTES} bytes (got {})",
            ciphertext.len()
        );
    }

    let decryptor = Decryptor::new(ciphertext)
        .map_err(|e| anyhow::anyhow!("invalid age ciphertext header: {e}"))?;
    let dyn_ids = identities.as_dyn_identities();
    let mut reader = decryptor
        .decrypt(dyn_ids.into_iter())
        .map_err(|e| anyhow::anyhow!("failed to decrypt generation KEK envelope: {e}"))?;

    let mut plaintext = Zeroizing::new(Vec::new());
    let mut bounded = (&mut reader).take((MAX_GEN_ENVELOPE_BYTES as u64) + 1);
    bounded
        .read_to_end(&mut plaintext)
        .context("failed reading decrypted generation KEK envelope")?;
    if plaintext.len() > MAX_GEN_ENVELOPE_BYTES {
        anyhow::bail!("decrypted generation KEK envelope exceeds {MAX_GEN_ENVELOPE_BYTES} bytes");
    }

    let envelope: GenKekEnvelope = serde_json::from_slice(&plaintext)
        .context("failed to parse decrypted generation KEK JSON")?;
    if let Some(exp_gen) = expected_gen_id
        && envelope.gen_id != exp_gen
    {
        anyhow::bail!(
            "generation KEK envelope gen_id mismatch: expected {exp_gen}, got {}",
            envelope.gen_id
        );
    }

    let gen_kek = envelope.decode_kek()?;
    let commitment = compute_gen_kek_commitment(envelope.store_id, envelope.gen_id, &gen_kek)?;
    Ok((envelope, gen_kek, commitment))
}

/// Decrypt a `<prefix>/keys/gen-<N>.age` envelope without a pre-pinned commitment (for offline
/// disaster recovery CLI `recover-blob` when only `--gen-file` and `--store-id` are provided).
pub fn decrypt_gen_kek_envelope_unpinned(
    ciphertext: &[u8],
    identities: &ParsedIdentities,
    expected_store_id: StoreId,
    expected_gen_id: Option<u32>,
) -> Result<(GenKekEnvelope, Zeroizing<[u8; 32]>, GenerationCommitment)> {
    let (envelope, gen_kek, commitment) =
        decrypt_gen_kek_envelope_bootstrap(ciphertext, identities, expected_gen_id)?;
    if envelope.store_id != expected_store_id {
        anyhow::bail!(
            "generation KEK envelope store_id mismatch: expected {}, got {}",
            expected_store_id,
            envelope.store_id
        );
    }
    Ok((envelope, gen_kek, commitment))
}

/// Decrypt a `<prefix>/keys/gen-<N>.age` envelope, validate `(version, algorithm, store_id, gen_id)`,
/// and verify its SHA-256 KEK commitment in constant time against `expected_commitment`.
pub fn decrypt_gen_kek_envelope(
    ciphertext: &[u8],
    identities: &ParsedIdentities,
    expected_store_id: StoreId,
    expected_gen_id: u32,
    expected_commitment: &GenerationCommitment,
) -> Result<Zeroizing<[u8; 32]>> {
    let (_envelope, gen_kek, _computed) = decrypt_gen_kek_envelope_unpinned(
        ciphertext,
        identities,
        expected_store_id,
        Some(expected_gen_id),
    )?;
    if !verify_gen_kek_commitment(
        expected_store_id,
        expected_gen_id,
        &gen_kek,
        expected_commitment,
    )? {
        anyhow::bail!(
            "generation KEK commitment mismatch for store {expected_store_id} gen {expected_gen_id}: refusing unauthenticated key material"
        );
    }
    Ok(gen_kek)
}

/// Immutable per-store cryptographic runtime populated eagerly at boot.
///
/// Holds only commitment-verified generation KEKs in `Zeroizing<[u8; 32]>`; all private `age`
/// identities are dropped and zeroized immediately after constructing `StoreKeyRuntime`.
pub struct StoreKeyRuntime {
    store_id: StoreId,
    active_gen: u32,
    gen_keks: HashMap<u32, Zeroizing<[u8; 32]>>,
}

impl fmt::Debug for StoreKeyRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreKeyRuntime")
            .field("store_id", &self.store_id)
            .field("active_gen", &self.active_gen)
            .field("gen_ids", &self.gen_ids())
            .finish()
    }
}

impl StoreKeyRuntime {
    /// Build an immutable `StoreKeyRuntime` from eagerly validated generation KEKs.
    pub fn new(
        store_id: StoreId,
        active_gen: u32,
        gen_keks: HashMap<u32, Zeroizing<[u8; 32]>>,
    ) -> Result<Self> {
        if active_gen == 0 {
            anyhow::bail!("active_gen must be >= 1");
        }
        if gen_keks.contains_key(&0) {
            anyhow::bail!("gen_keks must not contain generation id 0");
        }
        if !gen_keks.contains_key(&active_gen) {
            anyhow::bail!("active_gen {active_gen} is missing from verified generation KEK map");
        }
        Ok(Self {
            store_id,
            active_gen,
            gen_keks,
        })
    }

    pub fn store_id(&self) -> StoreId {
        self.store_id
    }

    pub fn active_gen(&self) -> u32 {
        self.active_gen
    }

    /// Return `(active_gen, gen_kek)` for sealing new blobs.
    pub fn active_gen_kek(&self) -> Result<(u32, &[u8; 32])> {
        let kek = self.gen_keks.get(&self.active_gen).with_context(|| {
            format!(
                "active generation {} missing from StoreKeyRuntime",
                self.active_gen
            )
        })?;
        Ok((self.active_gen, kek))
    }

    /// Look up the verified KEK for `gen_id`, returning `None` if `gen_id` is not in the allowlist.
    pub fn gen_kek(&self, gen_id: u32) -> Option<&[u8; 32]> {
        self.gen_keks.get(&gen_id).map(|k| &**k)
    }

    pub fn contains_gen(&self, gen_id: u32) -> bool {
        self.gen_keks.contains_key(&gen_id)
    }

    pub fn gen_count(&self) -> usize {
        self.gen_keks.len()
    }

    /// Sorted list of allowed generation IDs loaded into this runtime.
    pub fn gen_ids(&self) -> Vec<u32> {
        let mut ids: Vec<u32> = self.gen_keks.keys().copied().collect();
        ids.sort_unstable();
        ids
    }
}
