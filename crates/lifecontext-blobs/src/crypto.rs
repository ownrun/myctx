use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::str::FromStr;

use age::{Decryptor, Encryptor};
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use chrono::{DateTime, Utc};
use hkdf::Hkdf;
use lifecontext_core::config::{MAX_IDENTITIES_BYTES, MAX_STORE_RECIPIENTS, RecipientPolicy};
use lifecontext_core::types::{
    LCB2_CHUNK_BYTES, LCB2_FOOTER_BYTES, LCB2_FULL_RECORD_BYTES, LCB2_MAX_PLAINTEXT_BYTES,
    LCB2_RECORD_OVERHEAD_BYTES, is_valid_sha256_hex, lcb2_ciphertext_len,
};
use lifecontext_core::validated::{AgeRecipient, BlobId, GenerationCommitment, StoreId};
use rand::Rng as _;
use secrecy::{ExposeSecret as _, SecretString};
use serde::{Deserialize, Serialize};
use sha2::digest::common::hazmat::{SerializableState, SerializedState};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::blob_store::encode_hex_lower;

/// Current Tier 1 JSON generation KEK envelope schema version (RFC 0006 Section 2.1).
pub const GEN_KEK_ENVELOPE_VERSION: u32 = 2;

/// Canonical algorithm tag stored in Tier 1 generation KEK envelopes (RFC 0006 Section 2.1).
pub const GEN_KEK_ENVELOPE_ALGORITHM: &str = "lcb2-xchacha20poly1305-v1";

/// 22-byte domain tag for the 74-byte SHA-256 generation KEK commitment preimage.
pub const GEN_KEK_COMMITMENT_DOMAIN: &[u8; 22] = b"lifecontext-gen-kek-v1";

/// Hard upper bound (`64 KiB`) on `<prefix>/keys/gen-<N>.age` ciphertexts and decrypted JSON.
pub const MAX_GEN_ENVELOPE_BYTES: usize = 64 * 1024;

/// 4-byte `LCB2` leading magic bytes.
pub const LCB2_MAGIC: &[u8; 4] = b"LCB2";

/// 4-byte `LCB2` trailing EOF footer magic bytes.
pub const LCB2_FOOTER_MAGIC: &[u8; 4] = b"2BCL";

/// `LCB2` container wire format version (`2`).
pub const LCB2_VERSION: u16 = 2;

/// Fixed `log2(chunk_size)` for `LCB2` v2 (`2^20 = 1_048_576` B).
pub const LCB2_CHUNK_LOG2: u8 = 20;

/// Reserved `LCB2` v2 flags byte (must be `0x00`).
pub const LCB2_FLAGS: u8 = 0x00;

/// HKDF-SHA256 `info` string for deriving `stream_key` from `per_blob_dek`.
pub const LCB2_STREAM_KEY_INFO: &[u8] = b"lifecontext-lcb2-stream-v1";

/// XChaCha20-Poly1305 extended nonce length (`24` bytes).
pub const LCB2_NONCE_BYTES: usize = 24;

/// Poly1305 authentication tag length (`16` bytes).
pub const LCB2_TAG_BYTES: usize = 16;

/// Exact per-record AAD length (`4 + 16 + 4 + 16 + 4 + 1 = 45` bytes).
pub const LCB2_RECORD_AAD_BYTES: usize = 45;

/// Exact EOF footer AAD prefix length (`0..52`).
pub const LCB2_FOOTER_AAD_BYTES: usize = 52;

/// Exact EOF footer `wrapped_dek_and_hash` length (`64` B plaintext + `16` B tag = `80` B).
pub const LCB2_WRAPPED_DEK_AND_HASH_BYTES: usize = 80;

/// 14-byte domain-separated prefix for Phase 2 multipart session DEK AAD (RFC 0006 Section 3.3).
pub const LCB2_SESSION_DEK_AAD_PREFIX: &[u8; 14] = b"LCB2-UPLOAD-V2";

/// Exact Phase 2 multipart session DEK AAD length (`14 + 16 + 4 + 16 + 8 = 58` bytes).
pub const LCB2_SESSION_DEK_AAD_BYTES: usize = 58;

/// Exact Phase 2 wrapped session DEK length (`24` B nonce + `32` B DEK + `16` B tag = `72` B).
pub const LCB2_WRAPPED_SESSION_DEK_BYTES: usize = 72;

/// Version tag (`u16` BE = `1`) prefixed to serialized `sha2::Sha256` checkpoints.
pub const SHA256_CHECKPOINT_VERSION: u16 = 1;

/// Raw `sha2::Sha256` `SerializableState` byte length (`32` state + `8` block_len + `64` buffer).
pub const SHA256_SERIALIZED_STATE_BYTES: usize = 104;

/// Exact versioned `Sha256` checkpoint byte length (`2` B version + `104` B state = `106` B).
pub const SHA256_CHECKPOINT_BYTES: usize = 106;

/// Plaintext JSON envelope encrypted inside `<prefix>/keys/gen-<N>.age`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenKekEnvelope {
    pub version: u32,
    pub store_id: StoreId,
    pub gen_id: u32,
    pub algorithm: String,
    pub created_at: DateTime<Utc>,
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
            bail!("generation id must be >= 1");
        }
        Ok(Self {
            version: GEN_KEK_ENVELOPE_VERSION,
            store_id,
            gen_id,
            algorithm: GEN_KEK_ENVELOPE_ALGORITHM.to_string(),
            created_at: Utc::now(),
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
        let commitment = compute_gen_kek_commitment(store_id, gen_id, &kek);
        Ok((env, kek, commitment))
    }

    /// Validate metadata fields and decode the 32-byte generation KEK into zeroizing memory.
    pub fn decode_kek(&self) -> Result<Zeroizing<[u8; 32]>> {
        if self.version != GEN_KEK_ENVELOPE_VERSION {
            bail!(
                "unsupported generation KEK envelope version {} (expected {GEN_KEK_ENVELOPE_VERSION})",
                self.version
            );
        }
        if self.gen_id == 0 {
            bail!("generation KEK envelope gen_id must be >= 1");
        }
        if self.algorithm != GEN_KEK_ENVELOPE_ALGORITHM {
            bail!(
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
            bail!(
                "generation KEK must be exactly 32 bytes (decoded {} bytes)",
                decoded.len()
            );
        }
        let mut kek = Zeroizing::new([0u8; 32]);
        kek.copy_from_slice(&decoded);
        Ok(kek)
    }
}

/// Compute the 74-byte-preimage SHA-256 commitment for a generation KEK:
/// `SHA-256("lifecontext-gen-kek-v1" || store_id[16] || gen_id_be32 || gen_kek[32])`.
pub fn compute_gen_kek_commitment(
    store_id: StoreId,
    gen_id: u32,
    gen_kek: &[u8; 32],
) -> GenerationCommitment {
    let mut preimage = Zeroizing::new([0u8; 74]);
    preimage[0..22].copy_from_slice(GEN_KEK_COMMITMENT_DOMAIN);
    preimage[22..38].copy_from_slice(store_id.as_bytes());
    preimage[38..42].copy_from_slice(&gen_id.to_be_bytes());
    preimage[42..74].copy_from_slice(gen_kek);

    let digest: [u8; 32] = Sha256::digest(&preimage[..]).into();
    GenerationCommitment::from_bytes(digest)
}

/// Constant-time check that `(store_id, gen_id, gen_kek)` matches `expected`.
pub fn verify_gen_kek_commitment(
    store_id: StoreId,
    gen_id: u32,
    gen_kek: &[u8; 32],
    expected: &GenerationCommitment,
) -> bool {
    let actual = compute_gen_kek_commitment(store_id, gen_id, gen_kek);
    let actual_bytes = actual.as_bytes();
    let expected_bytes = expected.as_bytes();
    bool::from(actual_bytes.ct_eq(&expected_bytes))
}

/// Localized wrapper isolating `#[allow(deprecated)]` strictly to legacy classical X25519 reads.
struct LegacyClassicalIdentity(#[allow(deprecated)] age::x25519::Identity);

#[allow(deprecated)]
fn parse_legacy_classical_identity(line: &str) -> Result<LegacyClassicalIdentity> {
    age::x25519::Identity::from_str(line)
        .map(LegacyClassicalIdentity)
        .map_err(|e| anyhow::anyhow!("invalid classical age x25519 identity: {e}"))
}

/// Parsed private `age` identities loaded temporarily during startup or CLI operations.
///
/// Underlying `age::pq::Identity` and legacy `age::x25519::Identity` values zeroize on drop.
pub struct ParsedIdentities {
    pq: Vec<age::pq::Identity>,
    classical: Vec<LegacyClassicalIdentity>,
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
            bail!("age identities payload exceeds maximum size of {MAX_IDENTITIES_BYTES} bytes");
        }

        let mut pq = Vec::new();
        let mut classical = Vec::new();
        let mut seen: HashSet<[u8; 32]> = HashSet::new();

        for (idx, raw_line) in contents.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let normalized = Zeroizing::new(line.to_ascii_uppercase());
            let dedup_digest: [u8; 32] = Sha256::digest(normalized.as_bytes()).into();
            drop(normalized);
            if !seen.insert(dedup_digest) {
                continue;
            }

            if line.starts_with("AGE-SECRET-KEY-PQ-1") {
                let id = age::pq::Identity::from_str(line).map_err(|e| {
                    anyhow::anyhow!("invalid post-quantum age identity on line {}: {e}", idx + 1)
                })?;
                pq.push(id);
            } else if line.starts_with("AGE-SECRET-KEY-1") {
                if !allow_legacy_classical {
                    bail!(
                        "classical age identity on line {} is disallowed under recipient_policy = \"pq-required\" (expected AGE-SECRET-KEY-PQ-1...)",
                        idx + 1
                    );
                }
                let id = parse_legacy_classical_identity(line).with_context(|| {
                    format!("invalid classical age identity on line {}", idx + 1)
                })?;
                classical.push(id);
            } else {
                bail!(
                    "unrecognized age identity format on line {} (expected AGE-SECRET-KEY-PQ-1...)",
                    idx + 1
                );
            }
        }

        if pq.is_empty() && classical.is_empty() {
            bail!("no age private identities found (expected at least one AGE-SECRET-KEY-PQ-1...)");
        }

        Ok(Self { pq, classical })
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
                bail!(
                    "age identities file {} has overly permissive mode {:04o}; expected 0600 or 0400 (no group/world permissions)",
                    path.display(),
                    mode
                );
            }
        }
        let max_bytes = MAX_IDENTITIES_BYTES as u64;
        if meta.len() > max_bytes {
            bail!(
                "age identities file {} exceeds maximum size of {MAX_IDENTITIES_BYTES} bytes",
                path.display()
            );
        }
        let mut raw = Zeroizing::new(String::new());
        file.take(max_bytes + 1)
            .read_to_string(&mut raw)
            .with_context(|| format!("failed to read age identities file {}", path.display()))?;
        if raw.len() > MAX_IDENTITIES_BYTES {
            bail!(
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

    fn as_dyn_identities(&self) -> Vec<&dyn age::Identity> {
        let mut out: Vec<&dyn age::Identity> = Vec::with_capacity(self.len());
        for id in &self.pq {
            out.push(id as &dyn age::Identity);
        }
        for id in &self.classical {
            out.push(&id.0 as &dyn age::Identity);
        }
        out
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
        bail!(
            "stores with recipient_policy = \"legacy-read-only\" are strictly forbidden from encrypting or writing generation KEK envelopes"
        );
    }
    if recipients.is_empty() || recipients.len() > MAX_STORE_RECIPIENTS {
        bail!(
            "generation KEK encryption requires 1..={MAX_STORE_RECIPIENTS} PQ recipients (got {})",
            recipients.len()
        );
    }

    // Validate envelope fields before encryption
    let _kek = envelope.decode_kek()?;

    let mut pq_recipients = Vec::with_capacity(recipients.len());
    for recipient in recipients {
        if !recipient.is_post_quantum() {
            bail!(
                "classical age recipient is forbidden under recipient_policy = \"pq-required\" (mixing PQ and classical recipients is prohibited)"
            );
        }
        let parsed = age::pq::Recipient::from_str(recipient.as_str()).map_err(|e| {
            anyhow::anyhow!("invalid post-quantum age recipient {recipient:?}: {e}")
        })?;
        pq_recipients.push(parsed);
    }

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
        bail!("generation KEK envelope is empty");
    }
    if ciphertext.len() > MAX_GEN_ENVELOPE_BYTES {
        bail!(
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
        bail!("decrypted generation KEK envelope exceeds {MAX_GEN_ENVELOPE_BYTES} bytes");
    }

    let envelope: GenKekEnvelope = serde_json::from_slice(&plaintext)
        .context("failed to parse decrypted generation KEK JSON")?;
    if let Some(exp_gen) = expected_gen_id
        && envelope.gen_id != exp_gen
    {
        bail!(
            "generation KEK envelope gen_id mismatch: expected {exp_gen}, got {}",
            envelope.gen_id
        );
    }

    let gen_kek = envelope.decode_kek()?;
    let commitment = compute_gen_kek_commitment(envelope.store_id, envelope.gen_id, &gen_kek);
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
        bail!(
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
    ) {
        bail!(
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
            bail!("active_gen must be >= 1");
        }
        if gen_keks.contains_key(&0) {
            bail!("gen_keks must not contain generation id 0");
        }
        if !gen_keks.contains_key(&active_gen) {
            bail!("active_gen {active_gen} is missing from verified generation KEK map");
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

// ============================================================================
// Tier 2 / Tier 3: LCB2 Record Framing & 160-Byte Authenticated EOF Footer
// ============================================================================

/// Derive the domain-separated 32-byte `LCB2` record stream key from `per_blob_dek` and `blob_id`:
/// `HKDF-SHA256(ikm = per_blob_dek, salt = blob_id[16], info = b"lifecontext-lcb2-stream-v1")`.
pub fn derive_lcb2_stream_key(per_blob_dek: &[u8; 32], blob_id: BlobId) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(blob_id.as_bytes()), per_blob_dek);
    let mut out = Zeroizing::new([0u8; 32]);
    // Output length 32 <= 255 * 32 is always valid for HKDF-SHA256.
    if hk.expand(LCB2_STREAM_KEY_INFO, &mut *out).is_err() {
        unreachable!("32-byte HKDF-SHA256 output length is always valid");
    }
    out
}

/// Construct the exact 45-byte per-record Associated Data:
/// `b"LCB2" || store_id[16] || gen_id_be32 || blob_id[16] || chunk_idx_be32 || is_final[1]`.
pub fn build_record_aad(
    store_id: StoreId,
    gen_id: u32,
    blob_id: BlobId,
    chunk_idx: u32,
    is_final: bool,
) -> [u8; LCB2_RECORD_AAD_BYTES] {
    let mut aad = [0u8; LCB2_RECORD_AAD_BYTES];
    aad[0..4].copy_from_slice(LCB2_MAGIC);
    aad[4..20].copy_from_slice(store_id.as_bytes());
    aad[20..24].copy_from_slice(&gen_id.to_be_bytes());
    aad[24..40].copy_from_slice(blob_id.as_bytes());
    aad[40..44].copy_from_slice(&chunk_idx.to_be_bytes());
    aad[44] = u8::from(is_final);
    aad
}

/// Encrypt a single `LCB2` record with an explicit 24-byte nonce (used directly by deterministic
/// test vectors and internally by `encrypt_lcb2_record`).
pub fn encrypt_lcb2_record_with_nonce(
    stream_key: &[u8; 32],
    nonce: &[u8; LCB2_NONCE_BYTES],
    aad: &[u8; LCB2_RECORD_AAD_BYTES],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    if plaintext.len() > LCB2_CHUNK_BYTES as usize {
        bail!(
            "LCB2 record plaintext length {} exceeds maximum chunk size {LCB2_CHUNK_BYTES}",
            plaintext.len()
        );
    }
    let cipher = XChaCha20Poly1305::new(stream_key.into());
    let xnonce = XNonce::from(*nonce);
    let ct = cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: plaintext,
                aad: aad.as_slice(),
            },
        )
        .map_err(|_| anyhow::anyhow!("XChaCha20-Poly1305 record encryption failed"))?;
    let mut out = Vec::with_capacity(LCB2_NONCE_BYTES + ct.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Encrypt a single `LCB2` record using a fresh 192-bit OS CSPRNG nonce.
pub fn encrypt_lcb2_record(
    stream_key: &[u8; 32],
    aad: &[u8; LCB2_RECORD_AAD_BYTES],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let mut nonce = [0u8; LCB2_NONCE_BYTES];
    rand::rng().fill_bytes(&mut nonce);
    encrypt_lcb2_record_with_nonce(stream_key, &nonce, aad, plaintext)
}

/// Decrypt and authenticate a single `LCB2` record (`nonce[24] || ct || tag[16]`).
pub fn decrypt_lcb2_record(
    stream_key: &[u8; 32],
    aad: &[u8; LCB2_RECORD_AAD_BYTES],
    record: &[u8],
) -> Result<Vec<u8>> {
    if record.len() < LCB2_RECORD_OVERHEAD_BYTES as usize {
        bail!(
            "LCB2 record too short ({} bytes, minimum {LCB2_RECORD_OVERHEAD_BYTES})",
            record.len()
        );
    }
    if record.len() > LCB2_FULL_RECORD_BYTES as usize {
        bail!(
            "LCB2 record exceeds maximum length ({} bytes, maximum {LCB2_FULL_RECORD_BYTES})",
            record.len()
        );
    }
    let nonce = XNonce::try_from(&record[0..LCB2_NONCE_BYTES])
        .map_err(|_| anyhow::anyhow!("invalid LCB2 record nonce length"))?;
    let ct_and_tag = &record[LCB2_NONCE_BYTES..];
    let cipher = XChaCha20Poly1305::new(stream_key.into());
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ct_and_tag,
                aad: aad.as_slice(),
            },
        )
        .map_err(|_| anyhow::anyhow!("LCB2 record authentication failed"))
}

/// Unauthenticated header fields parsed from bytes `0..52` of a 160-byte `LCB2` EOF footer.
/// Must be authenticated via `open_lcb2_footer_*` before trusting any field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lcb2FooterHeader {
    pub store_id: StoreId,
    pub gen_id: u32,
    pub blob_id: BlobId,
    pub plaintext_len: u64,
}

/// Authenticated 160-byte `LCB2` EOF footer with unwrapped `per_blob_dek` and `plaintext_sha256`.
pub struct AuthenticatedLcb2Footer {
    pub header: Lcb2FooterHeader,
    pub per_blob_dek: Zeroizing<[u8; 32]>,
    pub plaintext_sha256: [u8; 32],
}

impl fmt::Debug for AuthenticatedLcb2Footer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticatedLcb2Footer")
            .field("header", &self.header)
            .field("per_blob_dek", &"[REDACTED]")
            .field("plaintext_sha256", &self.plaintext_sha256_hex())
            .finish()
    }
}

impl AuthenticatedLcb2Footer {
    pub fn plaintext_sha256_hex(&self) -> String {
        encode_hex_lower(&self.plaintext_sha256)
    }

    /// Constant-time comparison against an expected 64-char lowercase hex SHA-256 checksum.
    pub fn matches_sha256_hex(&self, expected_hex: &str) -> bool {
        if !is_valid_sha256_hex(expected_hex) {
            return false;
        }
        let actual_hex = self.plaintext_sha256_hex();
        bool::from(actual_hex.as_bytes().ct_eq(expected_hex.as_bytes()))
    }
}

/// Parse and structurally validate a 160-byte `LCB2` EOF footer prefix/suffix (before AEAD open).
pub fn parse_lcb2_footer_header(footer_bytes: &[u8]) -> Result<Lcb2FooterHeader> {
    if footer_bytes.len() != LCB2_FOOTER_BYTES as usize {
        bail!(
            "LCB2 footer must be exactly {LCB2_FOOTER_BYTES} bytes (got {})",
            footer_bytes.len()
        );
    }
    if &footer_bytes[0..4] != LCB2_MAGIC {
        bail!("invalid LCB2 footer leading magic");
    }
    if &footer_bytes[156..160] != LCB2_FOOTER_MAGIC {
        bail!("invalid LCB2 footer trailing magic");
    }
    let version = u16::from_be_bytes([footer_bytes[4], footer_bytes[5]]);
    if version != LCB2_VERSION {
        bail!("unsupported LCB2 version {version} (expected {LCB2_VERSION})");
    }
    if footer_bytes[6] != LCB2_CHUNK_LOG2 {
        bail!(
            "unsupported LCB2 chunk_log2 {} (expected {LCB2_CHUNK_LOG2})",
            footer_bytes[6]
        );
    }
    if footer_bytes[7] != LCB2_FLAGS {
        bail!(
            "unsupported LCB2 flags 0x{:02x} (expected 0x00)",
            footer_bytes[7]
        );
    }

    let mut store_bytes = [0u8; 16];
    store_bytes.copy_from_slice(&footer_bytes[8..24]);
    let store_id = StoreId::from_uuid(Uuid::from_bytes(store_bytes))
        .context("invalid store_id UUIDv7 in LCB2 footer")?;

    let gen_id = u32::from_be_bytes([
        footer_bytes[24],
        footer_bytes[25],
        footer_bytes[26],
        footer_bytes[27],
    ]);
    if gen_id == 0 {
        bail!("invalid gen_id 0 in LCB2 footer");
    }

    let mut blob_bytes = [0u8; 16];
    blob_bytes.copy_from_slice(&footer_bytes[28..44]);
    let blob_id = BlobId::from_uuid(Uuid::from_bytes(blob_bytes))
        .context("invalid blob_id UUIDv7 in LCB2 footer")?;

    let plaintext_len = u64::from_be_bytes([
        footer_bytes[44],
        footer_bytes[45],
        footer_bytes[46],
        footer_bytes[47],
        footer_bytes[48],
        footer_bytes[49],
        footer_bytes[50],
        footer_bytes[51],
    ]);
    if plaintext_len > LCB2_MAX_PLAINTEXT_BYTES {
        bail!("LCB2 footer plaintext_len {plaintext_len} exceeds LCB2_MAX_PLAINTEXT_BYTES");
    }

    Ok(Lcb2FooterHeader {
        store_id,
        gen_id,
        blob_id,
        plaintext_len,
    })
}

/// Seal the exact 160-byte authenticated `LCB2` EOF footer using an explicit 24-byte nonce.
#[allow(clippy::too_many_arguments)]
pub fn seal_lcb2_footer_with_nonce(
    gen_kek: &[u8; 32],
    footer_nonce: &[u8; LCB2_NONCE_BYTES],
    store_id: StoreId,
    gen_id: u32,
    blob_id: BlobId,
    plaintext_len: u64,
    per_blob_dek: &[u8; 32],
    plaintext_sha256: &[u8; 32],
) -> Result<[u8; LCB2_FOOTER_BYTES as usize]> {
    if gen_id == 0 {
        bail!("LCB2 gen_id must be >= 1");
    }
    if plaintext_len > LCB2_MAX_PLAINTEXT_BYTES {
        bail!("plaintext_len {plaintext_len} exceeds LCB2_MAX_PLAINTEXT_BYTES");
    }

    let mut footer = [0u8; LCB2_FOOTER_BYTES as usize];
    footer[0..4].copy_from_slice(LCB2_MAGIC);
    footer[4..6].copy_from_slice(&LCB2_VERSION.to_be_bytes());
    footer[6] = LCB2_CHUNK_LOG2;
    footer[7] = LCB2_FLAGS;
    footer[8..24].copy_from_slice(store_id.as_bytes());
    footer[24..28].copy_from_slice(&gen_id.to_be_bytes());
    footer[28..44].copy_from_slice(blob_id.as_bytes());
    footer[44..52].copy_from_slice(&plaintext_len.to_be_bytes());
    footer[52..76].copy_from_slice(footer_nonce);

    let mut secret_payload = Zeroizing::new([0u8; 64]);
    secret_payload[0..32].copy_from_slice(per_blob_dek);
    secret_payload[32..64].copy_from_slice(plaintext_sha256);

    let cipher = XChaCha20Poly1305::new(gen_kek.into());
    let xnonce = XNonce::from(*footer_nonce);
    let wrapped = cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: &secret_payload[..],
                aad: &footer[0..LCB2_FOOTER_AAD_BYTES],
            },
        )
        .map_err(|_| anyhow::anyhow!("XChaCha20-Poly1305 footer encryption failed"))?;
    if wrapped.len() != LCB2_WRAPPED_DEK_AND_HASH_BYTES {
        bail!(
            "unexpected wrapped_dek_and_hash length {} (expected {LCB2_WRAPPED_DEK_AND_HASH_BYTES})",
            wrapped.len()
        );
    }
    footer[76..156].copy_from_slice(&wrapped);
    footer[156..160].copy_from_slice(LCB2_FOOTER_MAGIC);
    Ok(footer)
}

/// Seal the 160-byte authenticated `LCB2` EOF footer with a fresh 192-bit OS CSPRNG nonce.
#[allow(clippy::too_many_arguments)]
pub fn seal_lcb2_footer(
    gen_kek: &[u8; 32],
    store_id: StoreId,
    gen_id: u32,
    blob_id: BlobId,
    plaintext_len: u64,
    per_blob_dek: &[u8; 32],
    plaintext_sha256: &[u8; 32],
) -> Result<[u8; LCB2_FOOTER_BYTES as usize]> {
    let mut nonce = [0u8; LCB2_NONCE_BYTES];
    rand::rng().fill_bytes(&mut nonce);
    seal_lcb2_footer_with_nonce(
        gen_kek,
        &nonce,
        store_id,
        gen_id,
        blob_id,
        plaintext_len,
        per_blob_dek,
        plaintext_sha256,
    )
}

/// Open and authenticate a 160-byte `LCB2` EOF footer using a `gen_id -> gen_kek` lookup closure.
pub fn open_lcb2_footer_with_lookup<F>(
    footer_bytes: &[u8],
    expected_store_id: StoreId,
    expected_blob_id: BlobId,
    lookup_kek: F,
) -> Result<AuthenticatedLcb2Footer>
where
    F: FnOnce(u32) -> Result<Zeroizing<[u8; 32]>>,
{
    let header = parse_lcb2_footer_header(footer_bytes)?;
    if header.store_id != expected_store_id {
        bail!(
            "LCB2 footer store_id mismatch: expected {}, got {}",
            expected_store_id,
            header.store_id
        );
    }
    if header.blob_id != expected_blob_id {
        bail!(
            "LCB2 footer blob_id mismatch: expected {}, got {}",
            expected_blob_id,
            header.blob_id
        );
    }

    let gen_kek = lookup_kek(header.gen_id)?;
    let cipher = XChaCha20Poly1305::new((&*gen_kek).into());
    let footer_nonce = XNonce::try_from(&footer_bytes[52..76])
        .map_err(|_| anyhow::anyhow!("invalid LCB2 footer nonce length"))?;
    let decrypted = Zeroizing::new(
        cipher
            .decrypt(
                &footer_nonce,
                Payload {
                    msg: &footer_bytes[76..156],
                    aad: &footer_bytes[0..LCB2_FOOTER_AAD_BYTES],
                },
            )
            .map_err(|_| anyhow::anyhow!("LCB2 EOF footer authentication failed"))?,
    );
    if decrypted.len() != 64 {
        bail!(
            "LCB2 footer decrypted payload length {} != 64",
            decrypted.len()
        );
    }
    let mut per_blob_dek = Zeroizing::new([0u8; 32]);
    per_blob_dek.copy_from_slice(&decrypted[0..32]);
    let mut plaintext_sha256 = [0u8; 32];
    plaintext_sha256.copy_from_slice(&decrypted[32..64]);

    Ok(AuthenticatedLcb2Footer {
        header,
        per_blob_dek,
        plaintext_sha256,
    })
}

/// Open and authenticate a 160-byte `LCB2` EOF footer against an initialized `StoreKeyRuntime`.
pub fn open_lcb2_footer(
    footer_bytes: &[u8],
    runtime: &StoreKeyRuntime,
    expected_blob_id: BlobId,
) -> Result<AuthenticatedLcb2Footer> {
    open_lcb2_footer_with_lookup(
        footer_bytes,
        runtime.store_id(),
        expected_blob_id,
        |gen_id| {
            let kek = runtime.gen_kek(gen_id).with_context(|| {
                format!(
                    "LCB2 blob references generation {gen_id}, which is not in store {} allowlist",
                    runtime.store_id()
                )
            })?;
            Ok(Zeroizing::new(*kek))
        },
    )
}

/// Computed `LCB2` record-slice plan for an HTTP `Range` or full-object read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lcb2RangePlan {
    pub plaintext_len: u64,
    pub total_ct_len: u64,
    pub num_chunks: u64,
    pub last_rec_len: usize,
    pub start: u64,
    pub end_inclusive: u64,
    pub content_length: u64,
    pub c_first: u64,
    pub c_last: u64,
    pub skip_first: usize,
    pub take_last: usize,
    pub ct_start: u64,
    pub ct_end: u64,
    pub is_full_span: bool,
}

impl Lcb2RangePlan {
    /// Expected number of ciphertext payload bytes to fetch (`ct_end - ct_start + 1`).
    pub fn expected_payload_bytes(&self) -> u64 {
        self.ct_end - self.ct_start + 1
    }

    /// Expected length of encrypted record `idx` in bytes.
    pub fn record_len(&self, idx: u64) -> usize {
        if idx + 1 == self.num_chunks {
            self.last_rec_len
        } else {
            LCB2_FULL_RECORD_BYTES as usize
        }
    }
}

/// Compute `num_chunks` for `plaintext_len` (`1` for 0-byte empty file).
pub fn lcb2_num_chunks(plaintext_len: u64) -> Result<u64> {
    if plaintext_len == 0 {
        return Ok(1);
    }
    if plaintext_len > LCB2_MAX_PLAINTEXT_BYTES {
        bail!("plaintext_len {plaintext_len} exceeds LCB2_MAX_PLAINTEXT_BYTES");
    }
    Ok(((plaintext_len - 1) / LCB2_CHUNK_BYTES) + 1)
}

/// Compute exact encrypted record byte length for the final record (`chunk_idx = num_chunks - 1`).
pub fn lcb2_last_record_len(plaintext_len: u64) -> Result<usize> {
    if plaintext_len == 0 {
        return Ok(LCB2_RECORD_OVERHEAD_BYTES as usize);
    }
    let num_chunks = lcb2_num_chunks(plaintext_len)?;
    let last_pt_len = plaintext_len - (num_chunks - 1) * LCB2_CHUNK_BYTES;
    Ok((last_pt_len + LCB2_RECORD_OVERHEAD_BYTES) as usize)
}

/// Compute the exact O(1) `LCB2` ciphertext fetch range and chunk bounds for `(start, end_inclusive)`.
pub fn plan_lcb2_range(
    plaintext_len: u64,
    start: u64,
    end_inclusive: Option<u64>,
) -> Result<Lcb2RangePlan> {
    let total_ct_len = lcb2_ciphertext_len(plaintext_len)
        .context("plaintext_len exceeds LCB2_MAX_PLAINTEXT_BYTES")?;
    let num_chunks = lcb2_num_chunks(plaintext_len)?;
    let last_rec_len = lcb2_last_record_len(plaintext_len)?;

    if plaintext_len == 0 {
        if start != 0 || end_inclusive.is_some() {
            bail!("invalid byte range for 0-byte LCB2 blob");
        }
        return Ok(Lcb2RangePlan {
            plaintext_len: 0,
            total_ct_len,
            num_chunks: 1,
            last_rec_len: LCB2_RECORD_OVERHEAD_BYTES as usize,
            start: 0,
            end_inclusive: 0,
            content_length: 0,
            c_first: 0,
            c_last: 0,
            skip_first: 0,
            take_last: 0,
            ct_start: 0,
            ct_end: LCB2_RECORD_OVERHEAD_BYTES - 1,
            is_full_span: true,
        });
    }

    if start >= plaintext_len {
        bail!("range start {start} >= plaintext_len {plaintext_len}");
    }
    let end = end_inclusive
        .unwrap_or(plaintext_len - 1)
        .min(plaintext_len - 1);
    if end < start {
        bail!("range end {end} < start {start}");
    }
    let content_length = end - start + 1;
    let c_first = start / LCB2_CHUNK_BYTES;
    let c_last = end / LCB2_CHUNK_BYTES;
    let skip_first = (start % LCB2_CHUNK_BYTES) as usize;
    let take_last = ((end % LCB2_CHUNK_BYTES) + 1) as usize;
    let ct_start = c_first
        .checked_mul(LCB2_FULL_RECORD_BYTES)
        .context("LCB2 ct_start overflow")?;
    let ct_end = if c_last + 1 == num_chunks {
        total_ct_len - LCB2_FOOTER_BYTES - 1
    } else {
        (c_last + 1)
            .checked_mul(LCB2_FULL_RECORD_BYTES)
            .context("LCB2 ct_end overflow")?
            - 1
    };
    let is_full_span = c_first == 0 && c_last + 1 == num_chunks;

    Ok(Lcb2RangePlan {
        plaintext_len,
        total_ct_len,
        num_chunks,
        last_rec_len,
        start,
        end_inclusive: end,
        content_length,
        c_first,
        c_last,
        skip_first,
        take_last,
        ct_start,
        ct_end,
        is_full_span,
    })
}

/// Encrypt an in-memory plaintext buffer into a complete `LCB2` object (`records || 160B footer`).
/// Returns `(ciphertext, plaintext_sha256)`.
pub fn encrypt_lcb2_bytes(
    plaintext: &[u8],
    store_id: StoreId,
    gen_id: u32,
    gen_kek: &[u8; 32],
    blob_id: BlobId,
) -> Result<(Vec<u8>, [u8; 32])> {
    let plaintext_len = plaintext.len() as u64;
    let expected_ct_len =
        lcb2_ciphertext_len(plaintext_len).context("plaintext exceeds LCB2_MAX_PLAINTEXT_BYTES")?;
    let num_chunks = lcb2_num_chunks(plaintext_len)?;

    let mut per_blob_dek = Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(&mut *per_blob_dek);
    let stream_key = derive_lcb2_stream_key(&per_blob_dek, blob_id);

    let plaintext_sha256: [u8; 32] = Sha256::digest(plaintext).into();
    let mut out = Vec::with_capacity(usize::try_from(expected_ct_len).unwrap_or(0));

    if plaintext.is_empty() {
        let aad = build_record_aad(store_id, gen_id, blob_id, 0, true);
        let rec = encrypt_lcb2_record(&stream_key, &aad, &[])?;
        out.extend_from_slice(&rec);
    } else {
        for chunk_idx in 0..num_chunks {
            let chunk_idx_u32 = u32::try_from(chunk_idx).context("chunk_idx exceeds u32::MAX")?;
            let is_final = chunk_idx + 1 == num_chunks;
            let lo = (chunk_idx * LCB2_CHUNK_BYTES) as usize;
            let hi = ((chunk_idx + 1) * LCB2_CHUNK_BYTES).min(plaintext_len) as usize;
            let aad = build_record_aad(store_id, gen_id, blob_id, chunk_idx_u32, is_final);
            let rec = encrypt_lcb2_record(&stream_key, &aad, &plaintext[lo..hi])?;
            out.extend_from_slice(&rec);
        }
    }

    let footer = seal_lcb2_footer(
        gen_kek,
        store_id,
        gen_id,
        blob_id,
        plaintext_len,
        &per_blob_dek,
        &plaintext_sha256,
    )?;
    out.extend_from_slice(&footer);
    debug_assert_eq!(out.len() as u64, expected_ct_len);
    Ok((out, plaintext_sha256))
}

/// Decrypt and completely authenticate an in-memory `LCB2` object (used by small-object single-trip
/// `GET` fast path so every record and whole-object SHA-256 are verified before sending headers).
pub fn decrypt_lcb2_bytes(
    ciphertext: &[u8],
    runtime: &StoreKeyRuntime,
    expected_blob_id: BlobId,
    expected_external_size: Option<u64>,
    expected_sha256: Option<&str>,
) -> Result<(Vec<u8>, AuthenticatedLcb2Footer)> {
    let total_ct_len = ciphertext.len() as u64;
    if total_ct_len < LCB2_RECORD_OVERHEAD_BYTES + LCB2_FOOTER_BYTES {
        bail!("LCB2 ciphertext too short ({total_ct_len} bytes, minimum 200)");
    }

    let footer_offset = ciphertext.len() - LCB2_FOOTER_BYTES as usize;
    let footer = open_lcb2_footer(&ciphertext[footer_offset..], runtime, expected_blob_id)?;
    let plaintext_len = footer.header.plaintext_len;
    let expected_ct_len = lcb2_ciphertext_len(plaintext_len)
        .context("LCB2 footer plaintext_len exceeds LCB2_MAX_PLAINTEXT_BYTES")?;
    if total_ct_len != expected_ct_len {
        bail!(
            "LCB2 ciphertext length mismatch: expected {expected_ct_len} for plaintext_len {plaintext_len}, got {total_ct_len}"
        );
    }
    if let Some(exp_size) = expected_external_size
        && plaintext_len != exp_size
    {
        bail!("LCB2 plaintext_len mismatch: footer has {plaintext_len}, expected {exp_size}");
    }
    if let Some(exp_sha) = expected_sha256
        && !footer.matches_sha256_hex(exp_sha)
    {
        bail!("LCB2 footer plaintext_sha256 does not match expected vault.files checksum");
    }

    let num_chunks = lcb2_num_chunks(plaintext_len)?;
    let last_rec_len = lcb2_last_record_len(plaintext_len)?;
    let stream_key = derive_lcb2_stream_key(&footer.per_blob_dek, expected_blob_id);

    let mut plaintext = Vec::with_capacity(usize::try_from(plaintext_len).unwrap_or(0));
    let mut hasher = Sha256::new();
    let mut offset = 0usize;

    for chunk_idx in 0..num_chunks {
        let chunk_idx_u32 = u32::try_from(chunk_idx).context("chunk_idx exceeds u32::MAX")?;
        let is_final = chunk_idx + 1 == num_chunks;
        let rec_len = if is_final {
            last_rec_len
        } else {
            LCB2_FULL_RECORD_BYTES as usize
        };
        let end = offset + rec_len;
        if end > footer_offset {
            bail!("LCB2 record {chunk_idx} overruns EOF footer");
        }
        let aad = build_record_aad(
            footer.header.store_id,
            footer.header.gen_id,
            expected_blob_id,
            chunk_idx_u32,
            is_final,
        );
        let pt_chunk = decrypt_lcb2_record(&stream_key, &aad, &ciphertext[offset..end])?;
        hasher.update(&pt_chunk);
        plaintext.extend_from_slice(&pt_chunk);
        offset = end;
    }

    if offset != footer_offset {
        bail!("LCB2 payload trailing bytes before footer");
    }
    if plaintext.len() as u64 != plaintext_len {
        bail!(
            "LCB2 decrypted plaintext length {} != footer plaintext_len {plaintext_len}",
            plaintext.len()
        );
    }

    let computed_sha: [u8; 32] = hasher.finalize().into();
    if !bool::from(computed_sha.ct_eq(&footer.plaintext_sha256)) {
        bail!("LCB2 whole-object SHA-256 mismatch against authenticated EOF footer");
    }
    if let Some(exp_sha) = expected_sha256 {
        let computed_hex = encode_hex_lower(&computed_sha);
        if !bool::from(computed_hex.as_bytes().ct_eq(exp_sha.as_bytes())) {
            bail!("LCB2 whole-object SHA-256 mismatch against expected checksum");
        }
    }

    Ok((plaintext, footer))
}

/// Summary returned by standalone offline [`decrypt_lcb2_reader_to_writer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredBlobInfo {
    pub store_id: StoreId,
    pub gen_id: u32,
    pub blob_id: BlobId,
    pub plaintext_len: u64,
    pub plaintext_sha256_hex: String,
}

/// Standalone O(1)-RAM offline `LCB2` decryptor for Phase 1 `recover-blob` CLI.
///
/// Seeks to the trailing 160-byte EOF footer, authenticates `store_id`, `blob_id`, `gen_id`,
/// `plaintext_len`, and exact ciphertext length bijection, then streams records `0..num_chunks`
/// in O(1) RAM while holding back the final record until whole-object SHA-256 matches
/// `footer.plaintext_sha256`. Zero PostgreSQL dependency.
pub fn decrypt_lcb2_reader_to_writer<R, W, F>(
    reader: &mut R,
    writer: &mut W,
    expected_store_id: StoreId,
    expected_blob_id: BlobId,
    lookup_kek: F,
) -> Result<RecoveredBlobInfo>
where
    R: Read + Seek,
    W: Write,
    F: FnOnce(u32) -> Result<Zeroizing<[u8; 32]>>,
{
    let total_ct_len = reader
        .seek(SeekFrom::End(0))
        .context("failed seeking to end of LCB2 input")?;
    if total_ct_len < LCB2_RECORD_OVERHEAD_BYTES + LCB2_FOOTER_BYTES {
        bail!("LCB2 input too short ({total_ct_len} bytes, minimum 200)");
    }

    let footer_offset = total_ct_len - LCB2_FOOTER_BYTES;
    reader
        .seek(SeekFrom::Start(footer_offset))
        .context("failed seeking to LCB2 EOF footer")?;
    let mut footer_buf = [0u8; LCB2_FOOTER_BYTES as usize];
    reader
        .read_exact(&mut footer_buf)
        .context("failed reading 160-byte LCB2 EOF footer")?;

    let footer =
        open_lcb2_footer_with_lookup(&footer_buf, expected_store_id, expected_blob_id, lookup_kek)?;
    let plaintext_len = footer.header.plaintext_len;
    let expected_ct_len = lcb2_ciphertext_len(plaintext_len)
        .context("LCB2 footer plaintext_len exceeds LCB2_MAX_PLAINTEXT_BYTES")?;
    if total_ct_len != expected_ct_len {
        bail!(
            "LCB2 file length mismatch: expected {expected_ct_len} for plaintext_len {plaintext_len}, got {total_ct_len}"
        );
    }

    let num_chunks = lcb2_num_chunks(plaintext_len)?;
    let last_rec_len = lcb2_last_record_len(plaintext_len)?;
    let stream_key = derive_lcb2_stream_key(&footer.per_blob_dek, expected_blob_id);

    reader
        .seek(SeekFrom::Start(0))
        .context("failed rewinding LCB2 input to record 0")?;

    let mut rec_buf = vec![0u8; LCB2_FULL_RECORD_BYTES as usize];
    let mut hasher = Sha256::new();
    let mut written_bytes = 0u64;

    for chunk_idx in 0..num_chunks {
        let chunk_idx_u32 = u32::try_from(chunk_idx).context("chunk_idx exceeds u32::MAX")?;
        let is_final = chunk_idx + 1 == num_chunks;
        let rec_len = if is_final {
            last_rec_len
        } else {
            LCB2_FULL_RECORD_BYTES as usize
        };
        reader
            .read_exact(&mut rec_buf[..rec_len])
            .with_context(|| format!("failed reading LCB2 record {chunk_idx}"))?;
        let aad = build_record_aad(
            footer.header.store_id,
            footer.header.gen_id,
            expected_blob_id,
            chunk_idx_u32,
            is_final,
        );
        let pt_chunk = decrypt_lcb2_record(&stream_key, &aad, &rec_buf[..rec_len])
            .with_context(|| format!("failed authenticating LCB2 record {chunk_idx}"))?;
        hasher.update(&pt_chunk);
        written_bytes = written_bytes
            .checked_add(pt_chunk.len() as u64)
            .context("plaintext length overflow")?;

        if is_final {
            if written_bytes != plaintext_len {
                bail!(
                    "LCB2 decrypted byte count {written_bytes} != footer plaintext_len {plaintext_len}"
                );
            }
            let computed_sha: [u8; 32] = hasher.finalize().into();
            if !bool::from(computed_sha.ct_eq(&footer.plaintext_sha256)) {
                bail!("LCB2 whole-object SHA-256 mismatch against authenticated EOF footer");
            }
            if !pt_chunk.is_empty() {
                writer
                    .write_all(&pt_chunk)
                    .context("failed writing final recovered plaintext chunk")?;
            }
            writer
                .flush()
                .context("failed flushing recovered plaintext output")?;
            return Ok(RecoveredBlobInfo {
                store_id: footer.header.store_id,
                gen_id: footer.header.gen_id,
                blob_id: footer.header.blob_id,
                plaintext_len,
                plaintext_sha256_hex: encode_hex_lower(&computed_sha),
            });
        }

        writer
            .write_all(&pt_chunk)
            .with_context(|| format!("failed writing recovered chunk {chunk_idx}"))?;
    }

    bail!("LCB2 stream ended without final record")
}

// ============================================================================
// Phase 2: Session DEK Wrapping (72 B) & Versioned Sha256 Checkpoint (106 B)
// ============================================================================

/// Construct the exact 58-byte domain-separated AAD for Phase 2 multipart session DEK wrapping:
/// `b"LCB2-UPLOAD-V2" || store_id[16] || gen_id_be32 || blob_id[16] || total_size_bytes_be64`.
pub fn build_session_dek_aad(
    store_id: StoreId,
    gen_id: u32,
    blob_id: BlobId,
    total_size_bytes: u64,
) -> [u8; LCB2_SESSION_DEK_AAD_BYTES] {
    let mut aad = [0u8; LCB2_SESSION_DEK_AAD_BYTES];
    aad[0..14].copy_from_slice(LCB2_SESSION_DEK_AAD_PREFIX);
    aad[14..30].copy_from_slice(store_id.as_bytes());
    aad[30..34].copy_from_slice(&gen_id.to_be_bytes());
    aad[34..50].copy_from_slice(blob_id.as_bytes());
    aad[50..58].copy_from_slice(&total_size_bytes.to_be_bytes());
    aad
}

/// Wrap a 32-byte `per_blob_dek` under `gen_kek` with an explicit 24-byte nonce and
/// 58-byte `session_dek_aad`, returning `nonce[24] || wrapped_dek[48]` (exact 72 bytes).
pub fn wrap_session_dek_with_nonce(
    gen_kek: &[u8; 32],
    nonce: &[u8; LCB2_NONCE_BYTES],
    store_id: StoreId,
    gen_id: u32,
    blob_id: BlobId,
    total_size_bytes: u64,
    per_blob_dek: &[u8; 32],
) -> Result<[u8; LCB2_WRAPPED_SESSION_DEK_BYTES]> {
    if gen_id == 0 {
        bail!("session DEK gen_id must be >= 1");
    }
    if total_size_bytes > LCB2_MAX_PLAINTEXT_BYTES {
        bail!("session DEK total_size_bytes {total_size_bytes} exceeds LCB2_MAX_PLAINTEXT_BYTES");
    }

    let aad = build_session_dek_aad(store_id, gen_id, blob_id, total_size_bytes);
    let cipher = XChaCha20Poly1305::new(gen_kek.into());
    let xnonce = XNonce::from(*nonce);
    let wrapped = cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: per_blob_dek.as_slice(),
                aad: aad.as_slice(),
            },
        )
        .map_err(|_| anyhow::anyhow!("XChaCha20-Poly1305 session DEK encryption failed"))?;
    if wrapped.len() != 32 + LCB2_TAG_BYTES {
        bail!(
            "unexpected wrapped session DEK length {} (expected 48)",
            wrapped.len()
        );
    }

    let mut out = [0u8; LCB2_WRAPPED_SESSION_DEK_BYTES];
    out[0..LCB2_NONCE_BYTES].copy_from_slice(nonce);
    out[LCB2_NONCE_BYTES..LCB2_WRAPPED_SESSION_DEK_BYTES].copy_from_slice(&wrapped);
    Ok(out)
}

/// Wrap a 32-byte `per_blob_dek` under `gen_kek` with a fresh 24-byte OS CSPRNG nonce and
/// 58-byte `session_dek_aad`, returning exact 72 bytes (`nonce[24] || wrapped_dek[48]`).
pub fn wrap_session_dek(
    gen_kek: &[u8; 32],
    store_id: StoreId,
    gen_id: u32,
    blob_id: BlobId,
    total_size_bytes: u64,
    per_blob_dek: &[u8; 32],
) -> Result<[u8; LCB2_WRAPPED_SESSION_DEK_BYTES]> {
    let mut nonce = [0u8; LCB2_NONCE_BYTES];
    rand::rng().fill_bytes(&mut nonce);
    wrap_session_dek_with_nonce(
        gen_kek,
        &nonce,
        store_id,
        gen_id,
        blob_id,
        total_size_bytes,
        per_blob_dek,
    )
}

/// Unwrap and authenticate a 72-byte `encrypted_dek` (`nonce[24] || wrapped_dek[48]`)
/// using `gen_kek` and the 58-byte `session_dek_aad`.
pub fn unwrap_session_dek(
    gen_kek: &[u8; 32],
    store_id: StoreId,
    gen_id: u32,
    blob_id: BlobId,
    total_size_bytes: u64,
    encrypted_dek: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    if gen_id == 0 {
        bail!("session DEK gen_id must be >= 1");
    }
    if encrypted_dek.len() != LCB2_WRAPPED_SESSION_DEK_BYTES {
        bail!(
            "encrypted session DEK must be exactly {LCB2_WRAPPED_SESSION_DEK_BYTES} bytes (got {})",
            encrypted_dek.len()
        );
    }

    let aad = build_session_dek_aad(store_id, gen_id, blob_id, total_size_bytes);
    let cipher = XChaCha20Poly1305::new(gen_kek.into());
    let nonce = XNonce::try_from(&encrypted_dek[0..LCB2_NONCE_BYTES])
        .map_err(|_| anyhow::anyhow!("invalid session DEK nonce length"))?;
    let decrypted = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &encrypted_dek[LCB2_NONCE_BYTES..LCB2_WRAPPED_SESSION_DEK_BYTES],
                    aad: aad.as_slice(),
                },
            )
            .map_err(|_| anyhow::anyhow!("session DEK authentication failed"))?,
    );
    if decrypted.len() != 32 {
        bail!("decrypted session DEK length {} != 32", decrypted.len());
    }

    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&decrypted);
    Ok(dek)
}

/// Serialize a running `sha2::Sha256` into the versioned 106-byte checkpoint format:
/// `[version: u16 BE = 1] || [sha2::Sha256 SerializableState: 104 B]`.
pub fn serialize_sha256_checkpoint(hasher: &Sha256) -> [u8; SHA256_CHECKPOINT_BYTES] {
    let raw = SerializableState::serialize(hasher);
    debug_assert_eq!(raw.len(), SHA256_SERIALIZED_STATE_BYTES);

    let mut out = [0u8; SHA256_CHECKPOINT_BYTES];
    out[0..2].copy_from_slice(&SHA256_CHECKPOINT_VERSION.to_be_bytes());
    out[2..SHA256_CHECKPOINT_BYTES].copy_from_slice(raw.as_slice());
    out
}

/// Restore a `sha2::Sha256` from a 106-byte versioned checkpoint, validating length (`106`),
/// version (`1`), and internal block-buffer state.
pub fn deserialize_sha256_checkpoint(bytes: &[u8]) -> Result<Sha256> {
    if bytes.len() != SHA256_CHECKPOINT_BYTES {
        bail!(
            "Sha256 checkpoint must be exactly {SHA256_CHECKPOINT_BYTES} bytes (got {})",
            bytes.len()
        );
    }
    let version = u16::from_be_bytes([bytes[0], bytes[1]]);
    if version != SHA256_CHECKPOINT_VERSION {
        bail!(
            "unsupported Sha256 checkpoint version {version} (expected {SHA256_CHECKPOINT_VERSION})"
        );
    }
    let serialized = SerializedState::<Sha256>::try_from(&bytes[2..SHA256_CHECKPOINT_BYTES])
        .map_err(|_| anyhow::anyhow!("invalid Sha256 serialized state length"))?;
    <Sha256 as SerializableState>::deserialize(&serialized)
        .map_err(|_| anyhow::anyhow!("corrupt Sha256 checkpoint state"))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use rstest::rstest;

    use super::*;

    fn test_store_id() -> StoreId {
        StoreId::parse("01950a1b-0000-7000-8000-000000000001")
            .ok()
            .unwrap_or_else(StoreId::now_v7)
    }

    fn test_blob_id() -> BlobId {
        BlobId::parse("01950a1b-0000-7000-8000-000000000099")
            .ok()
            .unwrap_or_else(BlobId::now_v7)
    }

    fn make_runtime(store_id: StoreId, gen_id: u32, kek: [u8; 32]) -> Result<StoreKeyRuntime> {
        let mut map = HashMap::new();
        map.insert(gen_id, Zeroizing::new(kek));
        StoreKeyRuntime::new(store_id, gen_id, map)
    }

    #[test]
    fn commitment_deterministic_74_byte_preimage() -> Result<()> {
        let store_id = StoreId::parse("01950a1b-0000-7000-8000-000000000001")?;
        let gen_id = 1u32;
        let gen_kek = [0x42u8; 32];

        let mut manual_preimage = Vec::new();
        manual_preimage.extend_from_slice(b"lifecontext-gen-kek-v1");
        manual_preimage.extend_from_slice(store_id.as_bytes());
        manual_preimage.extend_from_slice(&gen_id.to_be_bytes());
        manual_preimage.extend_from_slice(&gen_kek);
        assert_eq!(manual_preimage.len(), 74);

        let expected_hex = encode_hex_lower(&Sha256::digest(&manual_preimage));
        let commitment = compute_gen_kek_commitment(store_id, gen_id, &gen_kek);
        assert_eq!(commitment.as_hex(), expected_hex);
        assert!(verify_gen_kek_commitment(
            store_id,
            gen_id,
            &gen_kek,
            &commitment
        ));

        // Flipping 1 bit in KEK or changing gen_id fails verification
        let mut bad_kek = gen_kek;
        bad_kek[31] ^= 0x01;
        assert!(!verify_gen_kek_commitment(
            store_id,
            gen_id,
            &bad_kek,
            &commitment
        ));
        assert!(!verify_gen_kek_commitment(
            store_id,
            gen_id + 1,
            &gen_kek,
            &commitment
        ));
        Ok(())
    }

    #[test]
    fn pq_gen_kek_envelope_roundtrip_and_policy_enforcement() -> Result<()> {
        let id1 = age::pq::Identity::generate();
        let id2 = age::pq::Identity::generate();
        let r1 = AgeRecipient::try_new(id1.to_public().to_string())?;
        let r2 = AgeRecipient::try_new(id2.to_public().to_string())?;

        let store_id = test_store_id();
        let (env, kek, commitment) = GenKekEnvelope::generate(store_id, 1)?;
        let ct =
            encrypt_gen_kek_envelope(&env, &[r1.clone(), r2.clone()], RecipientPolicy::PqRequired)?;
        // Two PQ stanzas + GREASE + payload fits comfortably in 3-5 KiB
        assert!(ct.len() > 2500 && ct.len() < 8192);

        // Decrypt with id2 only (with comments & duplicate lines)
        let id_text = format!(
            "# comment line\n\n{}\n{}\n",
            id2.to_string().expose_secret(),
            id2.to_string().expose_secret()
        );
        let parsed = ParsedIdentities::parse(&id_text, false)?;
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed.pq_count(), 1);

        let recovered = decrypt_gen_kek_envelope(&ct, &parsed, store_id, 1, &commitment)?;
        assert_eq!(&*recovered, &*kek);

        // Wrong commitment rejected
        let wrong_commitment = compute_gen_kek_commitment(store_id, 1, &[0x99u8; 32]);
        assert!(decrypt_gen_kek_envelope(&ct, &parsed, store_id, 1, &wrong_commitment).is_err());

        // Wrong store_id or gen_id rejected
        assert!(decrypt_gen_kek_envelope(&ct, &parsed, StoreId::now_v7(), 1, &commitment).is_err());
        assert!(decrypt_gen_kek_envelope(&ct, &parsed, store_id, 2, &commitment).is_err());

        // LegacyReadOnly policy is strictly forbidden as writer
        assert!(
            encrypt_gen_kek_envelope(
                &env,
                std::slice::from_ref(&r1),
                RecipientPolicy::LegacyReadOnly
            )
            .is_err()
        );

        // Classical & mixed PQ+classical recipients rejected
        #[allow(deprecated)]
        let classical_id = age::x25519::Identity::generate();
        #[allow(deprecated)]
        let classical_rec = AgeRecipient::try_new(classical_id.to_public().to_string())?;
        assert!(
            encrypt_gen_kek_envelope(
                &env,
                &[r1.clone(), classical_rec.clone()],
                RecipientPolicy::PqRequired
            )
            .is_err()
        );
        assert!(
            encrypt_gen_kek_envelope(&env, &[classical_rec], RecipientPolicy::PqRequired).is_err()
        );

        // Classical identity rejected when allow_legacy_classical == false, accepted when true
        #[allow(deprecated)]
        let classical_secret = classical_id.to_string().expose_secret().to_string();
        assert!(ParsedIdentities::parse(&classical_secret, false).is_err());
        let legacy_parsed = ParsedIdentities::parse(&classical_secret, true)?;
        assert_eq!(legacy_parsed.classical_count(), 1);
        Ok(())
    }

    #[test]
    fn deterministic_lcb2_vector_record_and_footer() -> Result<()> {
        let store_id = StoreId::parse("01950a1b-0000-7000-8000-000000000001")?;
        let blob_id = BlobId::parse("01950a1b-0000-7000-8000-000000000002")?;
        let gen_id = 7u32;
        let gen_kek = [0x11u8; 32];
        let per_blob_dek = [0x22u8; 32];
        let rec_nonce = [0x33u8; 24];
        let footer_nonce = [0x44u8; 24];
        let plaintext = b"deterministic LCB2 vector payload";
        let pt_sha: [u8; 32] = Sha256::digest(plaintext).into();

        let stream_key = derive_lcb2_stream_key(&per_blob_dek, blob_id);
        // Re-deriving produces identical stream_key; different blob_id produces different stream_key
        assert_eq!(
            &*stream_key,
            &*derive_lcb2_stream_key(&per_blob_dek, blob_id)
        );
        assert_ne!(
            &*stream_key,
            &*derive_lcb2_stream_key(&per_blob_dek, BlobId::now_v7())
        );

        let aad = build_record_aad(store_id, gen_id, blob_id, 0, true);
        assert_eq!(aad.len(), 45);
        assert_eq!(&aad[0..4], b"LCB2");
        assert_eq!(&aad[20..24], &7u32.to_be_bytes());
        assert_eq!(aad[44], 1);

        let rec = encrypt_lcb2_record_with_nonce(&stream_key, &rec_nonce, &aad, plaintext)?;
        assert_eq!(rec.len(), 24 + plaintext.len() + 16);

        let footer = seal_lcb2_footer_with_nonce(
            &gen_kek,
            &footer_nonce,
            store_id,
            gen_id,
            blob_id,
            plaintext.len() as u64,
            &per_blob_dek,
            &pt_sha,
        )?;
        assert_eq!(footer.len(), 160);
        assert_eq!(&footer[0..4], b"LCB2");
        assert_eq!(&footer[4..6], &2u16.to_be_bytes());
        assert_eq!(footer[6], 20);
        assert_eq!(footer[7], 0);
        assert_eq!(&footer[156..160], b"2BCL");

        let mut blob = Vec::with_capacity(rec.len() + footer.len());
        blob.extend_from_slice(&rec);
        blob.extend_from_slice(&footer);

        // Encrypting with identical inputs is bit-for-bit deterministic
        let rec_repeat = encrypt_lcb2_record_with_nonce(&stream_key, &rec_nonce, &aad, plaintext)?;
        let footer_repeat = seal_lcb2_footer_with_nonce(
            &gen_kek,
            &footer_nonce,
            store_id,
            gen_id,
            blob_id,
            plaintext.len() as u64,
            &per_blob_dek,
            &pt_sha,
        )?;
        assert_eq!(rec, rec_repeat);
        assert_eq!(footer, footer_repeat);

        let runtime = make_runtime(store_id, gen_id, gen_kek)?;
        let (decrypted, auth_footer) = decrypt_lcb2_bytes(
            &blob,
            &runtime,
            blob_id,
            Some(plaintext.len() as u64),
            Some(&encode_hex_lower(&pt_sha)),
        )?;
        assert_eq!(decrypted, plaintext);
        assert_eq!(auth_footer.header.gen_id, gen_id);
        assert_eq!(auth_footer.plaintext_sha256, pt_sha);
        Ok(())
    }

    #[rstest]
    #[case::empty(0)]
    #[case::one_byte(1)]
    #[case::exact_1mib(1_048_576)]
    #[case::one_mib_plus_one(1_048_577)]
    #[case::two_point_five_mib(2_621_440)]
    fn lcb2_roundtrip_and_offline_recover_sizes(#[case] size: usize) -> Result<()> {
        let store_id = test_store_id();
        let blob_id = test_blob_id();
        let gen_id = 1u32;
        let gen_kek = [0xABu8; 32];
        let runtime = make_runtime(store_id, gen_id, gen_kek)?;

        let plaintext: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        let (ct, sha) = encrypt_lcb2_bytes(&plaintext, store_id, gen_id, &gen_kek, blob_id)?;
        let expected_ct_len =
            lcb2_ciphertext_len(size as u64).context("expected_ct_len must be Some")?;
        assert_eq!(ct.len() as u64, expected_ct_len);
        if size == 0 {
            assert_eq!(ct.len(), 200);
        }

        let sha_hex = encode_hex_lower(&sha);
        let (dec, footer) =
            decrypt_lcb2_bytes(&ct, &runtime, blob_id, Some(size as u64), Some(&sha_hex))?;
        assert_eq!(dec, plaintext);
        assert_eq!(footer.header.plaintext_len, size as u64);

        // Standalone offline recovery reader->writer
        let mut cursor = Cursor::new(ct);
        let mut recovered = Vec::new();
        let info =
            decrypt_lcb2_reader_to_writer(&mut cursor, &mut recovered, store_id, blob_id, |g| {
                if g == gen_id {
                    Ok(Zeroizing::new(gen_kek))
                } else {
                    bail!("unexpected gen {g}")
                }
            })?;
        assert_eq!(recovered, plaintext);
        assert_eq!(info.plaintext_len, size as u64);
        assert_eq!(info.plaintext_sha256_hex, sha_hex);
        Ok(())
    }

    #[test]
    fn lcb2_rejects_tampering_reorder_truncation_extension_and_cross_domain() -> Result<()> {
        let store_id = test_store_id();
        let blob_id = test_blob_id();
        let gen_id = 1u32;
        let gen_kek = [0x5Au8; 32];
        let runtime = make_runtime(store_id, gen_id, gen_kek)?;

        // 2.2 MiB => 3 records (0, 1, 2)
        let plaintext: Vec<u8> = (0..2_300_000usize).map(|i| (i % 251) as u8).collect();
        let (ct, _sha) = encrypt_lcb2_bytes(&plaintext, store_id, gen_id, &gen_kek, blob_id)?;

        // 1. Bit-flip in record 0 ciphertext
        let mut flipped_rec = ct.clone();
        flipped_rec[40] ^= 0x80;
        assert!(decrypt_lcb2_bytes(&flipped_rec, &runtime, blob_id, None, None).is_err());

        // 2. Bit-flip in footer
        let mut flipped_footer = ct.clone();
        let len = flipped_footer.len();
        flipped_footer[len - 10] ^= 0x01;
        assert!(decrypt_lcb2_bytes(&flipped_footer, &runtime, blob_id, None, None).is_err());

        // 3. Reorder record 0 and record 1 (identical length R = 1_048_616)
        let r = LCB2_FULL_RECORD_BYTES as usize;
        let mut reordered = ct.clone();
        let rec0 = reordered[0..r].to_vec();
        let rec1 = reordered[r..2 * r].to_vec();
        reordered[0..r].copy_from_slice(&rec1);
        reordered[r..2 * r].copy_from_slice(&rec0);
        assert!(decrypt_lcb2_bytes(&reordered, &runtime, blob_id, None, None).is_err());

        // 4. Truncation (drop 1 byte)
        assert!(decrypt_lcb2_bytes(&ct[..ct.len() - 1], &runtime, blob_id, None, None).is_err());

        // 5. Extension (append 1 byte)
        let mut extended = ct.clone();
        extended.push(0x00);
        assert!(decrypt_lcb2_bytes(&extended, &runtime, blob_id, None, None).is_err());

        // 6. Cross-blob swap
        assert!(decrypt_lcb2_bytes(&ct, &runtime, BlobId::now_v7(), None, None).is_err());

        // 7. Cross-store swap
        let other_store_rt = make_runtime(StoreId::now_v7(), gen_id, gen_kek)?;
        assert!(decrypt_lcb2_bytes(&ct, &other_store_rt, blob_id, None, None).is_err());

        // 8. Cross-gen (gen 1 revoked / only gen 2 loaded)
        let other_gen_rt = make_runtime(store_id, 2, gen_kek)?;
        assert!(decrypt_lcb2_bytes(&ct, &other_gen_rt, blob_id, None, None).is_err());

        // 9. Wrong expected checksum
        assert!(decrypt_lcb2_bytes(&ct, &runtime, blob_id, None, Some(&"0".repeat(64))).is_err());
        Ok(())
    }

    #[test]
    fn lcb2_range_plan_matches_rfc_boundary_table() -> Result<()> {
        // 10 MiB single byte: bytes=0-0 -> c 0..=0, ct 0..=1_048_615
        let p1 = plan_lcb2_range(10_485_760, 0, Some(0))?;
        assert_eq!(p1.total_ct_len, 10_486_320);
        assert_eq!((p1.c_first, p1.c_last), (0, 0));
        assert_eq!((p1.ct_start, p1.ct_end), (0, 1_048_615));
        assert_eq!((p1.skip_first, p1.take_last), (0, 1));
        assert!(!p1.is_full_span);

        // 10 MiB cross-chunk: bytes=1048575-1048576 -> c 0..=1, ct 0..=2_097_231
        let p2 = plan_lcb2_range(10_485_760, 1_048_575, Some(1_048_576))?;
        assert_eq!((p2.c_first, p2.c_last), (0, 1));
        assert_eq!((p2.ct_start, p2.ct_end), (0, 2_097_231));
        assert_eq!((p2.skip_first, p2.take_last), (1_048_575, 1));
        assert!(!p2.is_full_span);

        // 2_500_000 suffix 100 bytes: 2499900..=2499999 -> c 2..=2, ct 2097232..=2500119
        let p3 = plan_lcb2_range(2_500_000, 2_499_900, Some(2_499_999))?;
        assert_eq!(p3.total_ct_len, 2_500_280);
        assert_eq!((p3.c_first, p3.c_last), (2, 2));
        assert_eq!((p3.ct_start, p3.ct_end), (2_097_232, 2_500_119));
        assert!(!p3.is_full_span);

        // Exact 1 MiB full: c 0..=0, ct 0..=1_048_615, is_full_span = true
        let p4 = plan_lcb2_range(1_048_576, 0, None)?;
        assert_eq!(p4.total_ct_len, 1_048_776);
        assert_eq!((p4.c_first, p4.c_last), (0, 0));
        assert_eq!((p4.ct_start, p4.ct_end), (0, 1_048_615));
        assert!(p4.is_full_span);

        // 0-byte full: c 0..=0, ct 0..=39, is_full_span = true
        let p5 = plan_lcb2_range(0, 0, None)?;
        assert_eq!(p5.total_ct_len, 200);
        assert_eq!((p5.ct_start, p5.ct_end), (0, 39));
        assert!(p5.is_full_span);

        // Past EOF rejected
        assert!(plan_lcb2_range(2_500_000, 2_500_000, Some(2_500_099)).is_err());
        Ok(())
    }

    #[test]
    fn session_dek_wrap_unwrap_and_tamper_aad_rejection() -> Result<()> {
        let store_id = test_store_id();
        let blob_id = test_blob_id();
        let gen_id = 3u32;
        let gen_kek = [0x3Cu8; 32];
        let per_blob_dek = [0x9Du8; 32];
        let total_size_bytes = 33_554_433u64;

        let aad = build_session_dek_aad(store_id, gen_id, blob_id, total_size_bytes);
        assert_eq!(aad.len(), 58);
        assert_eq!(&aad[0..14], b"LCB2-UPLOAD-V2");
        assert_eq!(&aad[14..30], store_id.as_bytes());
        assert_eq!(&aad[30..34], &gen_id.to_be_bytes());
        assert_eq!(&aad[34..50], blob_id.as_bytes());
        assert_eq!(&aad[50..58], &total_size_bytes.to_be_bytes());

        let wrapped = wrap_session_dek(
            &gen_kek,
            store_id,
            gen_id,
            blob_id,
            total_size_bytes,
            &per_blob_dek,
        )?;
        assert_eq!(wrapped.len(), 72);

        let unwrapped = unwrap_session_dek(
            &gen_kek,
            store_id,
            gen_id,
            blob_id,
            total_size_bytes,
            &wrapped,
        )?;
        assert_eq!(&*unwrapped, &per_blob_dek);

        // Two random wraps use distinct nonces
        let wrapped2 = wrap_session_dek(
            &gen_kek,
            store_id,
            gen_id,
            blob_id,
            total_size_bytes,
            &per_blob_dek,
        )?;
        assert_ne!(wrapped[0..24], wrapped2[0..24]);

        // Tamper in nonce, ciphertext, and tag all rejected
        for idx in [0usize, 23, 24, 55, 56, 71] {
            let mut tampered = wrapped;
            tampered[idx] ^= 0x01;
            assert!(
                unwrap_session_dek(
                    &gen_kek,
                    store_id,
                    gen_id,
                    blob_id,
                    total_size_bytes,
                    &tampered
                )
                .is_err(),
                "tampered byte at index {idx} must fail"
            );
        }

        // Wrong gen_kek or any AAD component rejected
        let mut wrong_kek = gen_kek;
        wrong_kek[0] ^= 0xFF;
        assert!(
            unwrap_session_dek(
                &wrong_kek,
                store_id,
                gen_id,
                blob_id,
                total_size_bytes,
                &wrapped
            )
            .is_err()
        );
        assert!(
            unwrap_session_dek(
                &gen_kek,
                StoreId::now_v7(),
                gen_id,
                blob_id,
                total_size_bytes,
                &wrapped
            )
            .is_err()
        );
        assert!(
            unwrap_session_dek(
                &gen_kek,
                store_id,
                gen_id + 1,
                blob_id,
                total_size_bytes,
                &wrapped
            )
            .is_err()
        );
        assert!(
            unwrap_session_dek(
                &gen_kek,
                store_id,
                gen_id,
                BlobId::now_v7(),
                total_size_bytes,
                &wrapped
            )
            .is_err()
        );
        assert!(
            unwrap_session_dek(
                &gen_kek,
                store_id,
                gen_id,
                blob_id,
                total_size_bytes + 1,
                &wrapped
            )
            .is_err()
        );

        // Wrong lengths and gen_id = 0 rejected
        assert!(
            unwrap_session_dek(
                &gen_kek,
                store_id,
                gen_id,
                blob_id,
                total_size_bytes,
                &wrapped[..71]
            )
            .is_err()
        );
        assert!(
            unwrap_session_dek(&gen_kek, store_id, 0, blob_id, total_size_bytes, &wrapped).is_err()
        );
        assert!(
            wrap_session_dek(
                &gen_kek,
                store_id,
                0,
                blob_id,
                total_size_bytes,
                &per_blob_dek
            )
            .is_err()
        );
        Ok(())
    }

    #[rstest]
    #[case::zero(0)]
    #[case::block_55(55)]
    #[case::block_56(56)]
    #[case::block_63(63)]
    #[case::block_64(64)]
    #[case::one_mib_plus_55(1_048_576 + 55)]
    #[case::one_mib_plus_56(1_048_576 + 56)]
    #[case::one_mib_plus_63(1_048_576 + 63)]
    #[case::sixteen_mib(16 * 1_048_576)]
    #[case::sixteen_mib_plus_1(16 * 1_048_576 + 1)]
    #[case::thirty_two_mib(32 * 1_048_576)]
    fn sha256_checkpoint_matches_oneshot_across_boundaries(#[case] split_at: usize) -> Result<()> {
        let suffix_len = 137usize;
        let total_len = split_at + suffix_len;

        // Stream deterministically without allocating excessive extra copies
        let mut oneshot = Sha256::new();
        let mut first_part = Sha256::new();
        let mut buf = [0u8; 4096];
        let mut offset = 0usize;

        while offset < total_len {
            let chunk_len = (total_len - offset).min(buf.len());
            for (i, b) in buf[..chunk_len].iter_mut().enumerate() {
                let pos = offset + i;
                *b = ((pos.wrapping_mul(131) ^ (pos >> 7) ^ 0x5A) & 0xFF) as u8;
            }
            oneshot.update(&buf[..chunk_len]);

            if offset < split_at {
                let first_take = (split_at - offset).min(chunk_len);
                first_part.update(&buf[..first_take]);
            }
            offset += chunk_len;
        }

        let checkpoint = serialize_sha256_checkpoint(&first_part);
        assert_eq!(checkpoint.len(), 106);
        assert_eq!(&checkpoint[0..2], &1u16.to_be_bytes());

        let mut resumed = deserialize_sha256_checkpoint(&checkpoint)?;
        // Feed the remaining suffix bytes [split_at..total_len]
        let mut tail = vec![0u8; suffix_len];
        for (i, b) in tail.iter_mut().enumerate() {
            let pos = split_at + i;
            *b = ((pos.wrapping_mul(131) ^ (pos >> 7) ^ 0x5A) & 0xFF) as u8;
        }
        resumed.update(&tail);

        let expected: [u8; 32] = oneshot.finalize().into();
        let actual: [u8; 32] = resumed.finalize().into();
        assert_eq!(actual, expected);

        // Also verify finalizing directly at the boundary (0 suffix bytes) matches
        let exact_oneshot: [u8; 32] = first_part.finalize().into();
        let exact_resumed: [u8; 32] = deserialize_sha256_checkpoint(&checkpoint)?
            .finalize()
            .into();
        assert_eq!(exact_resumed, exact_oneshot);
        Ok(())
    }

    #[test]
    fn sha256_checkpoint_rejects_invalid_length_version_and_corrupt_state() {
        let hasher = Sha256::new();
        let valid = serialize_sha256_checkpoint(&hasher);

        // Wrong lengths
        assert!(deserialize_sha256_checkpoint(&[]).is_err());
        assert!(deserialize_sha256_checkpoint(&valid[..105]).is_err());
        let mut too_long = valid.to_vec();
        too_long.push(0);
        assert!(deserialize_sha256_checkpoint(&too_long).is_err());

        // Wrong versions
        let mut v0 = valid;
        v0[0..2].copy_from_slice(&0u16.to_be_bytes());
        assert!(deserialize_sha256_checkpoint(&v0).is_err());

        let mut v2 = valid;
        v2[0..2].copy_from_slice(&2u16.to_be_bytes());
        assert!(deserialize_sha256_checkpoint(&v2).is_err());

        // Corrupt buffer position byte (last byte of 104-byte state >= 64)
        let mut corrupt = valid;
        corrupt[105] = 0xFF;
        assert!(deserialize_sha256_checkpoint(&corrupt).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn read_secret_file_enforces_owner_only_mode_and_size_cap() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = crate::test_helpers::TestTempDir::new("crypto-read-secret")?;
        let key_path = dir.join("identities.key");
        let pq_id = age::pq::Identity::generate();
        let raw_key = pq_id.to_string().expose_secret().to_string();
        fs::write(&key_path, &raw_key)?;

        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644))?;
        assert!(ParsedIdentities::read_secret_file(&key_path).is_err());

        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;
        let secret = ParsedIdentities::read_secret_file(&key_path)?;
        assert_eq!(secret.expose_secret(), raw_key);
        let parsed = ParsedIdentities::from_file(&key_path, false)?;
        assert_eq!(parsed.pq_count(), 1);

        let oversized = dir.join("oversized.key");
        fs::write(&oversized, vec![b'a'; MAX_IDENTITIES_BYTES + 1])?;
        fs::set_permissions(&oversized, fs::Permissions::from_mode(0o600))?;
        assert!(ParsedIdentities::read_secret_file(&oversized).is_err());
        Ok(())
    }
}
