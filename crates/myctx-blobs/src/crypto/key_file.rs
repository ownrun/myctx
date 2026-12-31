use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::sync::Arc;

use age::{DecryptError, Decryptor, EncryptError, Encryptor};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use jiff::Timestamp;
use myctx_age_keys::{AgeIdentities, AgeRecipient, AgeRecipientError};
use myctx_secret::{KeyLengthError, SecretKey, SecretText};
use myctx_types::blob::{BlobError, MAX_STORE_RECIPIENTS};
use myctx_types::{GenerationCommitment, GenerationCommitmentError, StoreId, StoreName};
use nutype::nutype;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::options::RecipientPolicy;

/// Current JSON generation KEK envelope schema version.
pub const GEN_KEK_ENVELOPE_VERSION: u32 = 3;

/// Canonical algorithm tag stored in generation KEK envelopes.
pub const GEN_KEK_ENVELOPE_ALGORITHM: &str = "lcb2-xchacha20poly1305-v1";

/// Domain tag for the SHA-256 generation KEK commitment.
pub const GEN_KEK_COMMITMENT_DOMAIN: &[u8] = b"myctx-gen-kek-v1";

/// Hard upper bound (`64 KiB`) on `<prefix>/keys/gen-<N>.age` ciphertexts.
pub const MAX_GEN_ENVELOPE_BYTES: usize = 64 * 1024;

/// Why a file with a [`GenerationKey`] cannot be written, opened or used.
#[derive(Debug, thiserror::Error)]
pub enum KeyFileError {
    #[error("generation id must be >= 1")]
    ZeroGeneration,
    #[error(
        "stores with recipient_policy = \"legacy-read-only\" are strictly forbidden from encrypting or writing generation KEK envelopes"
    )]
    ReadOnlyStore,
    #[error("generation KEK encryption requires 1..={max} PQ recipients (got {0})", max = MAX_STORE_RECIPIENTS)]
    RecipientCount(usize),
    #[error(transparent)]
    Recipient(#[from] AgeRecipientError),
    #[error("failed to serialize generation KEK envelope")]
    Serialize(#[source] serde_json::Error),
    #[error("failed to initialize age PQ encryptor")]
    Seal(#[source] EncryptError),
    #[error("failed to write generation KEK envelope")]
    Write(#[source] io::Error),
    #[error("generation KEK envelope is empty")]
    Empty,
    #[error("generation KEK envelope exceeds maximum size of {max} bytes (got {0})", max = MAX_GEN_ENVELOPE_BYTES)]
    TooLong(usize),
    #[error("invalid age ciphertext header")]
    Header(#[source] DecryptError),
    #[error("failed to decrypt generation KEK envelope")]
    CannotOpen(#[source] DecryptError),
    #[error("failed reading decrypted generation KEK envelope")]
    Read(#[source] io::Error),
    /// Has no cause, because that error can repeat a part of the key. The same goes for [`Self::Key`].
    #[error("failed to parse decrypted generation KEK JSON")]
    Json,
    #[error("invalid generation KEK in envelope")]
    Key,
    #[error(transparent)]
    KeyLength(#[from] KeyLengthError),
    #[error("unsupported generation KEK envelope version {0} (expected {expected})", expected = GEN_KEK_ENVELOPE_VERSION)]
    Version(u32),
    /// Does not say what was found, because in a damaged file that can be the key.
    #[error("unsupported generation KEK envelope algorithm (expected {expected:?})", expected = GEN_KEK_ENVELOPE_ALGORITHM)]
    Algorithm,
    #[error("generation KEK envelope gen_id mismatch: expected {expected}, got {found}")]
    OtherGeneration { expected: u32, found: u32 },
    #[error("generation KEK envelope store_id mismatch: expected {expected}, got {found}")]
    OtherStore { expected: StoreId, found: StoreId },
    #[error(
        "generation KEK commitment mismatch for store {store_id} gen {gen_id}: refusing unauthenticated key material"
    )]
    OtherKey { store_id: StoreId, gen_id: u32 },
    #[error(transparent)]
    Commitment(#[from] GenerationCommitmentError),
    #[error("active_gen {0} is missing from verified generation KEK map")]
    NoActiveKey(u32),
}

/// Encrypts the key of each file that a store saves. Whoever has it can open all of them.
#[nutype(constructor(visibility = pub(crate)), derive(Debug, AsRef))]
pub struct GenerationKey(SecretKey<32>);

impl GenerationKey {
    pub fn generate() -> Self {
        Self::new(SecretKey::generate())
    }
}

/// A [`GenerationKey`] in base64, as the envelope has it.
#[nutype(derive(Debug, AsRef, Deserialize))]
struct GenerationKeyText(SecretText);

/// Plaintext JSON envelope encrypted inside `<prefix>/keys/gen-<N>.age`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenKekEnvelope {
    pub version: u32,
    pub store_id: StoreId,
    pub gen_id: u32,
    pub algorithm: String,
    pub created_at: Timestamp,
    #[serde(serialize_with = "myctx_secret::expose_in_json")]
    kek_b64: GenerationKeyText,
}

impl GenKekEnvelope {
    /// Construct a new generation KEK envelope from an explicit 32-byte KEK.
    pub fn new(
        store_id: StoreId,
        gen_id: u32,
        gen_kek: &GenerationKey,
    ) -> Result<Self, KeyFileError> {
        if gen_id == 0 {
            return Err(KeyFileError::ZeroGeneration);
        }
        Ok(Self {
            version: GEN_KEK_ENVELOPE_VERSION,
            store_id,
            gen_id,
            algorithm: GEN_KEK_ENVELOPE_ALGORITHM.to_string(),
            created_at: Timestamp::now(),
            kek_b64: GenerationKeyText::new(
                gen_kek
                    .as_ref()
                    .expose_to(|key| BASE64_STANDARD.encode(key).into()),
            ),
        })
    }

    /// Generate a fresh 32-byte OS CSPRNG generation KEK, its envelope, and its SHA-256 commitment.
    pub fn generate(
        store_id: StoreId,
        gen_id: u32,
    ) -> Result<(Self, GenerationKey, GenerationCommitment), KeyFileError> {
        let kek = GenerationKey::generate();
        let env = Self::new(store_id, gen_id, &kek)?;
        let commitment = compute_gen_kek_commitment(store_id, gen_id, &kek)?;
        Ok((env, kek, commitment))
    }

    /// Validate metadata fields and decode the 32-byte generation KEK.
    pub fn decode_kek(&self) -> Result<GenerationKey, KeyFileError> {
        if self.version != GEN_KEK_ENVELOPE_VERSION {
            return Err(KeyFileError::Version(self.version));
        }
        if self.gen_id == 0 {
            return Err(KeyFileError::ZeroGeneration);
        }
        if self.algorithm != GEN_KEK_ENVELOPE_ALGORITHM {
            return Err(KeyFileError::Algorithm);
        }
        self.kek_b64.as_ref().expose_to(|text| {
            let kek = BASE64_STANDARD
                .decode(text.trim())
                .map_err(|_may_repeat_the_key| KeyFileError::Key)?
                .try_into()?;
            Ok(GenerationKey::new(kek))
        })
    }
}

/// Compute the SHA-256 commitment for a generation KEK:
/// `SHA-256("myctx-gen-kek-v1" || store_id[16] || gen_id_be32 || gen_kek[32])`.
pub fn compute_gen_kek_commitment(
    store_id: StoreId,
    gen_id: u32,
    gen_kek: &GenerationKey,
) -> Result<GenerationCommitment, GenerationCommitmentError> {
    let digest = gen_kek.as_ref().expose_to(|key| {
        Sha256::new()
            .chain_update(GEN_KEK_COMMITMENT_DOMAIN)
            .chain_update(store_id.as_bytes())
            .chain_update(gen_id.to_be_bytes())
            .chain_update(key)
            .finalize()
            .into()
    });
    GenerationCommitment::try_from_bytes(digest)
}

/// Constant-time check that `(store_id, gen_id, gen_kek)` matches `expected`.
pub fn verify_gen_kek_commitment(
    store_id: StoreId,
    gen_id: u32,
    gen_kek: &GenerationKey,
    expected: &GenerationCommitment,
) -> Result<bool, GenerationCommitmentError> {
    let actual = compute_gen_kek_commitment(store_id, gen_id, gen_kek)?;
    let actual_bytes = actual.try_as_bytes()?;
    let expected_bytes = expected.try_as_bytes()?;
    Ok(bool::from(actual_bytes.ct_eq(&expected_bytes)))
}

/// Encrypt a `GenKekEnvelope` to 1..=16 hybrid post-quantum `age 0.13` recipients.
///
/// Strictly forbids `RecipientPolicy::LegacyReadOnly` as a writer and rejects classical or mixed
/// classical+PQ recipient sets.
pub fn encrypt_gen_kek_envelope(
    envelope: &GenKekEnvelope,
    recipients: &[AgeRecipient],
    policy: RecipientPolicy,
) -> Result<Vec<u8>, KeyFileError> {
    if policy == RecipientPolicy::LegacyReadOnly {
        return Err(KeyFileError::ReadOnlyStore);
    }
    if recipients.is_empty() || recipients.len() > MAX_STORE_RECIPIENTS {
        return Err(KeyFileError::RecipientCount(recipients.len()));
    }

    // Validate envelope fields before encryption
    let _kek = envelope.decode_kek()?;

    let pq_recipients = recipients
        .iter()
        .map(AgeRecipient::to_age)
        .collect::<Result<Vec<_>, _>>()?;

    let plaintext = Zeroizing::new(serde_json::to_vec(envelope).map_err(KeyFileError::Serialize)?);
    let encryptor =
        Encryptor::with_recipients(pq_recipients.iter().map(|r| r as &dyn age::Recipient))
            .map_err(KeyFileError::Seal)?;

    let mut ciphertext = Vec::with_capacity(pq_recipients.len() * 1700 + 512);
    let mut writer = encryptor
        .wrap_output(&mut ciphertext)
        .map_err(KeyFileError::Write)?;
    writer.write_all(&plaintext).map_err(KeyFileError::Write)?;
    writer.finish().map_err(KeyFileError::Write)?;
    Ok(ciphertext)
}

/// Bootstrap-only decryption of a `keys/gen-<N>.age` envelope without a pre-pinned `store_id` or
/// commitment.
///
/// Strictly intended for `keys init --recover-existing` and `keys inspect` when reconstructing the
/// initial trust-on-first-use TOML snippet after an interrupted `keys init` or lost terminal
/// output. Runtime openers MUST use [`decrypt_gen_kek_envelope`] with pinned `store_id` and
/// SHA-256 commitment.
pub fn decrypt_gen_kek_envelope_bootstrap(
    ciphertext: &[u8],
    identities: &AgeIdentities,
    expected_gen_id: Option<u32>,
) -> Result<(GenKekEnvelope, GenerationKey, GenerationCommitment), KeyFileError> {
    if ciphertext.is_empty() {
        return Err(KeyFileError::Empty);
    }
    if ciphertext.len() > MAX_GEN_ENVELOPE_BYTES {
        return Err(KeyFileError::TooLong(ciphertext.len()));
    }

    let decryptor = Decryptor::new(ciphertext).map_err(KeyFileError::Header)?;
    let mut reader = decryptor
        .decrypt(identities.iter())
        .map_err(KeyFileError::CannotOpen)?;

    let mut plaintext = Zeroizing::new(Vec::new());
    // Needs no limit: the contents are always shorter than `ciphertext`.
    reader
        .read_to_end(&mut plaintext)
        .map_err(KeyFileError::Read)?;

    let envelope: GenKekEnvelope =
        serde_json::from_slice(&plaintext).map_err(|_may_repeat_the_key| KeyFileError::Json)?;
    if let Some(expected) = expected_gen_id
        && envelope.gen_id != expected
    {
        return Err(KeyFileError::OtherGeneration {
            expected,
            found: envelope.gen_id,
        });
    }

    let gen_kek = envelope.decode_kek()?;
    let commitment = compute_gen_kek_commitment(envelope.store_id, envelope.gen_id, &gen_kek)?;
    Ok((envelope, gen_kek, commitment))
}

/// Decrypt a `<prefix>/keys/gen-<N>.age` envelope without a pre-pinned commitment (for offline
/// disaster recovery CLI `recover-blob` when only `--gen-file` and `--store-id` are provided).
pub fn decrypt_gen_kek_envelope_unpinned(
    ciphertext: &[u8],
    identities: &AgeIdentities,
    expected_store_id: StoreId,
    expected_gen_id: Option<u32>,
) -> Result<(GenKekEnvelope, GenerationKey, GenerationCommitment), KeyFileError> {
    let (envelope, gen_kek, commitment) =
        decrypt_gen_kek_envelope_bootstrap(ciphertext, identities, expected_gen_id)?;
    if envelope.store_id != expected_store_id {
        return Err(KeyFileError::OtherStore {
            expected: expected_store_id,
            found: envelope.store_id,
        });
    }
    Ok((envelope, gen_kek, commitment))
}

/// Decrypt a `<prefix>/keys/gen-<N>.age` envelope, validate `(version, algorithm, store_id, gen_id)`,
/// and verify its SHA-256 KEK commitment in constant time against `expected_commitment`.
pub fn decrypt_gen_kek_envelope(
    ciphertext: &[u8],
    identities: &AgeIdentities,
    expected_store_id: StoreId,
    expected_gen_id: u32,
    expected_commitment: &GenerationCommitment,
) -> Result<GenerationKey, KeyFileError> {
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
        return Err(KeyFileError::OtherKey {
            store_id: expected_store_id,
            gen_id: expected_gen_id,
        });
    }
    Ok(gen_kek)
}

/// Immutable per-store cryptographic runtime populated eagerly at boot.
///
/// Holds only commitment-verified generation KEKs; all private `age` identities are dropped and
/// zeroized immediately after constructing `StoreKeyRuntime`.
#[derive(Debug)]
pub struct StoreKeyRuntime {
    store_id: StoreId,
    active: (u32, Arc<GenerationKey>),
    gen_keks: HashMap<u32, Arc<GenerationKey>>,
}

impl StoreKeyRuntime {
    /// Build an immutable `StoreKeyRuntime` from eagerly validated generation KEKs.
    pub fn new(
        store_id: StoreId,
        active_gen: u32,
        gen_keks: HashMap<u32, Arc<GenerationKey>>,
    ) -> Result<Self, KeyFileError> {
        if active_gen == 0 || gen_keks.contains_key(&0) {
            return Err(KeyFileError::ZeroGeneration);
        }
        let active_key = gen_keks
            .get(&active_gen)
            .ok_or(KeyFileError::NoActiveKey(active_gen))?;
        Ok(Self {
            store_id,
            active: (active_gen, Arc::clone(active_key)),
            gen_keks,
        })
    }

    pub fn store_id(&self) -> StoreId {
        self.store_id
    }

    /// Return `(active_gen, gen_kek)` for sealing new blobs.
    pub fn active_gen_kek(&self) -> (u32, Arc<GenerationKey>) {
        self.active.clone()
    }

    /// Look up the verified KEK for `gen_id`, returning `None` if `gen_id` is not in the allowlist.
    pub fn gen_kek(&self, gen_id: u32) -> Option<&Arc<GenerationKey>> {
        self.gen_keks.get(&gen_id)
    }

    /// The key for a new file: that of `gen_id`, or the active one. Refused in a read-only store.
    pub fn key_for_writing(
        &self,
        store_name: &StoreName,
        policy: RecipientPolicy,
        gen_id: Option<u32>,
    ) -> Result<(u32, Arc<GenerationKey>), BlobError> {
        if policy == RecipientPolicy::LegacyReadOnly {
            return Err(BlobError::Forbidden(format!(
                "Encrypted store {store_name:?} is legacy-read-only and cannot accept writes."
            )));
        }
        let Some(gen_id) = gen_id else {
            return Ok(self.active_gen_kek());
        };
        let gen_kek = self.gen_kek(gen_id).ok_or_else(|| {
            BlobError::BadRequest(format!(
                "Generation {gen_id} is not loaded in encrypted store {store_name:?}."
            ))
        })?;
        Ok((gen_id, Arc::clone(gen_kek)))
    }
}
