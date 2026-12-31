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
const GEN_KEK_ENVELOPE_VERSION: u32 = 3;

/// Canonical algorithm tag stored in generation KEK envelopes.
const GEN_KEK_ENVELOPE_ALGORITHM: &str = "lcb2-xchacha20poly1305-v1";

/// Domain tag for the SHA-256 generation KEK commitment.
const GEN_KEK_COMMITMENT_DOMAIN: &[u8] = b"myctx-gen-kek-v1";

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
    fn decode_kek(&self) -> Result<GenerationKey, KeyFileError> {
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
    fn active_gen_kek(&self) -> (u32, Arc<GenerationKey>) {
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

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use anyhow::Result;
    use myctx_age_keys::ClassicalKeys;
    use myctx_test_basics::{test_classical_age_recipient, test_encode_bech32};
    use secrecy::ExposeSecret as _;

    use super::*;
    use crate::crypto::lcb2::tests::{fixed_generation_key, generation_key, test_store_id};

    #[test]
    fn commitment_matches_domain_separated_preimage() -> Result<()> {
        let store_id = test_store_id()?;
        let gen_id = 1u32;
        let gen_kek = [0x42u8; 32];

        let mut manual_preimage = Vec::new();
        manual_preimage.extend_from_slice(b"myctx-gen-kek-v1");
        manual_preimage.extend_from_slice(store_id.as_bytes());
        manual_preimage.extend_from_slice(&gen_id.to_be_bytes());
        manual_preimage.extend_from_slice(&gen_kek);
        assert_eq!(manual_preimage.len(), 68);

        let expected_hex = hex::encode(Sha256::digest(&manual_preimage));
        let commitment = compute_gen_kek_commitment(store_id, gen_id, &generation_key(gen_kek)?)?;
        assert_eq!(commitment.as_hex(), expected_hex);
        assert_eq!(
            compute_gen_kek_commitment(store_id, 7, &fixed_generation_key()?)?.as_hex(),
            "abeee73af2e9a29be16b897758443d5409e664424bd9eed8b46280c7da5cca93"
        );
        assert!(verify_gen_kek_commitment(
            store_id,
            gen_id,
            &generation_key(gen_kek)?,
            &commitment
        )?);

        // Flipping 1 bit in KEK or changing gen_id fails verification
        let mut bad_kek = gen_kek;
        bad_kek[31] ^= 0x01;
        assert!(!verify_gen_kek_commitment(
            store_id,
            gen_id,
            &generation_key(bad_kek)?,
            &commitment
        )?);
        assert!(!verify_gen_kek_commitment(
            store_id,
            gen_id + 1,
            &generation_key(gen_kek)?,
            &commitment
        )?);
        Ok(())
    }

    /// Nothing checks the length when a key file is written, and a longer one cannot be read.
    #[test]
    fn a_key_file_for_all_allowed_recipients_can_be_read() -> Result<()> {
        let recipients = (0..MAX_STORE_RECIPIENTS)
            .map(|_| AgeRecipient::try_new(age::pq::Identity::generate().to_public().to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        let (envelope, _key, _commitment) = GenKekEnvelope::generate(test_store_id()?, u32::MAX)?;
        let file = encrypt_gen_kek_envelope(&envelope, &recipients, RecipientPolicy::PqRequired)?;
        assert!(file.len() <= MAX_GEN_ENVELOPE_BYTES, "{}", file.len());
        Ok(())
    }

    #[test]
    fn pq_gen_kek_envelope_roundtrip_and_policy_enforcement() -> Result<()> {
        let id1 = age::pq::Identity::generate();
        let id2 = age::pq::Identity::generate();
        let r1 = AgeRecipient::try_new(id1.to_public().to_string())?;
        let r2 = AgeRecipient::try_new(id2.to_public().to_string())?;

        let store_id = test_store_id()?;
        let (env, kek, commitment) = GenKekEnvelope::generate(store_id, 1)?;
        let ct = encrypt_gen_kek_envelope(&env, &[r1.clone(), r2], RecipientPolicy::PqRequired)?;
        // Two PQ stanzas + GREASE + payload fits comfortably in 3-5 KiB
        assert!(ct.len() > 2500 && ct.len() < 8192);

        // Decrypt with id2 only (with comments & duplicate lines)
        let id_text = format!(
            "# comment line\n\n{}\n{}\n",
            id2.to_string().expose_secret(),
            id2.to_string().expose_secret()
        );
        let parsed = AgeIdentities::parse(&id_text.as_str().into(), ClassicalKeys::Refused)?;
        assert_eq!(parsed.count(), 1);

        let recovered = decrypt_gen_kek_envelope(&ct, &parsed, store_id, 1, &commitment)?;
        assert_eq!(recovered.as_ref(), kek.as_ref());

        // Wrong commitment rejected
        let wrong_commitment = compute_gen_kek_commitment(store_id, 1, &GenerationKey::generate())?;
        let open = |store_id, gen_id, commitment| {
            decrypt_gen_kek_envelope(&ct, &parsed, store_id, gen_id, commitment)
        };
        assert!(matches!(
            open(store_id, 1, &wrong_commitment),
            Err(KeyFileError::OtherKey { .. })
        ));

        // Wrong store_id or gen_id rejected
        assert!(matches!(
            open(StoreId::now_v7(), 1, &commitment),
            Err(KeyFileError::OtherStore { .. })
        ));
        assert!(matches!(
            open(store_id, 2, &commitment),
            Err(KeyFileError::OtherGeneration {
                expected: 2,
                found: 1
            })
        ));

        // LegacyReadOnly policy is strictly forbidden as writer
        let seal = |recipients: &[AgeRecipient], policy| {
            encrypt_gen_kek_envelope(&env, recipients, policy)
        };
        assert!(matches!(
            seal(std::slice::from_ref(&r1), RecipientPolicy::LegacyReadOnly),
            Err(KeyFileError::ReadOnlyStore)
        ));

        // Classical & mixed PQ+classical recipients rejected
        let classical_rec = AgeRecipient::try_new(test_classical_age_recipient(9)?)?;
        [vec![r1, classical_rec.clone()], vec![classical_rec]]
            .iter()
            .for_each(|recipients| {
                assert!(matches!(
                    seal(recipients, RecipientPolicy::PqRequired),
                    Err(KeyFileError::Recipient(_))
                ));
            });

        let classical_secret =
            test_encode_bech32("age-secret-key-", &[0x42; 32])?.to_ascii_uppercase();
        assert!(
            AgeIdentities::parse(&classical_secret.as_str().into(), ClassicalKeys::Refused)
                .is_err()
        );
        let legacy_parsed =
            AgeIdentities::parse(&classical_secret.as_str().into(), ClassicalKeys::Allowed)?;
        assert_eq!(legacy_parsed.count(), 1);
        Ok(())
    }

    /// Its key has each kind of character that Base64 has.
    #[test]
    fn the_envelope_of_a_generation_key_keeps_its_text() -> Result<()> {
        let text = r#"{"version":3,"store_id":"01950a1b-0000-7000-8000-000000000001","gen_id":7,"algorithm":"lcb2-xchacha20poly1305-v1","created_at":"2026-12-10T09:00:00.123456789Z","kek_b64":"AxQlNkdYaXqLnK2+z+DxAhMkNUZXaHmKm6y9zt/wARI="}"#;
        let gen_kek = fixed_generation_key()?;
        let mut written = GenKekEnvelope::new(test_store_id()?, 7, &gen_kek)?;
        written.created_at = "2026-12-10T09:00:00.123456789Z".parse()?;
        assert_eq!(serde_json::to_string(&written)?, text);
        let read: GenKekEnvelope = serde_json::from_str(text)?;
        assert_eq!(read.decode_kek()?.as_ref(), gen_kek.as_ref());
        assert_eq!(format!("{gen_kek:?}"), "GenerationKey([REDACTED])");
        let shown = format!("{read:?}");
        assert!(
            shown.contains("kek_b64: GenerationKeyText([REDACTED])"),
            "{shown}"
        );
        assert_eq!(serde_json::to_string(&read)?, text);
        Ok(())
    }

    /// The libraries for JSON and Base64 repeat their input in an error.
    #[test]
    fn an_error_about_a_damaged_key_does_not_show_it() -> Result<()> {
        let identity = age::pq::Identity::generate();
        let identities = AgeIdentities::parse(
            &identity.to_string().expose_secret().into(),
            ClassicalKeys::Refused,
        )?;
        let store_id = test_store_id()?;
        let key = "AxQlNkdYaXqLnK2+z+DxAhMkNUZXaHmKm6y9zt/wARI=";
        let algorithm = "lcb2-xchacha20poly1305-v1";
        let contents = |version: &str, algorithm: &str, key: &str| {
            format!(
                r#"{{"version":{version},"store_id":"{store_id}","gen_id":1,"algorithm":"{algorithm}","created_at":"2026-12-10T09:00:00Z","kek_b64":"{key}"}}"#
            )
        };
        let open = |contents: String| -> Result<_> {
            let file = age::encrypt(&identity.to_public(), contents.as_bytes())?;
            Ok(decrypt_gen_kek_envelope_bootstrap(&file, &identities, None))
        };
        assert!(open(contents("3", algorithm, key))?.is_ok());
        let in_wrong_place = open(contents(&format!("\"{key}\""), algorithm, key))?;
        assert!(matches!(in_wrong_place, Err(KeyFileError::Json)));
        let as_algorithm = open(contents("3", key, key))?;
        assert!(matches!(as_algorithm, Err(KeyFileError::Algorithm)));
        let not_base64 = open(contents("3", algorithm, &key.replace('+', "!")))?;
        assert!(matches!(not_base64, Err(KeyFileError::Key)));
        let too_short = open(contents("3", algorithm, &key[4..]))?;
        assert!(matches!(too_short, Err(KeyFileError::KeyLength(_))));
        [in_wrong_place, as_algorithm, not_base64, too_short]
            .into_iter()
            .filter_map(Result::err)
            .for_each(|err| {
                // The causes from JSON and Base64 can show single characters of the key.
                assert!(err.source().is_none(), "{err:?}");
                let shown = format!("{err:?}") + &format!("{:#}", anyhow::Error::from(err));
                assert!(!shown.contains(&key[4..12]), "{shown}");
            });
        Ok(())
    }
}
