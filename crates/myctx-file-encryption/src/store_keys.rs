//! The keys of a store, and the files in which they are saved.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::sync::Arc;

use age::{DecryptError, Decryptor, EncryptError, Encryptor};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use jiff::Timestamp;
use myctx_age_keys::{AgeIdentities, AgeRecipient, AgeRecipientError};
use myctx_secret::{KeyLengthError, SecretKey, SecretText};
use myctx_types::blob::BlobError;
use myctx_types::{
    GenerationCommitment, GenerationCommitmentError, GenerationId, StoreId, StoreName,
};
use nutype::nutype;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Current JSON key file schema version.
const KEY_FILE_VERSION: u32 = 3;

/// Canonical algorithm tag stored in key files.
const KEY_FILE_ALGORITHM: &str = "lcb2-xchacha20poly1305-v1";

/// Domain tag for the SHA-256 generation key commitment.
const COMMITMENT_DOMAIN: &[u8] = b"myctx-gen-kek-v1";

/// Hard upper bound (`64 KiB`) on `<prefix>/keys/gen-<N>.age` ciphertexts.
pub const MAX_KEY_FILE_BYTES: usize = 64 * 1024;

/// Maximum number of `age` public recipients of one encrypted store.
pub const MAX_STORE_RECIPIENTS: usize = 16;

/// Which keys may open an encrypted store, and whether it takes new files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecipientPolicy {
    /// Only hybrid post-quantum `age` keys.
    PqRequired,
    /// Classical `age` keys can still open old files. Nothing new is written.
    LegacyReadOnly,
}

/// Why a key file cannot be written, opened or used.
#[derive(Debug, thiserror::Error)]
pub enum KeyFileError {
    #[error(
        "stores with recipient_policy = \"legacy-read-only\" are strictly forbidden from writing key files"
    )]
    ReadOnlyStore,
    #[error("a key file requires 1..={max} PQ recipients (got {0})", max = MAX_STORE_RECIPIENTS)]
    RecipientCount(usize),
    #[error(transparent)]
    Recipient(#[from] AgeRecipientError),
    #[error("failed to serialize the key file")]
    Serialize(#[source] serde_json::Error),
    #[error("failed to initialize age PQ encryptor")]
    Seal(#[source] EncryptError),
    #[error("failed to write the key file")]
    Write(#[source] io::Error),
    #[error("key file is empty")]
    Empty,
    #[error("key file exceeds maximum size of {max} bytes (got {0})", max = MAX_KEY_FILE_BYTES)]
    TooLong(usize),
    #[error("invalid age ciphertext header")]
    Header(#[source] DecryptError),
    #[error("failed to decrypt key file")]
    CannotOpen(#[source] DecryptError),
    #[error("failed reading decrypted key file")]
    Read(#[source] io::Error),
    /// Has no cause, because that error can repeat a part of the key. The same goes for [`Self::Key`].
    #[error("failed to parse the JSON in the key file")]
    Json,
    #[error("invalid generation key in the key file")]
    Key,
    #[error(transparent)]
    KeyLength(#[from] KeyLengthError),
    #[error("unsupported key file version {0} (expected {expected})", expected = KEY_FILE_VERSION)]
    Version(u32),
    /// Does not say what was found, because in a damaged file that can be the key.
    #[error("unsupported key file algorithm (expected {expected:?})", expected = KEY_FILE_ALGORITHM)]
    Algorithm,
    #[error("key file gen_id mismatch: expected {expected}, got {found}")]
    OtherGeneration {
        expected: GenerationId,
        found: GenerationId,
    },
    #[error("key file store_id mismatch: expected {expected}, got {found}")]
    OtherStore { expected: StoreId, found: StoreId },
    #[error(
        "commitment mismatch for store {store_id} gen {gen_id}: refusing unauthenticated key material"
    )]
    OtherKey {
        store_id: StoreId,
        gen_id: GenerationId,
    },
    #[error(transparent)]
    Commitment(#[from] GenerationCommitmentError),
    #[error("active_gen {0} is not among the checked keys of the store")]
    NoActiveKey(GenerationId),
}

/// Encrypts the key of each file that a store saves. Whoever has it can open all of them.
#[nutype(constructor(visibility = pub(crate)), derive(Debug, AsRef))]
pub(crate) struct GenerationKey(SecretKey<32>);

impl GenerationKey {
    pub(crate) fn generate() -> Self {
        Self::new(SecretKey::generate())
    }

    /// The value in the settings by which this key is recognized:
    /// `SHA-256("myctx-gen-kek-v1" || store_id[16] || gen_id_be32 || key[32])`.
    fn commitment(
        &self,
        store_id: StoreId,
        gen_id: GenerationId,
    ) -> Result<GenerationCommitment, GenerationCommitmentError> {
        let digest = self.as_ref().expose_to(|key| {
            Sha256::new()
                .chain_update(COMMITMENT_DOMAIN)
                .chain_update(store_id.as_bytes())
                .chain_update(gen_id.get().to_be_bytes())
                .chain_update(key)
                .finalize()
                .into()
        });
        GenerationCommitment::try_from_bytes(digest)
    }

    /// Whether this is the key with the commitment `expected`. Compares in constant time.
    fn has_commitment(
        &self,
        store_id: StoreId,
        gen_id: GenerationId,
        expected: &GenerationCommitment,
    ) -> Result<bool, GenerationCommitmentError> {
        let actual = self.commitment(store_id, gen_id)?;
        let actual_bytes = actual.try_as_bytes()?;
        let expected_bytes = expected.try_as_bytes()?;
        Ok(bool::from(actual_bytes.ct_eq(&expected_bytes)))
    }
}

/// A [`GenerationKey`] in base64, as the key file has it.
#[nutype(derive(Debug, AsRef, Deserialize))]
struct GenerationKeyText(SecretText);

/// What is encrypted in the key file `<prefix>/keys/gen-<N>.age`, as JSON. It has the key in it, so it stays in here.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFileJson {
    version: u32,
    store_id: StoreId,
    gen_id: GenerationId,
    algorithm: String,
    created_at: Timestamp,
    #[serde(serialize_with = "myctx_secret::expose_in_json")]
    kek_b64: GenerationKeyText,
}

/// The contents of a key file, to write it with [`Self::seal`]. It is for a new key or a [`VerifiedKey`].
#[derive(Debug)]
pub struct KeyFileContents(KeyFileJson);

impl From<&VerifiedKey> for KeyFileContents {
    fn from(key: &VerifiedKey) -> Self {
        Self::new(key.store_id, key.gen_id, &key.key)
    }
}

impl KeyFileContents {
    fn new(store_id: StoreId, gen_id: GenerationId, generation_key: &GenerationKey) -> Self {
        Self(KeyFileJson {
            version: KEY_FILE_VERSION,
            store_id,
            gen_id,
            algorithm: KEY_FILE_ALGORITHM.to_string(),
            created_at: Timestamp::now(),
            kek_b64: GenerationKeyText::new(
                generation_key
                    .as_ref()
                    .expose_to(|key| BASE64_STANDARD.encode(key).into()),
            ),
        })
    }

    /// The contents of a key file with a new random key, and the commitment of that key.
    pub fn generate(
        store_id: StoreId,
        gen_id: GenerationId,
    ) -> Result<(Self, GenerationCommitment), KeyFileError> {
        let generation_key = GenerationKey::generate();
        let contents = Self::new(store_id, gen_id, &generation_key);
        let commitment = generation_key.commitment(store_id, gen_id)?;
        Ok((contents, commitment))
    }

    /// Validate metadata fields and decode the 32-byte generation key.
    fn decode_key(&self) -> Result<GenerationKey, KeyFileError> {
        let json = &self.0;
        if json.version != KEY_FILE_VERSION {
            return Err(KeyFileError::Version(json.version));
        }
        if json.algorithm != KEY_FILE_ALGORITHM {
            return Err(KeyFileError::Algorithm);
        }
        json.kek_b64.as_ref().expose_to(|text| {
            // An error can come after most of the key is in here.
            let mut key = Zeroizing::new(Vec::new());
            BASE64_STANDARD
                .decode_vec(text.trim(), &mut key)
                .map_err(|_may_repeat_the_key| KeyFileError::Key)?;
            Ok(GenerationKey::new(std::mem::take(&mut *key).try_into()?))
        })
    }

    /// The key file, encrypted for 1 to 16 post-quantum `recipients`. Refused for a read-only store.
    pub fn seal(
        &self,
        recipients: &[AgeRecipient],
        policy: RecipientPolicy,
    ) -> Result<Vec<u8>, KeyFileError> {
        if policy == RecipientPolicy::LegacyReadOnly {
            return Err(KeyFileError::ReadOnlyStore);
        }
        if recipients.is_empty() || recipients.len() > MAX_STORE_RECIPIENTS {
            return Err(KeyFileError::RecipientCount(recipients.len()));
        }

        // Refuses wrong contents before they are encrypted.
        let _key = self.decode_key()?;

        let pq_recipients = recipients
            .iter()
            .map(AgeRecipient::to_age)
            .collect::<Result<Vec<_>, _>>()?;

        let plaintext =
            Zeroizing::new(serde_json::to_vec(&self.0).map_err(KeyFileError::Serialize)?);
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

    fn open(
        ciphertext: &[u8],
        identities: &AgeIdentities,
        expected_gen_id: Option<GenerationId>,
    ) -> Result<(Self, GenerationKey), KeyFileError> {
        if ciphertext.is_empty() {
            return Err(KeyFileError::Empty);
        }
        if ciphertext.len() > MAX_KEY_FILE_BYTES {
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

        let contents = Self(
            serde_json::from_slice(&plaintext).map_err(|_may_repeat_the_key| KeyFileError::Json)?,
        );
        if let Some(expected) = expected_gen_id
            && contents.0.gen_id != expected
        {
            return Err(KeyFileError::OtherGeneration {
                expected,
                found: contents.0.gen_id,
            });
        }

        let generation_key = contents.decode_key()?;
        Ok((contents, generation_key))
    }
}

/// The store and the commitment of a key file, for `keys init --recover-existing` and `keys inspect`, which show what
/// belongs into the settings. Whoever can write the file chooses the key, so this checks neither and does not return
/// the key.
pub fn inspect_key_file(
    ciphertext: &[u8],
    identities: &AgeIdentities,
    gen_id: GenerationId,
) -> Result<(StoreId, GenerationCommitment), KeyFileError> {
    let (contents, generation_key) = KeyFileContents::open(ciphertext, identities, Some(gen_id))?;
    let store_id = contents.0.store_id;
    Ok((store_id, generation_key.commitment(store_id, gen_id)?))
}

/// Without `expected_commitment`, nobody checks that the key is the real one.
fn open_for_store(
    ciphertext: &[u8],
    identities: &AgeIdentities,
    expected_store_id: StoreId,
    expected_gen_id: Option<GenerationId>,
    expected_commitment: Option<&GenerationCommitment>,
) -> Result<(GenerationId, Arc<GenerationKey>), KeyFileError> {
    let (contents, generation_key) =
        KeyFileContents::open(ciphertext, identities, expected_gen_id)?;
    let (store_id, gen_id) = (contents.0.store_id, contents.0.gen_id);
    if store_id != expected_store_id {
        return Err(KeyFileError::OtherStore {
            expected: expected_store_id,
            found: store_id,
        });
    }
    if let Some(expected) = expected_commitment
        && !generation_key.has_commitment(store_id, gen_id, expected)?
    {
        return Err(KeyFileError::OtherKey { store_id, gen_id });
    }
    Ok((gen_id, Arc::new(generation_key)))
}

/// A key that was checked: it belongs to this store and generation, and has the commitment in the settings. They stay
/// together, so that no file says it is of another store or generation. A clone shares the key and does not copy it.
#[derive(Debug, Clone)]
pub struct VerifiedKey {
    pub(crate) store_id: StoreId,
    pub(crate) gen_id: GenerationId,
    pub(crate) key: Arc<GenerationKey>,
}

impl VerifiedKey {
    /// Opens a key file, and checks its store, its generation and its commitment.
    pub fn open(
        ciphertext: &[u8],
        identities: &AgeIdentities,
        store_id: StoreId,
        gen_id: GenerationId,
        commitment: &GenerationCommitment,
    ) -> Result<Self, KeyFileError> {
        let (gen_id, key) = open_for_store(
            ciphertext,
            identities,
            store_id,
            Some(gen_id),
            Some(commitment),
        )?;
        Ok(Self {
            store_id,
            gen_id,
            key,
        })
    }

    pub fn gen_id(&self) -> GenerationId {
        self.gen_id
    }

    /// The value in the settings by which this key is recognized.
    pub fn commitment(&self) -> Result<GenerationCommitment, GenerationCommitmentError> {
        self.key.commitment(self.store_id, self.gen_id)
    }

    /// Whether this is the key with the commitment `expected`. Compares in constant time.
    pub fn has_commitment(
        &self,
        expected: &GenerationCommitment,
    ) -> Result<bool, GenerationCommitmentError> {
        self.key
            .has_commitment(self.store_id, self.gen_id, expected)
    }
}

/// The key for recovering a file without the settings of its store. Perhaps nobody checked that it is the real one, so
/// it can only open a file, with [`decrypt_lcb2_reader_to_writer`](crate::decrypt_lcb2_reader_to_writer), and never
/// encrypt one.
#[derive(Debug)]
pub struct RecoveryKey {
    pub(crate) store_id: StoreId,
    pub(crate) gen_id: GenerationId,
    pub(crate) key: Arc<GenerationKey>,
}

impl RecoveryKey {
    /// Opens a key file of any generation of the store. Without a `commitment`, somebody who can write the key file
    /// and the encrypted file can have made up both.
    pub fn open(
        ciphertext: &[u8],
        identities: &AgeIdentities,
        store_id: StoreId,
        commitment: Option<&GenerationCommitment>,
    ) -> Result<Self, KeyFileError> {
        let (gen_id, key) = open_for_store(ciphertext, identities, store_id, None, commitment)?;
        Ok(Self {
            store_id,
            gen_id,
            key,
        })
    }
}

/// The keys of one store, all checked.
#[derive(Debug)]
pub struct StoreKeys {
    store_id: StoreId,
    active: VerifiedKey,
    keys: HashMap<GenerationId, VerifiedKey>,
}

impl StoreKeys {
    /// Refused if a key is of another store, or if the key for new files, that of `active_gen`, is missing.
    pub fn new(
        store_id: StoreId,
        active_gen: GenerationId,
        keys: Vec<VerifiedKey>,
    ) -> Result<Self, KeyFileError> {
        let keys = keys
            .into_iter()
            .map(|key| {
                if key.store_id != store_id {
                    return Err(KeyFileError::OtherStore {
                        expected: store_id,
                        found: key.store_id,
                    });
                }
                Ok((key.gen_id, key))
            })
            .collect::<Result<HashMap<_, _>, _>>()?;
        let active = keys
            .get(&active_gen)
            .cloned()
            .ok_or(KeyFileError::NoActiveKey(active_gen))?;
        Ok(Self {
            store_id,
            active,
            keys,
        })
    }

    pub fn store_id(&self) -> StoreId {
        self.store_id
    }

    /// The key of `gen_id`, if the settings have this generation.
    pub fn key(&self, gen_id: GenerationId) -> Option<&VerifiedKey> {
        self.keys.get(&gen_id)
    }

    /// The active key, for a new file. Refused in a read-only store.
    pub fn key_for_writing(
        &self,
        store_name: &StoreName,
        policy: RecipientPolicy,
    ) -> Result<VerifiedKey, BlobError> {
        if policy == RecipientPolicy::LegacyReadOnly {
            return Err(BlobError::Forbidden(format!(
                "Encrypted store {store_name:?} is legacy-read-only and cannot accept writes."
            )));
        }
        Ok(self.active.clone())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::error::Error as _;

    use anyhow::Result;
    use myctx_age_keys::ClassicalKeys;
    use myctx_test_basics::{test_classical_age_recipient, test_encode_bech32};
    use secrecy::ExposeSecret as _;

    use super::*;
    use crate::fixed_values::{fixed_generation_key, generation_key_from, test_store_id};

    pub(crate) fn verified_key(
        store_id: StoreId,
        gen_id: GenerationId,
        key: GenerationKey,
    ) -> VerifiedKey {
        VerifiedKey {
            store_id,
            gen_id,
            key: Arc::new(key),
        }
    }

    /// The keys of a store with only this one.
    pub(crate) fn store_keys(key: &VerifiedKey) -> Result<StoreKeys> {
        Ok(StoreKeys::new(key.store_id, key.gen_id, vec![key.clone()])?)
    }

    #[test]
    fn store_keys_are_all_of_one_store_and_have_the_active_one() -> Result<()> {
        let (store_id, other) = (test_store_id()?, StoreId::now_v7());
        let key = |store_id, gen_id| -> Result<_> {
            let gen_id = GenerationId::try_from(gen_id)?;
            Ok(verified_key(store_id, gen_id, GenerationKey::generate()))
        };
        let second = GenerationId::try_from(2)?;
        let keys = StoreKeys::new(store_id, second, vec![key(store_id, 1)?, key(store_id, 2)?])?;
        assert_eq!(keys.active.gen_id, second);
        let first = keys.key(GenerationId::FIRST).map(VerifiedKey::gen_id);
        assert_eq!(first, Some(GenerationId::FIRST));
        assert!(matches!(
            StoreKeys::new(store_id, second, vec![key(store_id, 2)?, key(other, 1)?]),
            Err(KeyFileError::OtherStore { expected, found }) if expected == store_id && found == other
        ));
        assert!(matches!(
            StoreKeys::new(store_id, second, vec![key(store_id, 1)?]),
            Err(KeyFileError::NoActiveKey(missing)) if missing == second
        ));
        Ok(())
    }

    #[test]
    fn commitment_matches_domain_separated_preimage() -> Result<()> {
        let store_id = test_store_id()?;
        let gen_id = GenerationId::FIRST;
        let generation_key = [0x42u8; 32];

        let mut manual_preimage = Vec::new();
        manual_preimage.extend_from_slice(b"myctx-gen-kek-v1");
        manual_preimage.extend_from_slice(store_id.as_bytes());
        manual_preimage.extend_from_slice(&gen_id.get().to_be_bytes());
        manual_preimage.extend_from_slice(&generation_key);
        assert_eq!(manual_preimage.len(), 68);

        let expected_hex = hex::encode(Sha256::digest(&manual_preimage));
        let commitment = generation_key_from(generation_key)?.commitment(store_id, gen_id)?;
        assert_eq!(commitment.as_hex(), expected_hex);
        assert_eq!(
            fixed_generation_key()?
                .commitment(store_id, GenerationId::try_from(7)?)?
                .as_hex(),
            "abeee73af2e9a29be16b897758443d5409e664424bd9eed8b46280c7da5cca93"
        );
        assert!(generation_key_from(generation_key)?.has_commitment(
            store_id,
            gen_id,
            &commitment
        )?);

        // Another key or gen_id fails verification
        let mut wrong_key = generation_key;
        wrong_key[31] ^= 0x01;
        assert!(!generation_key_from(wrong_key)?.has_commitment(store_id, gen_id, &commitment)?);
        assert!(!generation_key_from(generation_key)?.has_commitment(
            store_id,
            GenerationId::try_from(2)?,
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
        let (contents, _commitment) =
            KeyFileContents::generate(test_store_id()?, GenerationId::try_from(u32::MAX)?)?;
        let file = contents.seal(&recipients, RecipientPolicy::PqRequired)?;
        assert!(file.len() <= MAX_KEY_FILE_BYTES, "{}", file.len());
        Ok(())
    }

    #[test]
    fn only_allowed_recipients_can_open_a_key_file() -> Result<()> {
        let id1 = age::pq::Identity::generate();
        let id2 = age::pq::Identity::generate();
        let r1 = AgeRecipient::try_new(id1.to_public().to_string())?;
        let r2 = AgeRecipient::try_new(id2.to_public().to_string())?;

        let store_id = test_store_id()?;
        let (contents, commitment) = KeyFileContents::generate(store_id, GenerationId::FIRST)?;
        let ct = contents.seal(&[r1.clone(), r2], RecipientPolicy::PqRequired)?;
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

        let recovered =
            VerifiedKey::open(&ct, &parsed, store_id, GenerationId::FIRST, &commitment)?;
        assert_eq!((*recovered.key).as_ref(), contents.decode_key()?.as_ref());

        // Wrong commitment rejected
        let wrong_commitment =
            GenerationKey::generate().commitment(store_id, GenerationId::FIRST)?;
        let open = |store_id, gen_id, commitment| {
            VerifiedKey::open(&ct, &parsed, store_id, gen_id, commitment)
        };
        assert!(matches!(
            open(store_id, GenerationId::FIRST, &wrong_commitment),
            Err(KeyFileError::OtherKey { .. })
        ));

        // Wrong store_id or gen_id rejected
        assert!(matches!(
            open(StoreId::now_v7(), GenerationId::FIRST, &commitment),
            Err(KeyFileError::OtherStore { .. })
        ));
        assert!(matches!(
            open(store_id, GenerationId::try_from(2)?, &commitment),
            Err(KeyFileError::OtherGeneration {
                expected,
                found: GenerationId::FIRST
            }) if expected.get() == 2
        ));

        // LegacyReadOnly policy is strictly forbidden as writer
        let seal = |recipients: &[AgeRecipient], policy| contents.seal(recipients, policy);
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
    fn the_contents_of_a_key_file_keep_their_text() -> Result<()> {
        let text = r#"{"version":3,"store_id":"01950a1b-0000-7000-8000-000000000001","gen_id":7,"algorithm":"lcb2-xchacha20poly1305-v1","created_at":"2026-12-10T09:00:00.123456789Z","kek_b64":"AxQlNkdYaXqLnK2+z+DxAhMkNUZXaHmKm6y9zt/wARI="}"#;
        let generation_key = fixed_generation_key()?;
        let mut written = KeyFileContents::new(
            test_store_id()?,
            GenerationId::try_from(7)?,
            &generation_key,
        );
        written.0.created_at = "2026-12-10T09:00:00.123456789Z".parse()?;
        assert_eq!(serde_json::to_string(&written.0)?, text);
        let read = KeyFileContents(serde_json::from_str(text)?);
        assert_eq!(read.decode_key()?.as_ref(), generation_key.as_ref());
        assert_eq!(format!("{generation_key:?}"), "GenerationKey([REDACTED])");
        let shown = format!("{read:?}");
        assert!(
            shown.contains("kek_b64: GenerationKeyText([REDACTED])"),
            "{shown}"
        );
        assert_eq!(serde_json::to_string(&read.0)?, text);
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
            Ok(inspect_key_file(&file, &identities, GenerationId::FIRST))
        };
        assert!(open(contents("3", algorithm, key))?.is_ok());
        let newer = open(contents("4", algorithm, key))?;
        assert!(matches!(newer, Err(KeyFileError::Version(4))));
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
