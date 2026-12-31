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
use myctx_types::{
    GenerationCommitment, GenerationCommitmentError, GenerationId, StoreId, StoreName,
};
use nutype::nutype;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::options::RecipientPolicy;

/// Current JSON key file schema version.
const KEY_FILE_VERSION: u32 = 3;

/// Canonical algorithm tag stored in key files.
const KEY_FILE_ALGORITHM: &str = "lcb2-xchacha20poly1305-v1";

/// Domain tag for the SHA-256 generation key commitment.
const COMMITMENT_DOMAIN: &[u8] = b"myctx-gen-kek-v1";

/// Hard upper bound (`64 KiB`) on `<prefix>/keys/gen-<N>.age` ciphertexts.
pub const MAX_KEY_FILE_BYTES: usize = 64 * 1024;

/// Why a file with a [`GenerationKey`] cannot be written, opened or used.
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
pub struct GenerationKey(SecretKey<32>);

impl GenerationKey {
    pub fn generate() -> Self {
        Self::new(SecretKey::generate())
    }

    /// The value in the settings by which this key is recognized:
    /// `SHA-256("myctx-gen-kek-v1" || store_id[16] || gen_id_be32 || key[32])`.
    pub fn commitment(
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
    pub fn has_commitment(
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

/// What is encrypted in the key file `<prefix>/keys/gen-<N>.age`, as JSON.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyFileContents {
    pub version: u32,
    pub store_id: StoreId,
    pub gen_id: GenerationId,
    pub algorithm: String,
    pub created_at: Timestamp,
    #[serde(serialize_with = "myctx_secret::expose_in_json")]
    kek_b64: GenerationKeyText,
}

impl KeyFileContents {
    /// The contents for the key `generation_key`.
    pub fn new(
        store_id: StoreId,
        gen_id: GenerationId,
        generation_key: &GenerationKey,
    ) -> Result<Self, KeyFileError> {
        Ok(Self {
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

    /// A new random key, the contents of its key file, and its commitment.
    pub fn generate(
        store_id: StoreId,
        gen_id: GenerationId,
    ) -> Result<(Self, GenerationKey, GenerationCommitment), KeyFileError> {
        let generation_key = GenerationKey::generate();
        let contents = Self::new(store_id, gen_id, &generation_key)?;
        let commitment = generation_key.commitment(store_id, gen_id)?;
        Ok((contents, generation_key, commitment))
    }

    /// Validate metadata fields and decode the 32-byte generation key.
    fn decode_key(&self) -> Result<GenerationKey, KeyFileError> {
        if self.version != KEY_FILE_VERSION {
            return Err(KeyFileError::Version(self.version));
        }
        if self.algorithm != KEY_FILE_ALGORITHM {
            return Err(KeyFileError::Algorithm);
        }
        self.kek_b64.as_ref().expose_to(|text| {
            let generation_key = BASE64_STANDARD
                .decode(text.trim())
                .map_err(|_may_repeat_the_key| KeyFileError::Key)?
                .try_into()?;
            Ok(GenerationKey::new(generation_key))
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

        let plaintext = Zeroizing::new(serde_json::to_vec(self).map_err(KeyFileError::Serialize)?);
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

    /// Opens a key file, but checks neither its store nor its commitment. Whoever can write the file
    /// chooses the key, so this is only for `keys init --recover-existing` and `keys inspect`, which show
    /// the values that belong into the settings.
    pub fn open_unverified(
        ciphertext: &[u8],
        identities: &AgeIdentities,
        expected_gen_id: Option<GenerationId>,
    ) -> Result<(Self, GenerationKey, GenerationCommitment), KeyFileError> {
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

        let contents: Self =
            serde_json::from_slice(&plaintext).map_err(|_may_repeat_the_key| KeyFileError::Json)?;
        if let Some(expected) = expected_gen_id
            && contents.gen_id != expected
        {
            return Err(KeyFileError::OtherGeneration {
                expected,
                found: contents.gen_id,
            });
        }

        let generation_key = contents.decode_key()?;
        let commitment = generation_key.commitment(contents.store_id, contents.gen_id)?;
        Ok((contents, generation_key, commitment))
    }

    /// Opens a key file of the store `expected_store_id`. Without `expected_commitment`, nobody checks that
    /// the key is the real one. This is for recovering a file without the settings of the store.
    pub fn open_for_store(
        ciphertext: &[u8],
        identities: &AgeIdentities,
        expected_store_id: StoreId,
        expected_gen_id: Option<GenerationId>,
        expected_commitment: Option<&GenerationCommitment>,
    ) -> Result<(Self, GenerationKey), KeyFileError> {
        let (contents, generation_key, _computed) =
            Self::open_unverified(ciphertext, identities, expected_gen_id)?;
        if contents.store_id != expected_store_id {
            return Err(KeyFileError::OtherStore {
                expected: expected_store_id,
                found: contents.store_id,
            });
        }
        if let Some(expected) = expected_commitment
            && !generation_key.has_commitment(expected_store_id, contents.gen_id, expected)?
        {
            return Err(KeyFileError::OtherKey {
                store_id: expected_store_id,
                gen_id: contents.gen_id,
            });
        }
        Ok((contents, generation_key))
    }

    /// Opens a key file, and checks its store, its generation and its commitment.
    pub fn open_verified(
        ciphertext: &[u8],
        identities: &AgeIdentities,
        expected_store_id: StoreId,
        expected_gen_id: GenerationId,
        expected_commitment: &GenerationCommitment,
    ) -> Result<GenerationKey, KeyFileError> {
        let (_contents, generation_key) = Self::open_for_store(
            ciphertext,
            identities,
            expected_store_id,
            Some(expected_gen_id),
            Some(expected_commitment),
        )?;
        Ok(generation_key)
    }
}

/// The keys of one store. Each was checked against its commitment when the store was opened.
#[derive(Debug)]
pub struct StoreKeys {
    store_id: StoreId,
    active: (GenerationId, Arc<GenerationKey>),
    keys: HashMap<GenerationId, Arc<GenerationKey>>,
}

impl StoreKeys {
    /// Refused if the key for new files, that of `active_gen`, is not among `keys`.
    pub fn new(
        store_id: StoreId,
        active_gen: GenerationId,
        keys: HashMap<GenerationId, Arc<GenerationKey>>,
    ) -> Result<Self, KeyFileError> {
        let active_key = keys
            .get(&active_gen)
            .ok_or(KeyFileError::NoActiveKey(active_gen))?;
        Ok(Self {
            store_id,
            active: (active_gen, Arc::clone(active_key)),
            keys,
        })
    }

    pub fn store_id(&self) -> StoreId {
        self.store_id
    }

    /// Return `(active_gen, generation_key)` for sealing new blobs.
    fn active_key(&self) -> (GenerationId, Arc<GenerationKey>) {
        self.active.clone()
    }

    /// The key of `gen_id`, if the settings have this generation.
    pub fn key(&self, gen_id: GenerationId) -> Option<&Arc<GenerationKey>> {
        self.keys.get(&gen_id)
    }

    /// The key for a new file: that of `gen_id`, or the active one. Refused in a read-only store.
    pub fn key_for_writing(
        &self,
        store_name: &StoreName,
        policy: RecipientPolicy,
        gen_id: Option<GenerationId>,
    ) -> Result<(GenerationId, Arc<GenerationKey>), BlobError> {
        if policy == RecipientPolicy::LegacyReadOnly {
            return Err(BlobError::Forbidden(format!(
                "Encrypted store {store_name:?} is legacy-read-only and cannot accept writes."
            )));
        }
        let Some(gen_id) = gen_id else {
            return Ok(self.active_key());
        };
        let generation_key = self.key(gen_id).ok_or_else(|| {
            BlobError::BadRequest(format!(
                "Generation {gen_id} is not loaded in encrypted store {store_name:?}."
            ))
        })?;
        Ok((gen_id, Arc::clone(generation_key)))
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
    use crate::crypto::lcb2::tests::{fixed_generation_key, generation_key_from, test_store_id};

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
        let (contents, _key, _commitment) =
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
        let (contents, generation_key, commitment) =
            KeyFileContents::generate(store_id, GenerationId::FIRST)?;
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

        let recovered = KeyFileContents::open_verified(
            &ct,
            &parsed,
            store_id,
            GenerationId::FIRST,
            &commitment,
        )?;
        assert_eq!(recovered.as_ref(), generation_key.as_ref());

        // Wrong commitment rejected
        let wrong_commitment =
            GenerationKey::generate().commitment(store_id, GenerationId::FIRST)?;
        let open = |store_id, gen_id, commitment| {
            KeyFileContents::open_verified(&ct, &parsed, store_id, gen_id, commitment)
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
        )?;
        written.created_at = "2026-12-10T09:00:00.123456789Z".parse()?;
        assert_eq!(serde_json::to_string(&written)?, text);
        let read: KeyFileContents = serde_json::from_str(text)?;
        assert_eq!(read.decode_key()?.as_ref(), generation_key.as_ref());
        assert_eq!(format!("{generation_key:?}"), "GenerationKey([REDACTED])");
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
            Ok(KeyFileContents::open_unverified(&file, &identities, None))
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
