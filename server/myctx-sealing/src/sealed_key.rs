use std::io::{Read as _, Write as _};

use age::secrecy::ExposeSecret as _;
use age::{Decryptor, Encryptor};
use anyhow::{Context as _, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit as _, Mac as _};
use jiff::Timestamp;
use myctx_age_keys::{AgeIdentities, AgeRecipient};
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize as _, Zeroizing};

use crate::DatabaseKey;

const FORMAT: u32 = 1;
const MAX_BYTES: u64 = 64 * 1024;

/// The database key as the database holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedKey {
    /// An `age` file for the server key and the recovery key.
    pub sealed: Vec<u8>,
    /// Shows that a server with this server key made the row. `age` does not say who sealed something, so
    /// without it, someone who can write to the database could put in a key that they know.
    pub proof: Vec<u8>,
}

/// What a sealed key says about itself. Only someone who can open it can read this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedKeyInfo {
    pub created_at: Timestamp,
    pub recipients: Vec<AgeRecipient>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Contents {
    version: u32,
    created_at: Timestamp,
    recipients: Vec<AgeRecipient>,
    key: String,
}

impl Drop for Contents {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl SealedKey {
    /// Make a new random database key.
    pub fn generate(
        recipients: &[AgeRecipient],
        server: &AgeIdentities,
    ) -> Result<(Self, DatabaseKey)> {
        let mut key = Zeroizing::new([0; 32]);
        rand::rng().fill_bytes(key.as_mut_slice());
        let sealed = Self::seal(&key, Timestamp::now(), recipients, server)?;
        Ok((sealed, DatabaseKey::new(&key)?))
    }

    /// Open it with the server key, and only if a server with this key made it.
    pub fn open(&self, server: &AgeIdentities) -> Result<(DatabaseKey, SealedKeyInfo)> {
        let made_here = server.private_keys().iter().any(|secret| {
            proof(secret.expose_secret(), &self.sealed)
                .is_ok_and(|mac| mac.verify_slice(&self.proof).is_ok())
        });
        anyhow::ensure!(
            made_here,
            "the database key was not sealed by a server with this server key"
        );
        self.open_with_recovery_key(server)
    }

    /// Open it with any key that it is sealed for. Nothing shows who made it, so this is for a person who
    /// tests or uses the recovery key.
    pub fn open_with_recovery_key(
        &self,
        identities: &AgeIdentities,
    ) -> Result<(DatabaseKey, SealedKeyInfo)> {
        let (key, info) = self.unseal(identities)?;
        Ok((DatabaseKey::new(&key)?, info))
    }

    /// Seal the same key for other recipients, for example after the server key was replaced. This trusts the key, so
    /// call [`open`](Self::open) before, unless `opens` is the recovery key.
    pub fn reseal(
        &self,
        opens: &AgeIdentities,
        recipients: &[AgeRecipient],
        server: &AgeIdentities,
    ) -> Result<Self> {
        let (key, info) = self.unseal(opens)?;
        Self::seal(&key, info.created_at, recipients, server)
    }

    fn unseal(&self, identities: &AgeIdentities) -> Result<(Zeroizing<[u8; 32]>, SealedKeyInfo)> {
        let mut json = Zeroizing::new(Vec::new());
        Decryptor::new(self.sealed.as_slice())
            .context("the sealed database key is damaged")?
            .decrypt(identities.iter())
            .context("this key cannot open the database key")?
            .take(MAX_BYTES)
            .read_to_end(&mut json)
            .context("the sealed database key is damaged")?;
        let contents: Contents =
            serde_json::from_slice(&json).context("the sealed database key is damaged")?;
        anyhow::ensure!(
            contents.version == FORMAT,
            "the sealed database key has format {}, which this version does not know",
            contents.version
        );
        let bytes = Zeroizing::new(
            STANDARD
                .decode(&contents.key)
                .context("the sealed database key is damaged")?,
        );
        let mut key = Zeroizing::new([0; 32]);
        anyhow::ensure!(
            bytes.len() == key.len(),
            "the sealed database key is damaged"
        );
        key.copy_from_slice(&bytes);
        Ok((
            key,
            SealedKeyInfo {
                created_at: contents.created_at,
                recipients: contents.recipients.clone(),
            },
        ))
    }

    fn seal(
        key: &[u8; 32],
        created_at: Timestamp,
        recipients: &[AgeRecipient],
        server: &AgeIdentities,
    ) -> Result<Self> {
        // Two copies of one key are not a server key and a recovery key.
        let distinct = recipients
            .iter()
            .enumerate()
            .all(|(at, recipient)| !recipients.iter().skip(at + 1).any(|r| r == recipient));
        anyhow::ensure!(
            recipients.len() >= 2 && distinct,
            "the database key needs two different recipients: the server key and the recovery key"
        );
        let parsed = recipients
            .iter()
            .map(AgeRecipient::to_age)
            .collect::<Result<Vec<_>, _>>()?;
        let json = Zeroizing::new(serde_json::to_vec(&Contents {
            version: FORMAT,
            created_at,
            recipients: recipients.to_vec(),
            key: STANDARD.encode(key),
        })?);
        let mut sealed = Vec::new();
        let mut writer =
            Encryptor::with_recipients(parsed.iter().map(|r| r as &dyn age::Recipient))
                .context("failed to seal the database key")?
                .wrap_output(&mut sealed)?;
        writer.write_all(&json)?;
        writer.finish()?;

        let secrets = server.private_keys();
        let [secret] = secrets.as_slice() else {
            anyhow::bail!(
                "the server key must be one key, but there are {}",
                secrets.len()
            );
        };
        let proof = proof(secret.expose_secret(), &sealed)?
            .finalize()
            .into_bytes()
            .to_vec();
        let made = Self { sealed, proof };
        // The server must be able to open what it made.
        made.unseal(server)
            .context("the server key is not one of the recipients")?;
        Ok(made)
    }
}

fn proof(server_key: &str, sealed: &[u8]) -> Result<Hmac<Sha256>> {
    let mut key = Zeroizing::new([0; 32]);
    hkdf::Hkdf::<Sha256>::new(None, server_key.as_bytes())
        .expand(b"myctx:database-key:proof", key.as_mut_slice())
        .map_err(|e| anyhow::anyhow!("failed to derive the key of the proof: {e}"))?;
    Ok(Hmac::<Sha256>::new_from_slice(key.as_slice())?.chain_update(sealed))
}

#[cfg(test)]
mod tests {
    use myctx_age_keys::{ClassicalKeys, new_identity};
    use myctx_test_basics::test_encode_bech32;
    use myctx_types::{RecordUuid, SealedValue};

    use super::*;

    struct Person {
        opens: AgeIdentities,
        public: AgeRecipient,
    }

    fn person() -> Result<Person> {
        let (secret, public) = new_identity()?;
        Ok(Person {
            opens: AgeIdentities::parse(secret.expose_secret(), ClassicalKeys::Refused)?,
            public,
        })
    }

    /// Always the same person for the same number.
    fn fixed_person(number: u8) -> Result<Person> {
        let secret = test_encode_bech32("age-secret-key-pq-", &[number; 32])?.to_ascii_uppercase();
        let opens = AgeIdentities::parse(&secret, ClassicalKeys::Refused)?;
        let public = opens.recipients()?.remove(0);
        Ok(Person { opens, public })
    }

    /// What the fixed server saved, sealed for the fixed recovery key too.
    fn saved_before() -> Result<SealedKey> {
        Ok(SealedKey {
            sealed: include_bytes!("sealed_key_format_1.age").to_vec(),
            proof: hex::decode("84d3a51f8f4b304f1c8282458118f093d79c277d095b9b2ba1ad378b7d9b392f")
                .map_err(anyhow::Error::msg)?,
        })
    }

    /// Every database holds one, so it must open after every change of this file.
    #[test]
    fn a_key_that_was_sealed_before_still_opens() -> Result<()> {
        let (server, recovery) = (fixed_person(1)?, fixed_person(2)?);
        let saved = saved_before()?;
        let record = RecordUuid::parse("01a2d000-0000-7000-8000-000000000041")?;
        let text = SealedValue::try_new(hex::decode(
            "022894b141ad2818b2595c2d8ec4553b7f54b8c8caa065776632fcc060c70a15652104d917fa84b487024e6e6c06c701b4bf6fcc72",
        ).map_err(anyhow::Error::msg)?)?;

        let (key, info) = saved.open(&server.opens)?;
        assert_eq!(key.open_text(record, &text)?, "DEMO");
        assert_eq!(info.created_at, "2026-12-27T00:00:00Z".parse()?);
        assert_eq!(
            info.recipients,
            [server.public.clone(), recovery.public.clone()]
        );
        let (key, _) = saved.open_with_recovery_key(&recovery.opens)?;
        assert_eq!(key.open_text(record, &text)?, "DEMO");

        // The server key was replaced, with the old one or with the recovery key.
        let new = person()?;
        [server.opens, recovery.opens].iter().try_for_each(|opens| {
            let recipients = [new.public.clone(), recovery.public.clone()];
            let (key, info) = saved
                .reseal(opens, &recipients, &new.opens)?
                .open(&new.opens)?;
            assert_eq!(key.open_text(record, &text)?, "DEMO");
            assert_eq!(info.created_at, "2026-12-27T00:00:00Z".parse()?);
            anyhow::Ok(())
        })
    }

    /// An older version must open what this one seals, because a person can go back to it.
    #[test]
    fn the_contents_stay_the_same() -> Result<()> {
        let (server, recovery) = (fixed_person(1)?, fixed_person(2)?);
        let sealed_now = SealedKey::seal(
            &[7; 32],
            "2026-12-27T00:00:00Z".parse()?,
            &[server.public.clone(), recovery.public.clone()],
            &server.opens,
        )?;
        let expected = format!(
            r#"{{"version":1,"created_at":"2026-12-27T00:00:00Z","recipients":["{}","{}"],"key":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="}}"#,
            server.public, recovery.public
        );
        [sealed_now, saved_before()?].iter().try_for_each(|key| {
            let mut json = String::new();
            Decryptor::new(key.sealed.as_slice())?
                .decrypt(server.opens.iter())?
                .read_to_string(&mut json)?;
            assert_eq!(json, expected);
            Ok(())
        })
    }

    #[test]
    fn the_server_and_the_recovery_key_open_the_same_key() -> Result<()> {
        let (server, recovery, other) = (person()?, person()?, person()?);
        let recipients = [server.public.clone(), recovery.public.clone()];
        let (sealed, key) = SealedKey::generate(&recipients, &server.opens)?;
        let record = RecordUuid::parse("01a2d000-0000-7000-8000-000000000041")?;
        let text = key.seal_text(record, "DEMO")?;

        let (opened, info) = sealed.open(&server.opens)?;
        assert_eq!(opened.open_text(record, &text)?, "DEMO");
        assert_eq!(info.recipients, recipients);
        let (opened, _) = sealed.open_with_recovery_key(&recovery.opens)?;
        assert_eq!(opened.open_text(record, &text)?, "DEMO");
        assert!(sealed.open_with_recovery_key(&other.opens).is_err());
        Ok(())
    }

    #[test]
    fn a_key_that_someone_else_put_in_the_database_is_refused() -> Result<()> {
        let (server, recovery, thief) = (person()?, person()?, person()?);
        // They know the public keys, so they can seal a key of their own for them.
        let recipients = [server.public.clone(), recovery.public, thief.public.clone()];
        let (forged, _) = SealedKey::generate(&recipients, &thief.opens)?;
        assert!(forged.open_with_recovery_key(&server.opens).is_ok());
        assert!(forged.open(&server.opens).is_err());

        let (real, _) = SealedKey::generate(&recipients, &server.opens)?;
        let mixed = SealedKey {
            sealed: forged.sealed,
            proof: real.proof,
        };
        assert!(mixed.open(&server.opens).is_err());
        Ok(())
    }

    #[test]
    fn after_a_lost_server_key_a_new_one_opens_everything() -> Result<()> {
        let (lost, recovery, new) = (person()?, person()?, person()?);
        let (before, key) =
            SealedKey::generate(&[lost.public.clone(), recovery.public.clone()], &lost.opens)?;
        let after = before.reseal(
            &recovery.opens,
            &[new.public.clone(), recovery.public.clone()],
            &new.opens,
        )?;
        assert_eq!(after.open(&new.opens)?.0.id(), key.id());
        assert!(after.open_with_recovery_key(&lost.opens).is_err());
        Ok(())
    }

    #[test]
    fn a_recovery_key_is_required() -> Result<()> {
        let (server, recovery) = (person()?, person()?);
        let one = [server.public.clone()];
        assert!(SealedKey::generate(&one, &server.opens).is_err());
        let twice = [server.public.clone(), server.public.clone()];
        assert!(SealedKey::generate(&twice, &server.opens).is_err());
        // The server could not open this one.
        let without_server = [recovery.public, person()?.public];
        assert!(SealedKey::generate(&without_server, &server.opens).is_err());
        Ok(())
    }
}
