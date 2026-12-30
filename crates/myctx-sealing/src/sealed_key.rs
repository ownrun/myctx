use std::io::{self, Read as _};

use age::{DecryptError, Decryptor, EncryptError, Encryptor};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hkdf::{Hkdf, InvalidLength};
use hmac::{Hmac, KeyInit as _, Mac as _};
use jiff::Timestamp;
use myctx_age_keys::{AgeIdentities, AgePrivateKey, AgeRecipient, AgeRecipientError};
use myctx_secret::{SecretBytes, SecretKey, SecretText, expose_in_json};
use nutype::nutype;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::database_key::{DatabaseKey, KeyBytes, derive_key};

const FORMAT: u32 = 1;
/// Far more than a sealed key needs.
const MAX_BYTES: usize = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum SealedKeyError {
    #[error("the database key was not sealed by a server with this server key")]
    OtherServer,
    #[error("this key cannot open the database key")]
    CannotOpen(#[source] DecryptError),
    /// Has no cause if it is too long, or if the contents are wrong: that error can repeat a part of the key.
    #[error("the sealed database key is damaged")]
    Damaged(#[source] Option<DecryptError>),
    #[error("the sealed database key has format {0}, which this version does not know")]
    UnknownFormat(u32),
    #[error("this is the server key, not the recovery key")]
    NotRecoveryKey,
    #[error("the recovery key is the server key. Make another one with `myctx db key new`")]
    SameKey,
    #[error("the server key must be one key, but there are {0}")]
    ServerKeys(usize),
    #[error(transparent)]
    Recipient(#[from] AgeRecipientError),
    #[error("failed to seal the database key")]
    Seal(#[from] EncryptError),
    #[error("failed to derive a key")]
    Derive(#[from] InvalidLength),
}

/// The database key as the database holds it.
#[derive(Debug)]
pub struct SealedKey {
    /// An `age` file for the server key and the recovery key.
    pub sealed: Vec<u8>,
    /// Shows that a server with this server key made the row. `age` does not say who sealed something, so
    /// without it, someone who can write to the database could put in a key that they know.
    pub proof: Vec<u8>,
}

/// The database key, and what it says about itself. Only someone who can open it can read this.
#[derive(Debug)]
pub struct OpenedKey {
    pub key: DatabaseKey,
    pub created_at: Timestamp,
    /// The server key, and the recovery key at the end.
    pub recipients: Vec<AgeRecipient>,
    bytes: KeyBytes,
}

/// The bytes of the key in Base64.
#[nutype(constructor(visibility = private), derive(Debug, AsRef, Deserialize))]
struct KeyText(SecretText);

/// Read before the [`Contents`], which a newer format can change.
#[derive(Deserialize)]
struct Format {
    version: u32,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Contents {
    version: u32,
    created_at: Timestamp,
    recipients: Vec<AgeRecipient>,
    #[serde(serialize_with = "expose_in_json")]
    key: KeyText,
}

impl SealedKey {
    /// Make a new random database key, which the server key and the recovery key open.
    pub fn generate(
        server: &AgeIdentities,
        recovery: &AgeRecipient,
    ) -> Result<(Self, DatabaseKey), SealedKeyError> {
        let bytes = KeyBytes::new(SecretKey::generate());
        let (sealed, opened) = Self::seal(&bytes, Timestamp::now(), server, recovery)?;
        Ok((sealed, opened.key))
    }

    /// Open it with the server key, and only if a server with this key made it.
    pub fn open(&self, server: &AgeIdentities) -> Result<OpenedKey, SealedKeyError> {
        let made_here = server.private_keys().iter().any(|secret| {
            proof(secret, &self.sealed)
                .is_ok_and(|proof| proof == SecretBytes::from(self.proof.as_slice()))
        });
        if !made_here {
            return Err(SealedKeyError::OtherServer);
        }
        self.unseal(server)
    }

    /// Open it with the recovery key. Nothing shows who made it, so this is for a person who tests or uses that key.
    pub fn open_with_recovery_key(
        &self,
        recovery: &AgeIdentities,
    ) -> Result<OpenedKey, SealedKeyError> {
        let opened = self.unseal(recovery)?;
        let public = recovery.recipients()?;
        if opened
            .recipients
            .last()
            .is_none_or(|last| !public.contains(last))
        {
            return Err(SealedKeyError::NotRecoveryKey);
        }
        Ok(opened)
    }

    fn unseal(&self, identities: &AgeIdentities) -> Result<OpenedKey, SealedKeyError> {
        if self.sealed.len() > MAX_BYTES {
            return Err(SealedKeyError::Damaged(None));
        }
        let damaged = |err| SealedKeyError::Damaged(Some(err));
        // It has room for all of it. If it had to grow, it could leave an unwiped copy behind.
        let mut json = Zeroizing::new(Vec::with_capacity(self.sealed.len()));
        Decryptor::new(self.sealed.as_slice())
            .map_err(damaged)?
            .decrypt(identities.iter())
            .map_err(SealedKeyError::CannotOpen)?
            .read_to_end(&mut json)
            .map_err(|err| damaged(err.into()))?;
        let wrong = |_can_repeat_the_key| SealedKeyError::Damaged(None);
        let Format { version } = serde_json::from_slice(&json).map_err(wrong)?;
        if version != FORMAT {
            return Err(SealedKeyError::UnknownFormat(version));
        }
        let Contents {
            version: _,
            created_at,
            recipients,
            key,
        } = serde_json::from_slice(&json).map_err(wrong)?;
        let bytes = key
            .as_ref()
            .expose_to(|key| STANDARD.decode(key).ok()?.try_into().ok())
            .map(KeyBytes::new)
            .ok_or(SealedKeyError::Damaged(None))?;
        Ok(OpenedKey {
            key: DatabaseKey::new(&bytes)?,
            created_at,
            recipients,
            bytes,
        })
    }

    /// Also reads back what it sealed, because a key that does not open would lose everything that it encrypts.
    fn seal(
        key: &KeyBytes,
        created_at: Timestamp,
        server: &AgeIdentities,
        recovery: &AgeRecipient,
    ) -> Result<(Self, OpenedKey), SealedKeyError> {
        let secrets = server.private_keys();
        let [secret] = secrets.as_slice() else {
            return Err(SealedKeyError::ServerKeys(secrets.len()));
        };
        let mut recipients = server.recipients()?;
        if recipients.contains(recovery) {
            return Err(SealedKeyError::SameKey);
        }
        recipients.push(recovery.clone());
        let sealed = Contents {
            version: FORMAT,
            created_at,
            recipients,
            key: KeyText::new(key.as_ref().expose_to(|key| STANDARD.encode(key).into())),
        }
        .encrypt()?;
        let proof = proof(secret, &sealed)?.expose().to_vec();
        let sealed = Self { sealed, proof };
        let opened = sealed.open(server)?;
        Ok((sealed, opened))
    }
}

impl OpenedKey {
    /// Seal the same key again, after the server key or the recovery key was replaced. Also returns what the new one
    /// opens to.
    pub fn reseal(
        self,
        server: &AgeIdentities,
        recovery: &AgeRecipient,
    ) -> Result<(SealedKey, Self), SealedKeyError> {
        SealedKey::seal(&self.bytes, self.created_at, server, recovery)
    }
}

impl Contents {
    /// An `age` file for the recipients.
    fn encrypt(&self) -> Result<Vec<u8>, SealedKeyError> {
        let recipients = self
            .recipients
            .iter()
            .map(AgeRecipient::to_age)
            .collect::<Result<Vec<_>, _>>()?;
        let mut sealed = Vec::new();
        let mut writer = Encryptor::with_recipients(recipients.iter().map(|r| r as _))?
            .wrap_output(&mut sealed)
            .map_err(EncryptError::from)?;
        serde_json::to_writer(&mut writer, self)
            .map_err(io::Error::from)
            .and_then(|()| writer.finish())
            .map_err(EncryptError::from)?;
        Ok(sealed)
    }
}

/// A secret, so that comparing it takes the same time for every wrong one of its length.
fn proof(server_key: &AgePrivateKey, sealed: &[u8]) -> Result<SecretBytes, InvalidLength> {
    server_key.as_ref().expose_to(|server_key| {
        let server_key = Hkdf::<Sha256>::new(None, server_key.as_bytes());
        let key = derive_key(&server_key, b"myctx:database-key:proof")?;
        let proof = Hmac::<Sha256>::new_from_slice(key.expose())
            .map_err(|_any_length_works| InvalidLength)?
            .chain_update(sealed)
            .finalize()
            .into_bytes();
        Ok(proof.as_slice().into())
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::iter;

    use anyhow::{Context as _, Result};
    use myctx_age_keys::{ClassicalKeys, new_identity};
    use myctx_test_basics::test_encode_bech32;
    use myctx_types::RecordUuid;
    use rstest::rstest;

    use super::*;
    use crate::sealed_value::SealedValue;

    struct Person {
        opens: AgeIdentities,
        public: AgeRecipient,
    }

    fn person() -> Result<Person> {
        let (secret, public) = new_identity()?;
        Ok(Person {
            opens: AgeIdentities::parse(secret.as_ref(), ClassicalKeys::Refused)?,
            public,
        })
    }

    /// Always the same person for the same number.
    fn fixed_person(number: u8) -> Result<Person> {
        let secret = test_encode_bech32("age-secret-key-pq-", &[number; 32])?.to_ascii_uppercase();
        let opens = AgeIdentities::parse(&secret.as_str().into(), ClassicalKeys::Refused)?;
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

    fn sealed_json(json: &str, public: &AgeRecipient) -> Result<SealedKey> {
        let mut sealed = Vec::new();
        let public = public.to_age()?;
        let mut writer =
            Encryptor::with_recipients(iter::once(&public as _))?.wrap_output(&mut sealed)?;
        writer.write_all(json.as_bytes())?;
        writer.finish()?;
        Ok(SealedKey {
            sealed,
            proof: Vec::new(),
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

        let opened = saved.open(&server.opens)?;
        assert_eq!(
            opened.key.open_text(record, &text)?.as_ref().expose(),
            "DEMO"
        );
        assert_eq!(opened.created_at, "2026-12-27T00:00:00Z".parse()?);
        assert_eq!(opened.recipients, [server.public, recovery.public.clone()]);
        let with_recovery = saved.open_with_recovery_key(&recovery.opens)?;
        assert_eq!(
            with_recovery
                .key
                .open_text(record, &text)?
                .as_ref()
                .expose(),
            "DEMO"
        );

        let new = person()?;
        [opened, with_recovery].into_iter().try_for_each(|opened| {
            let (resealed, returned) = opened.reseal(&new.opens, &recovery.public)?;
            [returned, resealed.open(&new.opens)?]
                .iter()
                .try_for_each(|opened| {
                    assert_eq!(
                        opened.key.open_text(record, &text)?.as_ref().expose(),
                        "DEMO"
                    );
                    assert_eq!(opened.created_at, "2026-12-27T00:00:00Z".parse()?);
                    assert_eq!(
                        opened.recipients,
                        [new.public.clone(), recovery.public.clone()]
                    );
                    Ok(())
                })
        })
    }

    /// An older version must open what this one seals, because a person can go back to it.
    #[test]
    fn the_contents_stay_the_same() -> Result<()> {
        let (server, recovery) = (fixed_person(1)?, fixed_person(2)?);
        let (sealed_now, _) = SealedKey::seal(
            &KeyBytes::new(vec![7; 32].try_into()?),
            "2026-12-27T00:00:00Z".parse()?,
            &server.opens,
            &recovery.public,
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
        let (sealed, key) = SealedKey::generate(&server.opens, &recovery.public)?;
        let record = RecordUuid::parse("01a2d000-0000-7000-8000-000000000041")?;
        let text = key.seal_text(record, &"DEMO".parse()?)?;
        [
            sealed.open(&server.opens)?,
            sealed.open_with_recovery_key(&recovery.opens)?,
        ]
        .into_iter()
        .try_for_each(|opened| {
            assert_eq!(
                opened.key.open_text(record, &text)?.as_ref().expose(),
                "DEMO"
            );
            // The recovery key is last, which `open_with_recovery_key` needs.
            assert_eq!(
                opened.recipients,
                [server.public.clone(), recovery.public.clone()]
            );
            anyhow::Ok(())
        })?;
        assert!(matches!(
            sealed.open_with_recovery_key(&other.opens),
            Err(SealedKeyError::CannotOpen(_))
        ));
        assert!(matches!(
            sealed.open_with_recovery_key(&server.opens),
            Err(SealedKeyError::NotRecoveryKey)
        ));
        Ok(())
    }

    #[test]
    fn a_key_that_someone_else_put_in_the_database_is_refused() -> Result<()> {
        let (server, recovery, thief) = (person()?, person()?, person()?);
        // They know the public key of the server, so they can seal a key of their own for it.
        let (forged, _) = SealedKey::generate(&thief.opens, &server.public)?;
        assert!(forged.unseal(&server.opens).is_ok());
        assert!(matches!(
            forged.open(&server.opens),
            Err(SealedKeyError::OtherServer)
        ));

        let (real, _) = SealedKey::generate(&server.opens, &recovery.public)?;
        let mixed = SealedKey {
            sealed: forged.sealed,
            proof: real.proof,
        };
        assert!(matches!(
            mixed.open(&server.opens),
            Err(SealedKeyError::OtherServer)
        ));
        Ok(())
    }

    #[test]
    fn a_replaced_key_opens_nothing_new() -> Result<()> {
        let (old, recovery, new) = (person()?, person()?, person()?);
        let (before, _) = SealedKey::generate(&old.opens, &recovery.public)?;
        let (after, _) = before
            .open(&old.opens)?
            .reseal(&new.opens, &recovery.public)?;
        assert!(matches!(
            after.unseal(&old.opens),
            Err(SealedKeyError::CannotOpen(_))
        ));
        Ok(())
    }

    #[test]
    fn the_server_key_and_the_recovery_key_are_two_keys() -> Result<()> {
        let (server, recovery) = (person()?, person()?);
        assert!(matches!(
            SealedKey::generate(&server.opens, &server.public),
            Err(SealedKeyError::SameKey)
        ));
        let (one, two) = (new_identity()?.0, new_identity()?.0);
        let both = format!("{}\n{}", one.as_ref().expose(), two.as_ref().expose());
        let both = AgeIdentities::parse(&both.as_str().into(), ClassicalKeys::Refused)?;
        assert!(matches!(
            SealedKey::generate(&both, &recovery.public),
            Err(SealedKeyError::ServerKeys(2))
        ));
        Ok(())
    }

    #[test]
    fn a_sealed_key_that_is_too_long_is_not_read() -> Result<()> {
        let server = person()?;
        let unseal = |len| {
            let sealed = SealedKey {
                sealed: vec![0; len],
                proof: Vec::new(),
            };
            sealed.unseal(&server.opens)
        };
        assert!(matches!(
            unseal(MAX_BYTES),
            Err(SealedKeyError::Damaged(Some(_)))
        ));
        assert!(matches!(
            unseal(MAX_BYTES + 1),
            Err(SealedKeyError::Damaged(None))
        ));
        Ok(())
    }

    #[rstest]
    #[case::same_fields(
        r#"{"version":2,"created_at":"2026-12-27T00:00:00Z","recipients":[],"key":"BwcH"}"#
    )]
    #[case::other_fields(r#"{"version":2,"keys":[]}"#)]
    fn a_newer_format_is_not_called_damaged(#[case] json: &str) -> Result<()> {
        let server = person()?;
        let sealed = sealed_json(json, &server.public)?;
        let error = sealed.unseal(&server.opens).err().context("no error")?;
        assert!(
            matches!(error, SealedKeyError::UnknownFormat(2)),
            "{error:?}"
        );
        Ok(())
    }

    /// The parsers repeat what they cannot read, and here that can be the key.
    #[rstest]
    #[case::not_base64(
        r#"{"version":1,"created_at":"2026-12-27T00:00:00Z","recipients":[],"key":"SECRET*"}"#
    )]
    #[case::in_another_field(r#"{"version":1,"created_at":"SECRET","recipients":[],"key":""}"#)]
    #[case::no_version(r#"{"SECRET":1}"#)]
    fn an_error_never_shows_the_key(#[case] json: &str) -> Result<()> {
        let server = person()?;
        let sealed = sealed_json(json, &server.public)?;
        let error = sealed.unseal(&server.opens).err().context("no error")?;
        assert!(matches!(error, SealedKeyError::Damaged(None)), "{error:?}");
        Ok(())
    }
}
