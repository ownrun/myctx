use std::collections::HashSet;
use std::fmt;
use std::str::FromStr as _;

use age::secrecy::ExposeSecret as _;
use myctx_secret::SecretText;
use nutype::nutype;

use crate::{AgeRecipient, AgeRecipientError};

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum AgeIdentitiesError {
    #[error("there is no private age key (AGE-SECRET-KEY-...)")]
    Empty,
    #[error("line {line} is not a private age key (AGE-SECRET-KEY-...)")]
    NotAKey { line: usize },
    #[error("line {line} is not a valid private age key: {reason}")]
    Invalid { line: usize, reason: &'static str },
    #[error(
        "line {line} is a classical age key, but only post-quantum ones are allowed here (AGE-SECRET-KEY-PQ-1...)"
    )]
    ClassicalRefused { line: usize },
}

/// Whether classical keys (X25519) count. A quantum computer could break them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassicalKeys {
    Refused,
    Allowed,
}

/// A private post-quantum key as text (`AGE-SECRET-KEY-PQ-1...`).
#[nutype(constructor(visibility = private), derive(Debug, AsRef))]
pub struct AgePrivateKey(SecretText);

impl AgePrivateKey {
    fn from_age(identity: &age::pq::Identity) -> Self {
        Self::new(identity.to_string().expose_secret().into())
    }
}

/// Make a post-quantum key. Returns the private key and the public one that belongs to it.
pub fn new_identity() -> Result<(AgePrivateKey, AgeRecipient), AgeRecipientError> {
    let identity = age::pq::Identity::generate();
    let recipient = AgeRecipient::try_new_pq(identity.to_public().to_string())?;
    Ok((AgePrivateKey::from_age(&identity), recipient))
}

/// Private keys. `age` wipes them when they are dropped.
#[derive(Clone)]
pub struct AgeIdentities {
    pq: Vec<age::pq::Identity>,
    classical: Vec<age::x25519::Identity>,
}

impl fmt::Debug for AgeIdentities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgeIdentities")
            .field("pq_count", &self.pq.len())
            .field("classical_count", &self.classical.len())
            .finish()
    }
}

impl fmt::Display for AgeIdentities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl AgeIdentities {
    /// One key on each line. Blank lines, lines with `#` and repeated keys do not count.
    pub fn parse(
        contents: &SecretText,
        classical_keys: ClassicalKeys,
    ) -> Result<Self, AgeIdentitiesError> {
        contents.expose_to(|contents| Self::parse_lines(contents, classical_keys))
    }

    fn parse_lines(
        contents: &str,
        classical_keys: ClassicalKeys,
    ) -> Result<Self, AgeIdentitiesError> {
        // They have room for all keys. If they had to grow, they could leave an unwiped copy behind.
        let room = contents.lines().count();
        let mut pq = Vec::with_capacity(room);
        let mut classical = Vec::with_capacity(room);
        let mut seen = HashSet::new();

        (1..).zip(contents.lines()).try_for_each(|(line, text)| {
            let text = text.trim();
            if text.is_empty() || text.starts_with('#') || !seen.insert(text) {
                return Ok(());
            }

            let invalid = |reason| AgeIdentitiesError::Invalid { line, reason };
            if text.starts_with("AGE-SECRET-KEY-PQ-1") {
                pq.push(age::pq::Identity::from_str(text).map_err(invalid)?);
            } else if !text.starts_with("AGE-SECRET-KEY-1") {
                return Err(AgeIdentitiesError::NotAKey { line });
            } else if classical_keys == ClassicalKeys::Refused {
                return Err(AgeIdentitiesError::ClassicalRefused { line });
            } else {
                classical.push(age::x25519::Identity::from_str(text).map_err(invalid)?);
            }
            Ok(())
        })?;

        if pq.is_empty() && classical.is_empty() {
            return Err(AgeIdentitiesError::Empty);
        }

        Ok(Self { pq, classical })
    }

    /// The public keys, without those of classical keys.
    pub fn recipients(&self) -> Result<Vec<AgeRecipient>, AgeRecipientError> {
        self.pq
            .iter()
            .map(|identity| AgeRecipient::try_new_pq(identity.to_public().to_string()))
            .collect()
    }

    /// How many different keys there are, with the classical ones.
    pub fn count(&self) -> usize {
        self.pq.len() + self.classical.len()
    }

    /// The private keys as text, without classical ones.
    pub fn private_keys(&self) -> Vec<AgePrivateKey> {
        self.pq.iter().map(AgePrivateKey::from_age).collect()
    }

    /// All keys, to open something with `age`.
    pub fn iter(&self) -> impl Iterator<Item = &dyn age::Identity> {
        self.pq
            .iter()
            .map(|id| id as &dyn age::Identity)
            .chain(self.classical.iter().map(|id| id as &dyn age::Identity))
    }
}

#[cfg(test)]
mod tests {
    use anyhow::{Context as _, Result};
    use myctx_test_basics::test_encode_bech32;

    use super::*;

    #[test]
    fn private_keys_are_checked() -> Result<()> {
        let (first, first_public) = new_identity()?;
        let (second, second_public) = new_identity()?;
        let (first, second) = (first.as_ref().expose(), second.as_ref().expose());
        let classical = test_encode_bech32("age-secret-key-", &[0x42; 32])?.to_ascii_uppercase();

        let text = format!("# offline copy\n\n{first}\n  {second}\n{first}\n");
        let keys = AgeIdentities::parse(&text.as_str().into(), ClassicalKeys::Refused)?;
        assert_eq!(keys.count(), 2);
        assert_eq!(keys.recipients()?, [first_public, second_public]);

        let mixed = format!("{classical}\n{first}");
        let keys = AgeIdentities::parse(&mixed.as_str().into(), ClassicalKeys::Allowed)?;
        assert_eq!((keys.count(), keys.recipients()?.len()), (2, 1));

        [
            ("# nothing\n", AgeIdentitiesError::Empty),
            ("DEMO", AgeIdentitiesError::NotAKey { line: 1 }),
            (
                &format!("#\n{classical}"),
                AgeIdentitiesError::ClassicalRefused { line: 2 },
            ),
        ]
        .into_iter()
        .for_each(|(text, expected)| {
            assert_eq!(
                AgeIdentities::parse(&text.into(), ClassicalKeys::Refused).err(),
                Some(expected)
            );
        });
        Ok(())
    }

    #[test]
    fn the_lists_of_keys_do_not_grow() -> Result<()> {
        let text = (1..=5)
            .map(|number| {
                let key = |hrp| test_encode_bech32(hrp, &[number; 32]);
                Ok(format!(
                    "{}\n{}\n",
                    key("age-secret-key-pq-")?,
                    key("age-secret-key-")?
                ))
            })
            .collect::<Result<String>>()?
            .to_ascii_uppercase();
        let keys = AgeIdentities::parse(&text.as_str().into(), ClassicalKeys::Allowed)?;
        assert_eq!((keys.pq.len(), keys.classical.len()), (5, 5));
        // They have room for all ten lines. Lists that grew would have room for eight.
        assert!(keys.pq.capacity() >= 10 && keys.classical.capacity() >= 10);
        Ok(())
    }

    #[test]
    fn no_text_shows_a_private_key() -> Result<()> {
        let (secret, _public) = new_identity()?;
        let shown = format!("{secret:?}");
        let secret = secret.as_ref().expose();
        let broken = secret.get(..secret.len() - 1).context("a short key")?;

        let keys = AgeIdentities::parse(&secret.into(), ClassicalKeys::Refused)?;
        let error = AgeIdentities::parse(&broken.into(), ClassicalKeys::Refused)
            .err()
            .context("a broken key was accepted")?;
        assert!(matches!(error, AgeIdentitiesError::Invalid { line: 1, .. }));
        assert!(
            !format!("{shown} {error} {error:?} {keys:?} {keys}").contains(broken),
            "a private key is shown"
        );
        Ok(())
    }
}
