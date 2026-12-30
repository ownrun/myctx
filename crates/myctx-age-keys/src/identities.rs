use std::collections::HashSet;
use std::fmt;
use std::str::FromStr as _;

use secrecy::SecretString;

use crate::{AgeRecipient, AgeRecipientError};

/// The limit for the text with all private keys (RFC 0006 Section 2.1).
pub const MAX_IDENTITIES_BYTES: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum AgeIdentitiesError {
    #[error("there is no private age key (AGE-SECRET-KEY-...)")]
    Empty,
    #[error("private age keys can have at most {} KiB, but these have more", MAX_IDENTITIES_BYTES / 1024)]
    TooLarge,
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

/// Make a post-quantum key. Returns the private key and the public one that belongs to it.
pub fn new_identity() -> Result<(SecretString, AgeRecipient), AgeRecipientError> {
    let identity = age::pq::Identity::generate();
    let recipient = AgeRecipient::try_new_pq(identity.to_public().to_string())?;
    Ok((identity.to_string(), recipient))
}

/// Private keys. `age` wipes them when they are dropped.
#[derive(Clone)]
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

impl fmt::Display for ParsedIdentities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl ParsedIdentities {
    /// One key on each line. Blank lines, lines with `#` and repeated keys do not count.
    pub fn parse(
        contents: &str,
        classical_keys: ClassicalKeys,
    ) -> Result<Self, AgeIdentitiesError> {
        if contents.len() > MAX_IDENTITIES_BYTES {
            return Err(AgeIdentitiesError::TooLarge);
        }

        let mut pq = Vec::new();
        let mut classical = Vec::new();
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

    /// The private keys as text, in the same order, without classical ones.
    pub fn secrets(&self) -> Vec<SecretString> {
        self.pq.iter().map(age::pq::Identity::to_string).collect()
    }

    /// All keys, to open something with `age`.
    pub fn as_dyn_identities(&self) -> Vec<&dyn age::Identity> {
        self.pq
            .iter()
            .map(|id| id as &dyn age::Identity)
            .chain(self.classical.iter().map(|id| id as &dyn age::Identity))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use anyhow::{Context as _, Result};
    use myctx_test_basics::test_encode_bech32;
    use secrecy::ExposeSecret as _;

    use super::*;

    #[test]
    fn private_keys_are_checked() -> Result<()> {
        let (first, first_public) = new_identity()?;
        let (second, second_public) = new_identity()?;
        let (first, second) = (first.expose_secret(), second.expose_secret());
        let classical = test_encode_bech32("age-secret-key-", &[0x42; 32])?.to_ascii_uppercase();

        let text = format!("# offline copy\n\n{first}\n  {second}\n{first}\n");
        let keys = ParsedIdentities::parse(&text, ClassicalKeys::Refused)?;
        assert_eq!(keys.count(), 2);
        assert_eq!(keys.recipients()?, [first_public, second_public]);

        let mixed = format!("{classical}\n{first}");
        let keys = ParsedIdentities::parse(&mixed, ClassicalKeys::Allowed)?;
        assert_eq!((keys.count(), keys.recipients()?.len()), (2, 1));

        [
            ("# nothing\n", AgeIdentitiesError::Empty),
            (
                &"#".repeat(MAX_IDENTITIES_BYTES + 1),
                AgeIdentitiesError::TooLarge,
            ),
            ("DEMO", AgeIdentitiesError::NotAKey { line: 1 }),
            (
                &format!("#\n{classical}"),
                AgeIdentitiesError::ClassicalRefused { line: 2 },
            ),
        ]
        .into_iter()
        .for_each(|(text, expected)| {
            assert_eq!(
                ParsedIdentities::parse(text, ClassicalKeys::Refused).err(),
                Some(expected)
            );
        });
        Ok(())
    }

    #[test]
    fn no_text_shows_a_private_key() -> Result<()> {
        let (secret, _public) = new_identity()?;
        let secret = secret.expose_secret();
        let broken = secret.get(..secret.len() - 1).context("a short key")?;

        let keys = ParsedIdentities::parse(secret, ClassicalKeys::Refused)?;
        let error = ParsedIdentities::parse(broken, ClassicalKeys::Refused)
            .err()
            .context("a broken key was accepted")?;
        assert!(matches!(error, AgeIdentitiesError::Invalid { line: 1, .. }));
        assert!(
            !format!("{error} {error:?} {keys:?} {keys}").contains(broken),
            "a private key is shown"
        );
        Ok(())
    }
}
