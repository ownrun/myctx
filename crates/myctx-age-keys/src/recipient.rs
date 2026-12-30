use std::str::FromStr as _;

use bech32::Bech32;
use bech32::primitives::decode::CheckedHrpstring;
use nutype::nutype;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum AgeRecipientError {
    #[error("there is no public age key (age1pq1...)")]
    Empty,
    #[error(
        "this is a private age key (AGE-SECRET-KEY-...), but a public one is needed. Keep the private key secret"
    )]
    PrivateKey,
    #[error("this is not a valid public age key (age1pq1..., or age1... for a classical one)")]
    Invalid,
    #[error(
        "this is a classical age key, but only post-quantum ones are allowed here (age1pq1...)"
    )]
    ClassicalRefused,
}

const PQ_PREFIX: &str = "age1pq1";

/// A public key, post-quantum (`age1pq1...`, ML-KEM-768 and X25519) or classical (`age1...`, X25519).
#[nutype(
    sanitize(trim),
    validate(with = AgeRecipient::validate, error = AgeRecipientError),
    derive(
        Debug,
        Clone,
        PartialEq,
        Eq,
        Display,
        AsRef,
        FromStr,
        Serialize,
        Deserialize,
    )
)]
pub struct AgeRecipient(String);

impl AgeRecipient {
    fn validate(s: &str) -> Result<(), AgeRecipientError> {
        if s.is_empty() {
            return Err(AgeRecipientError::Empty);
        }
        if s.as_bytes()
            .get(..15)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"AGE-SECRET-KEY-"))
        {
            return Err(AgeRecipientError::PrivateKey);
        }
        let valid = if s.starts_with(PQ_PREFIX) {
            age::pq::Recipient::from_str(s).is_ok()
        } else {
            is_classical(s)
        };
        if valid {
            Ok(())
        } else {
            Err(AgeRecipientError::Invalid)
        }
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    pub fn is_post_quantum(&self) -> bool {
        self.as_str().starts_with(PQ_PREFIX)
    }

    /// To encrypt for this key with `age`. Refuses a classical key.
    pub fn to_age(&self) -> Result<age::pq::Recipient, AgeRecipientError> {
        if !self.is_post_quantum() {
            return Err(AgeRecipientError::ClassicalRefused);
        }
        age::pq::Recipient::from_str(self.as_str()).map_err(|_reason| AgeRecipientError::Invalid)
    }

    /// Like `try_new`, but refuses classical keys.
    pub fn try_new_pq(raw: impl Into<String>) -> Result<Self, AgeRecipientError> {
        let recipient = Self::try_new(raw)?;
        if !recipient.is_post_quantum() {
            return Err(AgeRecipientError::ClassicalRefused);
        }
        Ok(recipient)
    }
}

/// `age` reads these only with its feature `legacy`, which would also let us encrypt for them.
fn is_classical(s: &str) -> bool {
    CheckedHrpstring::new::<Bech32>(s).is_ok_and(|key| {
        key.hrp().as_str() == "age"
            && key.validate_segwit_padding().is_ok()
            && key.byte_iter().count() == 32
    })
}

#[cfg(test)]
mod tests {
    use anyhow::{Context as _, Result};
    use myctx_test_basics::{test_encode_bech32, test_pq_age_recipient};
    use secrecy::ExposeSecret as _;
    use serde::Deserialize as _;
    use serde_json::Value;

    use super::*;
    use crate::new_identity;

    const CLASSICAL_PUBLIC: &str = "age1pyhcel9ehjhzuztkfgh0aepk8ld627m2403x2qfts9s3dad5gqjscvjkxu";

    #[test]
    fn public_keys_are_checked() -> Result<()> {
        let classical = AgeRecipient::try_new(format!("  {CLASSICAL_PUBLIC}  "))?;
        assert_eq!(classical.as_str(), CLASSICAL_PUBLIC);
        assert!(!classical.is_post_quantum());
        assert_eq!(
            AgeRecipient::try_new_pq(CLASSICAL_PUBLIC),
            Err(AgeRecipientError::ClassicalRefused)
        );

        let public = test_pq_age_recipient(0x42)?;
        assert_eq!(public.len(), 1959);
        let post_quantum = AgeRecipient::try_new_pq(&public)?;
        assert!(post_quantum.is_post_quantum());
        assert_eq!(post_quantum.to_age()?.to_string(), public);
        assert_eq!(
            classical.to_age().err(),
            Some(AgeRecipientError::ClassicalRefused)
        );

        let wrong_checksum = |key: &str| {
            let mut wrong = key.to_owned();
            let last = wrong.pop();
            wrong.push(if last == Some('q') { 'p' } else { 'q' });
            wrong
        };
        [
            ("   ", AgeRecipientError::Empty),
            (
                "AGE-SECRET-KEY-PQ-1QQQQQQQQQQQQ",
                AgeRecipientError::PrivateKey,
            ),
            (
                "age-secret-key-1qqqqqqqqqqqq",
                AgeRecipientError::PrivateKey,
            ),
        ]
        .into_iter()
        .for_each(|(text, expected)| {
            assert_eq!(AgeRecipient::try_new(text), Err(expected), "{text}");
        });
        [
            "Паспорт1234567890",
            &CLASSICAL_PUBLIC.to_ascii_uppercase(),
            &public.to_ascii_uppercase(),
            &wrong_checksum(CLASSICAL_PUBLIC),
            &wrong_checksum(&public),
            &test_encode_bech32("age", &[0x42; 31])?,
            &test_encode_bech32("other", &[0x42; 32])?,
            &test_encode_bech32("age1pq", &[0; 32])?,
            // The length is right, but no key looks like this.
            &test_encode_bech32("age1pq", &[0xff; 1216])?,
        ]
        .into_iter()
        .for_each(|text| {
            assert_eq!(
                AgeRecipient::try_new(text),
                Err(AgeRecipientError::Invalid),
                "{text}"
            );
        });
        Ok(())
    }

    #[test]
    fn a_private_key_is_refused_and_not_shown() -> Result<()> {
        let from_json = |text: &str| AgeRecipient::deserialize(Value::from(text));
        let (secret, public) = new_identity()?;
        assert_eq!(from_json(public.as_str())?, public);

        let secret = secret.expose_secret();
        assert_eq!(
            AgeRecipient::try_new(secret),
            Err(AgeRecipientError::PrivateKey)
        );
        let error = from_json(secret)
            .err()
            .context("a private key was accepted as a public one")?;
        assert!(
            !format!("{error} {error:?}").contains(secret),
            "a private key is shown"
        );
        Ok(())
    }
}
