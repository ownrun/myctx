use bech32::primitives::decode::CheckedHrpstring;
use nutype::nutype;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AgeRecipientError {
    #[error("age recipient must not be empty")]
    Empty,
    #[error(
        "age secret identity (AGE-SECRET-KEY-...) is forbidden in config; use an owner-only identities file instead"
    )]
    SecretKeyInConfig,
    #[error(
        "classical X25519 age recipient is disallowed under recipient_policy = \"pq-required\""
    )]
    ClassicalDisallowed,
    #[error("invalid age recipient (expected valid Bech32 age1pq1... or age1... public key)")]
    InvalidRecipient,
}

/// BIP-173 Bech32 checksum without the 90/1023-char Bitcoin cap, matching `age` v1 & `age 0.13` PQ.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Bech32Long {}

impl bech32::Checksum for Bech32Long {
    type MidstateRepr = u32;
    type CorrectionField = <bech32::Bech32 as bech32::Checksum>::CorrectionField;
    const ROOT_GENERATOR: Self::CorrectionField = bech32::Bech32::ROOT_GENERATOR;
    const ROOT_EXPONENTS: std::ops::RangeInclusive<usize> = bech32::Bech32::ROOT_EXPONENTS;
    const CODE_LENGTH: usize = usize::MAX;
    const CHECKSUM_LENGTH: usize = bech32::Bech32::CHECKSUM_LENGTH;
    const GENERATOR_SH: [u32; 5] = bech32::Bech32::GENERATOR_SH;
    const TARGET_RESIDUE: u32 = bech32::Bech32::TARGET_RESIDUE;
}

/// Validated `age` public recipient (`age1pq1...` hybrid ML-KEM-768+X25519 or classical `age1...`),
/// strictly rejecting `AGE-SECRET-KEY-...` private identities so secret keys can never enter TOML.
#[nutype(
    sanitize(trim),
    validate(with = AgeRecipient::validate, error = AgeRecipientError),
    derive(
        Debug,
        Clone,
        PartialEq,
        Eq,
        PartialOrd,
        Ord,
        Hash,
        Display,
        AsRef,
        Deref,
        TryFrom,
        FromStr,
        Serialize,
        Deserialize,
    )
)]
pub struct AgeRecipient(String);

impl AgeRecipient {
    const X25519_PUBLIC_KEY_BYTES: usize = 32;
    const PQ_PUBLIC_KEY_BYTES: usize = 1216;

    fn validate(s: &str) -> Result<(), AgeRecipientError> {
        if s.is_empty() {
            return Err(AgeRecipientError::Empty);
        }
        if s.as_bytes()
            .get(..15)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"AGE-SECRET-KEY-"))
        {
            return Err(AgeRecipientError::SecretKeyInConfig);
        }
        match Self::decode_len(s) {
            Some((hrp, len))
                if (hrp.as_str() == "age1pq" && len == AgeRecipient::PQ_PUBLIC_KEY_BYTES)
                    || (hrp.as_str() == "age" && len == AgeRecipient::X25519_PUBLIC_KEY_BYTES) =>
            {
                Ok(())
            }
            _ => Err(AgeRecipientError::InvalidRecipient),
        }
    }

    /// Validates a strictly lowercase BIP-173 Bech32 `age` recipient string and returns `(hrp, payload_bytes)`.
    fn decode_len(s: &str) -> Option<(bech32::Hrp, usize)> {
        if s.bytes()
            .any(|b| b.is_ascii_uppercase() || b <= 0x20 || b >= 0x7f)
        {
            return None;
        }
        let parsed = CheckedHrpstring::new::<Bech32Long>(s).ok()?;
        parsed.validate_segwit_padding().ok()?;
        Some((parsed.hrp(), parsed.byte_iter().count()))
    }

    pub fn as_str(&self) -> &str {
        self.as_ref()
    }

    /// Returns `true` for hybrid post-quantum recipients (`age1pq1...`, `mlkem768x25519`).
    pub fn is_post_quantum(&self) -> bool {
        self.as_str().starts_with("age1pq1")
    }

    /// Returns `true` for legacy classical X25519 recipients (`age1...`).
    pub fn is_classical(&self) -> bool {
        !self.is_post_quantum()
    }

    /// Enforce `recipient_policy = "pq-required"`, rejecting classical X25519 recipients.
    pub fn require_post_quantum(&self) -> Result<(), AgeRecipientError> {
        if self.is_post_quantum() {
            Ok(())
        } else {
            Err(AgeRecipientError::ClassicalDisallowed)
        }
    }

    /// Parse and require a hybrid post-quantum (`age1pq1...`) recipient.
    pub fn try_new_pq(raw: impl Into<String>) -> Result<Self, AgeRecipientError> {
        let recipient = Self::try_new(raw)?;
        recipient.require_post_quantum()?;
        Ok(recipient)
    }
}

#[cfg(any(test, feature = "test-util"))]
pub fn test_encode_bech32(hrp: &str, payload: &[u8]) -> anyhow::Result<String> {
    use anyhow::Context as _;

    let hrp = bech32::Hrp::parse(hrp)
        .map_err(anyhow::Error::msg)
        .with_context(|| format!("invalid test bech32 HRP {hrp:?}"))?;
    bech32::encode_lower::<Bech32Long>(hrp, payload)
        .map_err(anyhow::Error::msg)
        .context("failed to encode test bech32 payload")
}

#[cfg(any(test, feature = "test-util"))]
pub fn test_pq_age_recipient(seed: u8) -> anyhow::Result<String> {
    let payload: [u8; AgeRecipient::PQ_PUBLIC_KEY_BYTES] =
        std::array::from_fn(|i| seed.wrapping_add((i % 251) as u8));
    test_encode_bech32("age1pq", &payload)
}

#[cfg(any(test, feature = "test-util"))]
pub fn test_classical_age_recipient(seed: u8) -> anyhow::Result<String> {
    let payload: [u8; AgeRecipient::X25519_PUBLIC_KEY_BYTES] =
        std::array::from_fn(|i| seed.wrapping_add(i as u8));
    test_encode_bech32("age", &payload)
}
