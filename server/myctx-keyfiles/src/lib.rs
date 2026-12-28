//! Can this key file be used?
//!
//! Never knows: What a key opens, which settings name the file, or who asks.
//!
//! Reads `age` private keys from a text or from a file that only its owner may read, and checks public keys.

mod identities;
mod recipient;
#[cfg(test)]
mod tests;

pub use identities::{MAX_IDENTITIES_BYTES, ParsedIdentities};
pub use recipient::{AgeRecipient, AgeRecipientError};
#[cfg(any(test, feature = "test-util"))]
pub use recipient::{test_classical_age_recipient, test_encode_bech32, test_pq_age_recipient};
