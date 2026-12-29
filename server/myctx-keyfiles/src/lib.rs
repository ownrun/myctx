//! Can this key file be used?
//!
//! Never knows: What a key opens, which settings name the file, or who asks.
//!
//! Reads `age` private keys from a text or from a file that only its owner may read, and checks public keys.
//! It also checks that nobody else may read the file of another key.

mod identities;
mod mode;
mod recipient;
#[cfg(test)]
mod tests;

pub use identities::{MAX_IDENTITIES_BYTES, ParsedIdentities};
pub use mode::check_owner_only_file_mode;
pub use recipient::{AgeRecipient, AgeRecipientError};
