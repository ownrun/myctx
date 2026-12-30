//! Is this an `age` key that we can use?
//!
//! Never knows: Files, what a key opens, which settings name it, or who asks.
//!
//! Parses `age` private keys and checks public ones, only from text. `myctx-config` reads the files.

mod identities;
mod recipient;
#[cfg(test)]
mod tests;

pub use identities::{MAX_IDENTITIES_BYTES, ParsedIdentities};
pub use recipient::{AgeRecipient, AgeRecipientError};
