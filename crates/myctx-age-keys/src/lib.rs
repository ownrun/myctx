//! What is a valid `age` key, and how is one made?
//!
//! Never knows: Files, the network, settings, what a key opens, or who asks.
//!
//! It gets only text. No error and no `Debug` output contains a private key.

mod identities;
mod recipient;

pub use identities::{
    AgeIdentitiesError, ClassicalKeys, MAX_IDENTITIES_BYTES, ParsedIdentities, new_identity,
};
pub use recipient::{AgeRecipient, AgeRecipientError};
