//! What is a valid `age` key, and how is one made?
//!
//! Never knows: Files, settings, what a key opens, or who asks.
//!
//! It gets only text. No error contains a key.

mod identities;
mod recipient;

pub use identities::{
    AgeIdentitiesError, ClassicalKeys, MAX_IDENTITIES_BYTES, ParsedIdentities, new_identity,
};
pub use recipient::{AgeRecipient, AgeRecipientError};
