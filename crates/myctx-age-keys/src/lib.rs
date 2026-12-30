//! What is a valid `age` key, and how is one made?
//!
//! Never knows: Files, the network, settings, what a key opens, or who asks.
//!
//! `age` calls a private key an identity and a public key a recipient. [`ParsedIdentities`] are the private keys from
//! one text, which the caller has read. [`AgeRecipient`] is one public key.
//!
//! New keys are post-quantum. Classical keys can only open what was encrypted for them before, and only where the caller
//! allows it with [`ClassicalKeys`].
//!
//! No error, `Debug` or `Display` shows a private key. Only [`new_identity`] and [`ParsedIdentities::secrets`] give one
//! out as text, in a `SecretString`.

mod identities;
mod recipient;

pub use identities::{
    AgeIdentitiesError, ClassicalKeys, MAX_IDENTITIES_BYTES, ParsedIdentities, new_identity,
};
pub use recipient::{AgeRecipient, AgeRecipientError};
