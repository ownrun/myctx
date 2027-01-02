//! How does myctx make and check `age` keys and open a short armored text?
//!
//! Never knows: Files, the network, settings, the meaning of the text, or who asks.
//!
//! `age` calls a private key an identity and a public key a recipient. [`AgeIdentities`] are the private keys from
//! one text, which the caller has read. [`AgeRecipient`] is one public key.
//!
//! New keys are post-quantum. Classical keys can only open what was encrypted for them before, and only where the caller
//! allows it with [`ClassicalKeys`].
//!
//! No error, `Debug` or `Display` shows a private key. Only [`new_identity`] and [`AgeIdentities::private_keys`] give
//! one out as text, in an [`AgePrivateKey`].

mod armor;
mod identities;
mod recipient;

pub use armor::OpenError;
pub use identities::{
    AgeIdentities, AgeIdentitiesError, AgePrivateKey, ClassicalKeys, new_identity,
};
pub use recipient::{AgeRecipient, AgeRecipientError};
