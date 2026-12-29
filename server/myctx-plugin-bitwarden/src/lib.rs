//! How does this one system work?
//!
//! Never knows: Our database, records, settings, other plugins.
//!
//! Reads a vault of Bitwarden or Vaultwarden. Whoever uses this crate saves nothing that opens the vault:
//!
//! 1. [`start`] signs in with the personal API key, which opens no item, and asks the phone of the person for
//!    approval. The person compares five words.
//! 2. [`SignIn::poll`] asks if the person answered. The [`SignIn`] waits as bytes in between. Save them encrypted.
//! 3. [`list_items`] reads what the items are called, or [`reveal`] reads one secret. Both use up the approval, and
//!    the key of the vault is gone when they return. Delete the saved [`SignIn`] before, so nobody uses it twice.
//!
//! [`BitwardenPlugin`] offers this to the server.
//!
//! What this cannot prevent: the servers do not bind an encrypted value to its item and field. So a server that was
//! taken over can put one encrypted value in the place of another, and a password into the name of an item.
//!
//! On Vaultwarden, whoever has a saved [`SignIn`] could also use its access code instead of the master password, for
//! some minutes after the approval and only from our IP address. A second factor still applies. The server of
//! Bitwarden does not allow this.

mod client;
mod crypto;
mod error;
mod items;
mod phrase;
mod plugin;
mod reveal;
mod sign_in;
#[cfg(test)]
mod tests;
mod totp;
mod website;

pub use client::{ApiKey, Login};
pub use crypto::CryptoError;
pub use error::Error;
pub use items::list_items;
pub use plugin::BitwardenPlugin;
pub use reveal::{Secret, Target, reveal};
pub use sign_in::{Answer, ApprovedKey, SignIn, Started, check_login, start};
pub use totp::{OneTimeCode, TotpError};
