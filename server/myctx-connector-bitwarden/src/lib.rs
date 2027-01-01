//! How does this one system work?
//!
//! Never knows: Our database, records, settings, other connectors.
//!
//! [`BitwardenConnector`] reads a vault of Bitwarden or Vaultwarden. It saves nothing itself, and nothing that the caller
//! saves opens the vault:
//!
//! 1. `start` signs in with the personal API key, which opens no item, and asks the phone of the person for approval. The
//!    person compares five words.
//! 2. `poll` asks if the person answered. In between, the caller saves the sign-in that `start` returned, only encrypted.
//!    It never saves the words.
//! 3. `list` reads what the items are called, or `reveal` reads one secret. The caller deletes what it saved before, so
//!    nobody uses an approval twice. The key of the vault is gone when they return.
//!
//! What this cannot prevent: the servers do not bind an encrypted value to its item and field. So a server that was
//! taken over can put one encrypted value in the place of another, and a password into the name of an item.
//!
//! It uses the network through `myctx-net-guard`, but no files. It logs only what of a vault cannot be read, because the
//! caller gets the other items without it.
//!
//! On Vaultwarden, whoever has what `start` saved could also use its access code instead of the master password, for
//! some minutes after the approval and only from our IP address. A second factor still applies. The server of
//! Bitwarden does not allow this.

mod client;
mod connector;
mod crypto;
mod error;
#[cfg(test)]
mod fake_server;
mod items;
mod login;
mod phrase;
mod reveal;
mod sign_in;
mod totp;
mod website;

pub use connector::BitwardenConnector;
