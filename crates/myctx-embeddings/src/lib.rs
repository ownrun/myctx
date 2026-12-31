//! Which vectors does the model give for these texts?
//!
//! Never knows: Records, people, searches, the database or limits of use.
//!
//! A provider is whoever runs the model: Cloudflare, another company, or a program of one's own. The caller decides which
//! texts it may have. [`EmbeddingProvider::accepts_protected_inputs`] says whether the administrator trusts it with
//! protected ones, but nothing here checks a text.
//!
//! The saved vectors are only valid for the same [`EmbeddingProvider::model_key`]. If it changes, everything has to be
//! indexed again.
//!
//! It sends HTTP requests to that one provider, never through a redirect, and to a local one never through a proxy. It
//! uses no files itself: for each request it calls the function of the caller that reads the token. It logs one line for
//! each request, with its size and time. No log and no error has a text, an answer, a token or an account ID.

mod answer;
mod check;
mod credentials;
mod embedding;
mod error;
mod provider;
mod request;

pub use check::ProviderCheck;
pub use credentials::{CloudflareAccountId, EmbeddingToken, TokenFile};
pub use embedding::Embedding;
pub use error::EmbeddingError;
pub use provider::{BgeM3Provider, EmbeddingProvider, ProviderPlace};
pub use request::BATCH_SIZE;
