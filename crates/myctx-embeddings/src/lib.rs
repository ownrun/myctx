//! Which vectors does the model give for these texts?
//!
//! Never knows: Records, people, searches, the database or limits of use.
//!
//! A provider is whoever runs the model: Cloudflare, another company, or a program of one's own.
//!
//! The caller asks [`EmbeddingProvider::accepts_protected_inputs`] before it sends a protected text, and keeps vectors
//! only as long as [`EmbeddingProvider::model_key`] stays the same. It also gives the function that reads the file with
//! the token.
//!
//! It uses the network, to send the texts to that one provider. One on this machine is asked without a proxy. It logs
//! nothing. No error has a text, an answer, a token or an account ID.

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
pub use provider::{
    BgeM3Provider, DimensionsOutsideLimit, EmbeddingDimensions, EmbeddingProvider, Endpoint,
    EndpointError, ModelName,
};
pub use request::BATCH_SIZE;
