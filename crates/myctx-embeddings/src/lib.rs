//! Which vectors does the model give for these texts?
//!
//! Never knows: Records, people, searches, the database or limits of use.

mod embedding;
mod error;
mod options;
mod provider;

pub use embedding::Embedding;
pub use error::EmbeddingError;
pub use options::{
    BgeM3Host, CloudflareAccountId, EmbeddingBackend, EmbeddingToken, EncoderPlace, TokenFile,
};
pub use provider::{BATCH_SIZE, ProviderCheck, check_provider, describe, model_identity};
