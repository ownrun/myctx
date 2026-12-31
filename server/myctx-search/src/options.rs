//! What search needs to know. The caller reads its settings, checks them and fills in these types.

use std::collections::BTreeMap;

use myctx_embeddings::EmbeddingProvider;
use myctx_types::EmbeddingProfile;
use serde::Deserialize;

/// The default finds by words only.
#[derive(Debug, Clone, Default)]
pub struct SearchOptions {
    pub mode: EmbeddingMode,
    pub profiles: BTreeMap<EmbeddingProfile, EmbeddingProvider>,
    /// Whether anybody has a limit for embeddings. PostgreSQL knows and enforces it. Without one it is not asked.
    pub limits_embeddings: bool,
}

/// When a search also goes by meaning.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EmbeddingMode {
    #[default]
    Off,
    /// Only if no word matches.
    Fallback,
    Hybrid,
}
