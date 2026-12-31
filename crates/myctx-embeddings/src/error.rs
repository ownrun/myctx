//! Why there are no vectors.

use std::time::Duration;

use reqwest::StatusCode;
use serde_json::error::Category;

use crate::request::BATCH_SIZE;

/// No variant has a text, the answer, a token or the web address, which can have an account ID. This is also true for
/// the causes, so all of it can be in a log. A cause can show where a connection failed, such as the host or the names in
/// its certificate. The cause of [`Self::Token`] comes from the caller.
#[derive(Debug, thiserror::Error)]
pub enum EmbeddingError {
    #[error("an embedding request takes 1 to {BATCH_SIZE} texts, not {0}")]
    BatchSize(usize),

    #[error(transparent)]
    Token(anyhow::Error),

    #[error("the embedding provider did not answer within {0:?}")]
    Timeout(Duration),

    /// Without the web address. Only `From` makes it.
    #[error(transparent)]
    Transport(reqwest::Error),

    /// Also a redirect, because nobody follows it. The text that the provider sent with the number is left out.
    #[error("the embedding provider answered with HTTP status {0}")]
    Status(StatusCode),

    #[error("oversized embedding response")]
    Oversized,

    /// Serde can quote the answer, which may repeat the input. So this has only the position.
    #[error("invalid embedding response ({category:?} error at line {line} column {column})")]
    Unreadable {
        category: Category,
        line: usize,
        column: usize,
    },

    #[error("incomplete embedding response")]
    Incomplete,

    #[error("invalid embedding index or dimensions")]
    WrongVectors,
}

impl From<reqwest::Error> for EmbeddingError {
    fn from(error: reqwest::Error) -> Self {
        Self::Transport(error.without_url())
    }
}

impl From<serde_json::Error> for EmbeddingError {
    fn from(error: serde_json::Error) -> Self {
        Self::Unreadable {
            category: error.classify(),
            line: error.line(),
            column: error.column(),
        }
    }
}
