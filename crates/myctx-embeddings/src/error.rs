//! Why there are no vectors.

use reqwest::StatusCode;

/// All of it can be in a log. A cause can still name the host, or the names in its certificate.
#[derive(Debug, thiserror::Error)]
pub enum EmbeddingError {
    #[error("the embedding provider did not answer in time")]
    Timeout,

    /// The provider does not take this request. One of the texts may be too long for the model. Some providers also say
    /// this for a wrong token, so [`try_short_text`](crate::EmbeddingProvider::try_short_text) tells which one it is.
    #[error("the embedding provider refused the texts with HTTP status {0}")]
    Refused(StatusCode),

    // No `#[from]`: the causes below must lose their private parts first.
    #[error(transparent)]
    Failed(anyhow::Error),
}

impl From<reqwest::Error> for EmbeddingError {
    fn from(error: reqwest::Error) -> Self {
        if error.is_timeout() {
            Self::Timeout
        } else {
            // The address can have an account ID.
            Self::Failed(error.without_url().into())
        }
    }
}

impl From<serde_json::Error> for EmbeddingError {
    fn from(error: serde_json::Error) -> Self {
        // Serde can quote the answer, which may repeat the input.
        Self::Failed(anyhow::anyhow!(
            "invalid embedding response ({:?} error at line {} column {})",
            error.classify(),
            error.line(),
            error.column()
        ))
    }
}
