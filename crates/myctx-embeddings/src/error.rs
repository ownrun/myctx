use anyhow::anyhow;

/// All of it can be in a log. A cause can still name the host, or the names in its certificate.
#[derive(Debug, thiserror::Error)]
pub enum EmbeddingError {
    #[error("the embedding provider did not answer in time")]
    Timeout,

    // No `#[from]`: the causes below must lose their private parts first.
    #[error(transparent)]
    Failed(anyhow::Error),
}

impl From<reqwest::Error> for EmbeddingError {
    fn from(error: reqwest::Error) -> Self {
        // The system can give up on a connection before our deadline.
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
        Self::Failed(anyhow!(
            "invalid embedding response ({:?} error at line {} column {})",
            error.classify(),
            error.line(),
            error.column()
        ))
    }
}
