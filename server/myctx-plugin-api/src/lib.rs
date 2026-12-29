//! What does every plugin have to offer?
//!
//! Never knows: Any single system.
//!
//! So far it is only how a plugin says what went wrong, and one limit.

use myctx_types::ValidationError;

/// Tags that the settings of one connection can add to a document.
pub const MAX_TAGS: usize = 20;

/// Why a plugin could not do its work. People and assistants see the texts, except the one of `Other`.
#[derive(Debug, thiserror::Error)]
pub enum PluginError {
    /// What somebody entered or asked for cannot work.
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Validation(#[from] ValidationError),
    /// The other system does not answer, refuses the login, or its answer makes no sense.
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    NotFound(String),
    /// The other system changed since it was asked before.
    #[error("{0}")]
    Changed(String),
    #[error("{0}")]
    TooLarge(String),
    /// The other system sent another kind of file than it said.
    #[error("{0}")]
    WrongFile(String),
    /// Anything else, with its causes.
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;

    use super::*;

    /// The sync saves this text, and a person sees it at the connection.
    #[test]
    fn an_error_with_causes_shows_each_of_them_once() -> anyhow::Result<()> {
        let failed: anyhow::Result<()> =
            Err(std::io::Error::other("connection reset")).context("login failed");
        let Err(err) = failed.map_err(PluginError::from) else {
            anyhow::bail!("expected an error");
        };
        assert_eq!(err.to_string(), "login failed");
        assert_eq!(
            format!("{:#}", anyhow::Error::from(err).context("folder INBOX")),
            "folder INBOX: login failed: connection reset"
        );
        Ok(())
    }
}
