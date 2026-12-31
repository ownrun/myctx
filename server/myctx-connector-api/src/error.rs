use std::error::Error;
use std::fmt;

use myctx_types::ValidationError;

/// Why a connector could not do its work. People and assistants see the texts, except the one of `Other`.
#[derive(Debug, thiserror::Error)]
pub enum ConnectorError {
    /// What somebody entered or asked for cannot work.
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Validation(#[from] ValidationError),
    /// The other system does not answer, refuses the login, or its answer makes no sense.
    #[error(transparent)]
    Unavailable(Failure),
    /// The other system answers, but it does not open what somebody asked for, such as a folder.
    #[error("{0}")]
    Refused(String),
    /// The mail or document is not there. The server also says this to an assistant about one that the person deleted,
    /// so a connector cannot add anything to the text.
    #[error("This mail or document was not found.")]
    NotFound,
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

impl ConnectorError {
    pub fn unavailable(reason: Reason, message: impl Into<String>) -> Self {
        Self::Unavailable(Failure {
            reason,
            error: anyhow::Error::msg(message.into()),
        })
    }
}

/// Why the other system could not be used. The text can name hosts and repeat an answer, so a chat and the list of all
/// connections show their own words for the reason instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    TimedOut,
    LoginRefused,
    Tls,
    Redirected,
    Other,
}

#[derive(Debug)]
pub struct Failure {
    pub reason: Reason,
    pub error: anyhow::Error,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.error, f)
    }
}

impl Error for Failure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.error.source()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sync saves this text, and a person sees it at the connection.
    #[test]
    fn an_error_with_causes_shows_each_of_them_once() {
        let failed = || {
            anyhow::Error::from(std::io::Error::other("connection reset")).context("login failed")
        };
        [
            ConnectorError::Other(failed()),
            ConnectorError::Unavailable(Failure {
                reason: Reason::LoginRefused,
                error: failed(),
            }),
        ]
        .into_iter()
        .for_each(|err| {
            assert_eq!(err.to_string(), "login failed");
            assert_eq!(
                format!("{:#}", anyhow::Error::from(err).context("folder INBOX")),
                "folder INBOX: login failed: connection reset"
            );
        });
    }
}
