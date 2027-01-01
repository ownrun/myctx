use myctx_connector_api::ConnectorError;
use myctx_database::ServiceError;
use myctx_database::connected_accounts::originals::OriginalError;
use myctx_types::BlobError;

/// Why the work with a connected account failed. People and assistants see the texts that a variant holds. For the other
/// variants, the web server and the tools choose what to say.
#[derive(Debug, thiserror::Error)]
pub enum ConnectedAccountError {
    #[error(transparent)]
    Database(#[from] ServiceError),
    /// The store of the contents.
    #[error(transparent)]
    Store(#[from] BlobError),
    /// What somebody entered or asked for cannot work.
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    NotFound(String),
    /// The account or the other system changed since somebody looked.
    #[error("{0}")]
    Changed(String),
    #[error("{0}")]
    TooLarge(String),
    /// The other system sent another kind of file than it said.
    #[error("{0}")]
    WrongFile(String),
    /// The other system did not do it, or nobody knows if it did.
    #[error("{0}")]
    Failed(String),
    #[error("only the person can do this")]
    PersonRequired,
    #[error("internal error")]
    Internal(#[source] anyhow::Error),
}

impl ConnectedAccountError {
    pub(crate) fn invalid(text: impl Into<String>) -> Self {
        Self::Invalid(text.into())
    }
}

impl From<ConnectorError> for ConnectedAccountError {
    fn from(err: ConnectorError) -> Self {
        match err {
            ConnectorError::Invalid(message) | ConnectorError::Refused(message) => {
                Self::Invalid(message)
            }
            ConnectorError::Validation(err) => Self::Invalid(err.to_string()),
            ConnectorError::Unavailable(failure) => {
                // The person sees only the text, without the causes.
                tracing::warn!(error = %format!("{:#}", failure.error), "a connector could not use the other system");
                Self::Failed(failure.to_string())
            }
            ConnectorError::NotFound => Self::NotFound(err.to_string()),
            ConnectorError::Changed(message) => Self::Changed(message),
            ConnectorError::TooLarge(message) => Self::TooLarge(message),
            ConnectorError::WrongFile(message) => Self::WrongFile(message),
            ConnectorError::Other(err) => Self::Internal(err),
        }
    }
}

/// An item that must look as if it does not exist gets the answer of one that does not.
impl From<OriginalError> for ConnectedAccountError {
    fn from(err: OriginalError) -> Self {
        match err {
            OriginalError::LooksMissing => ConnectorError::NotFound.into(),
            OriginalError::Service(err) => err.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::mem::discriminant;

    use myctx_connector_api::Reason;
    use myctx_types::ConnectedAccountItemError;

    use super::*;

    #[test]
    fn a_failure_of_a_connector_keeps_its_kind_and_text() {
        let text = || "what happened".to_string();
        [
            (
                ConnectorError::Invalid(text()),
                ConnectedAccountError::Invalid(text()),
            ),
            (
                ConnectorError::Refused(text()),
                ConnectedAccountError::Invalid(text()),
            ),
            (
                ConnectorError::Validation(ConnectedAccountItemError.into()),
                ConnectedAccountError::Invalid(ConnectedAccountItemError.to_string()),
            ),
            (
                ConnectorError::NotFound,
                ConnectedAccountError::NotFound(ConnectorError::NotFound.to_string()),
            ),
            (
                ConnectorError::unavailable(Reason::Other, text()),
                ConnectedAccountError::Failed(text()),
            ),
            (
                ConnectorError::Changed(text()),
                ConnectedAccountError::Changed(text()),
            ),
            (
                ConnectorError::TooLarge(text()),
                ConnectedAccountError::TooLarge(text()),
            ),
            (
                ConnectorError::WrongFile(text()),
                ConnectedAccountError::WrongFile(text()),
            ),
            (
                ConnectorError::Other(anyhow::anyhow!(text())),
                ConnectedAccountError::Internal(anyhow::anyhow!(text())),
            ),
        ]
        .into_iter()
        .for_each(|(err, expected)| {
            let err = ConnectedAccountError::from(err);
            assert_eq!(discriminant(&err), discriminant(&expected));
            assert_eq!(err.to_string(), expected.to_string());
        });
    }
}
