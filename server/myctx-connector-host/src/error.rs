use myctx_caller::ServiceError;
use myctx_connector_api::ConnectorError;
use myctx_database::connected_accounts::originals::OriginalError;

/// What a person or an assistant hears when a connector fails.
pub fn service_error(err: ConnectorError) -> ServiceError {
    match err {
        ConnectorError::Invalid(message) | ConnectorError::Refused(message) => {
            ServiceError::Invalid(message)
        }
        ConnectorError::Validation(err) => ServiceError::Validation(err),
        ConnectorError::Unavailable(failure) => {
            // The person sees only the text, without the causes.
            tracing::warn!(error = %format!("{:#}", failure.error), "a connector could not use the other system");
            ServiceError::ConnectedAccountFailed(failure.to_string())
        }
        ConnectorError::NotFound => ServiceError::NotFound(err.to_string()),
        ConnectorError::Changed(message) => ServiceError::Conflict(message),
        ConnectorError::TooLarge(message) => ServiceError::TooLarge(message),
        ConnectorError::WrongFile(message) => ServiceError::Unusable(message),
        ConnectorError::Other(err) => ServiceError::Internal(err),
    }
}

/// An item that must look as if it does not exist gets the answer of one that does not.
pub fn original_error(err: OriginalError) -> ServiceError {
    match err {
        OriginalError::LooksMissing => service_error(ConnectorError::NotFound),
        OriginalError::Service(err) => err,
    }
}

#[cfg(test)]
mod tests {
    use std::mem::discriminant;

    use myctx_connector_api::Reason;

    use super::*;

    #[test]
    fn a_failure_of_a_connected_account_keeps_its_code_and_text() {
        let text = || "what happened".to_string();
        [
            (
                ConnectorError::Invalid(text()),
                ServiceError::Invalid(text()),
            ),
            (
                ConnectorError::Refused(text()),
                ServiceError::Invalid(text()),
            ),
            (
                ConnectorError::NotFound,
                ServiceError::NotFound(ConnectorError::NotFound.to_string()),
            ),
            (
                ConnectorError::unavailable(Reason::Other, text()),
                ServiceError::ConnectedAccountFailed(text()),
            ),
            (
                ConnectorError::Changed(text()),
                ServiceError::Conflict(text()),
            ),
            (
                ConnectorError::TooLarge(text()),
                ServiceError::TooLarge(text()),
            ),
            (
                ConnectorError::WrongFile(text()),
                ServiceError::Unusable(text()),
            ),
            (
                ConnectorError::Other(anyhow::anyhow!(text())),
                ServiceError::Internal(anyhow::anyhow!(text())),
            ),
        ]
        .into_iter()
        .for_each(|(err, expected)| {
            let err = service_error(err);
            assert_eq!(discriminant(&err), discriminant(&expected));
            assert_eq!(err.to_string(), expected.to_string());
        });
    }
}
