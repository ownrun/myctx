use myctx_caller::ServiceError;
use myctx_plugin_api::PluginError;

/// What a person or an assistant hears when a plugin fails.
pub fn service_error(err: PluginError) -> ServiceError {
    match err {
        PluginError::Invalid(message) | PluginError::Refused(message) => {
            ServiceError::Invalid(message)
        }
        PluginError::Validation(err) => ServiceError::Validation(err),
        PluginError::Unavailable(failure) => {
            // The person sees only the text, without the causes.
            tracing::warn!(error = %format!("{:#}", failure.error), "a plugin could not use the other system");
            ServiceError::PluginFailed(failure.to_string())
        }
        PluginError::NotFound => ServiceError::NotFound(err.to_string()),
        PluginError::Changed(message) => ServiceError::Conflict(message),
        PluginError::TooLarge(message) => ServiceError::TooLarge(message),
        PluginError::WrongFile(message) => ServiceError::Unusable(message),
        PluginError::Other(err) => ServiceError::Internal(err),
    }
}

#[cfg(test)]
mod tests {
    use std::mem::discriminant;

    use myctx_plugin_api::Reason;

    use super::*;

    #[test]
    fn a_failure_of_a_plugin_keeps_its_code_and_text() {
        let text = || "what happened".to_string();
        [
            (PluginError::Invalid(text()), ServiceError::Invalid(text())),
            (PluginError::Refused(text()), ServiceError::Invalid(text())),
            (
                PluginError::NotFound,
                ServiceError::NotFound(PluginError::NotFound.to_string()),
            ),
            (
                PluginError::unavailable(Reason::Other, text()),
                ServiceError::PluginFailed(text()),
            ),
            (PluginError::Changed(text()), ServiceError::Conflict(text())),
            (
                PluginError::TooLarge(text()),
                ServiceError::TooLarge(text()),
            ),
            (
                PluginError::WrongFile(text()),
                ServiceError::Unusable(text()),
            ),
            (
                PluginError::Other(anyhow::anyhow!(text())),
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
