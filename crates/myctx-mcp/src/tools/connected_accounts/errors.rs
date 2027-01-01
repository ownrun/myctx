use myctx_connector_host::ConnectedAccountError;
use myctx_database::{ErrorCode, ServiceError};

use crate::text_for_assistant;
use crate::tools::transfers::of_store;

/// What an assistant hears if the work with a connected account failed.
pub(crate) fn service_error(err: ConnectedAccountError) -> ServiceError {
    match err {
        ConnectedAccountError::Database(err) => err,
        ConnectedAccountError::Store(err) => of_store(err),
        ConnectedAccountError::Invalid(text) => ServiceError::Invalid(text),
        ConnectedAccountError::NotFound(text) => ServiceError::NotFound(text),
        ConnectedAccountError::Changed(text) => ServiceError::Conflict(text),
        ConnectedAccountError::TooLarge(text) => ServiceError::TooLarge(text),
        ConnectedAccountError::WrongFile(text) => ServiceError::Unusable(text),
        ConnectedAccountError::Failed(text) => {
            ServiceError::tool(ErrorCode::ConnectedAccountFailed, text)
        }
        ConnectedAccountError::PersonRequired => ServiceError::person_required(),
        ConnectedAccountError::Internal(err) => ServiceError::Internal(err),
    }
}

/// What an assistant hears of one mail in an answer that is no error itself. So nobody else logs its cause.
pub(super) fn text_of_one(err: ConnectedAccountError) -> String {
    let err = service_error(err);
    err.log_hidden_cause();
    text_for_assistant(&err)
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use super::*;

    #[test]
    fn an_assistant_hears_why_the_work_with_an_account_failed() {
        let text = || "test".to_owned();
        let of_database = ServiceError::LimitReached(text());
        [
            (
                ConnectedAccountError::Database(of_database),
                "too_many_requests",
                "test",
            ),
            (
                ConnectedAccountError::Store(myctx_types::BlobError::NotFound(text())),
                "not_found",
                "test",
            ),
            (
                ConnectedAccountError::Invalid(text()),
                "invalid_input",
                "test",
            ),
            (ConnectedAccountError::NotFound(text()), "not_found", "test"),
            (ConnectedAccountError::Changed(text()), "conflict", "test"),
            (
                ConnectedAccountError::TooLarge(text()),
                "invalid_input",
                "test",
            ),
            (
                ConnectedAccountError::WrongFile(text()),
                "invalid_input",
                "test",
            ),
            (
                ConnectedAccountError::Failed(text()),
                "connected_account_failed",
                "test",
            ),
            (
                ConnectedAccountError::PersonRequired,
                "person_required",
                "Only the person can do this, in the console.",
            ),
            (
                ConnectedAccountError::Internal(anyhow::anyhow!("a secret cause")),
                "internal_error",
                "An internal server error occurred.",
            ),
        ]
        .into_iter()
        .for_each(|(err, code, heard)| {
            let err = service_error(err);
            assert_eq!(
                (err.code().slug(), text_for_assistant(&err).as_str()),
                (code, heard)
            );
        });
    }

    #[test]
    fn the_cause_for_one_mail_is_only_in_the_log() -> anyhow::Result<()> {
        let (mut logs, writer) = std::io::pipe()?;
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(std::sync::Arc::new(writer))
            .finish();
        let failed = ConnectedAccountError::Internal(anyhow::anyhow!("the task stopped"));
        let heard = tracing::subscriber::with_default(subscriber, || text_of_one(failed));
        let mut log = String::new();
        logs.read_to_string(&mut log)?;
        assert_eq!(heard, "An internal server error occurred.");
        assert!(log.contains("the task stopped"), "{log}");
        Ok(())
    }
}
