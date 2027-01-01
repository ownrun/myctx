pub(super) mod downloads;
mod uploads;

use myctx_database::ServiceError;
use myctx_transfers::TransferError;
use myctx_types::BlobError;

pub(crate) use crate::tools::transfers::uploads::{create_upload_link, upload_file};

/// What an assistant hears if the store of the contents failed.
pub(super) fn of_store(err: BlobError) -> ServiceError {
    match err {
        BlobError::BadRequest(text) => ServiceError::Invalid(text),
        BlobError::Forbidden(text) => ServiceError::NotAllowed(text),
        BlobError::NotFound(text) => ServiceError::NotFound(text),
        BlobError::PayloadTooLarge(text) => ServiceError::TooLarge(text),
        BlobError::Io(err) => ServiceError::Internal(err.into()),
        BlobError::Internal(err) => ServiceError::Internal(err),
    }
}

/// What an assistant hears if a file did not get in or out.
pub(super) fn of_transfer(err: TransferError) -> ServiceError {
    match err {
        TransferError::Database(err) => err,
        TransferError::Store(err) => of_store(err),
        TransferError::Invalid(text)
        | TransferError::Interrupted(text)
        | TransferError::WrongFileType(text) => ServiceError::Invalid(text),
        TransferError::NotFound(text) | TransferError::Ended(text) => ServiceError::NotFound(text),
        TransferError::Conflict(text) => ServiceError::Conflict(text),
        TransferError::TooLarge(text) => ServiceError::TooLarge(text),
        TransferError::LimitReached(text) => ServiceError::LimitReached(text),
        TransferError::Unavailable(text) => ServiceError::Unavailable(text),
        TransferError::Internal(err) => ServiceError::Internal(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text_for_assistant;

    #[test]
    fn an_assistant_hears_why_a_file_did_not_get_in_or_out() {
        const HIDDEN: &str = "An internal server error occurred.";
        let cases: [(TransferError, &str, &str); 17] = [
            (
                ServiceError::Conflict("test".into()).into(),
                "conflict",
                "test",
            ),
            (
                BlobError::BadRequest("test".into()).into(),
                "invalid_input",
                "test",
            ),
            (
                BlobError::Forbidden("test".into()).into(),
                "space_access_denied",
                "test",
            ),
            (
                BlobError::NotFound("test".into()).into(),
                "not_found",
                "test",
            ),
            (
                BlobError::PayloadTooLarge("test".into()).into(),
                "invalid_input",
                "test",
            ),
            (
                BlobError::Io(std::io::Error::other("a secret")).into(),
                "internal_error",
                HIDDEN,
            ),
            (
                BlobError::Internal(anyhow::anyhow!("a secret")).into(),
                "internal_error",
                HIDDEN,
            ),
            (
                TransferError::Invalid("test".into()),
                "invalid_input",
                "test",
            ),
            (TransferError::NotFound("test".into()), "not_found", "test"),
            (TransferError::Ended("test".into()), "not_found", "test"),
            (TransferError::Conflict("test".into()), "conflict", "test"),
            (
                TransferError::TooLarge("test".into()),
                "invalid_input",
                "test",
            ),
            (
                TransferError::Interrupted("test".into()),
                "invalid_input",
                "test",
            ),
            (
                TransferError::WrongFileType("test".into()),
                "invalid_input",
                "test",
            ),
            (
                TransferError::LimitReached("test".into()),
                "too_many_requests",
                "test",
            ),
            (
                TransferError::Unavailable("test".into()),
                "unavailable",
                "test",
            ),
            (
                TransferError::Internal(anyhow::anyhow!("a secret")),
                "internal_error",
                HIDDEN,
            ),
        ];
        cases.into_iter().for_each(|(err, code, heard)| {
            let err = of_transfer(err);
            assert_eq!(
                (err.code().slug(), text_for_assistant(&err).as_str()),
                (code, heard)
            );
        });
    }
}
