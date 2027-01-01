mod download;
mod files;
mod form;
pub mod links;
mod parts;
pub mod preview;
mod upload;
mod views;

use std::sync::Arc;

use axum::routing::get;
use myctx_database::ServiceError;
use myctx_database::records::quotas::UploadBudget;
use myctx_transfers::TransferError;
use myctx_types::{BlobError, QuotaResource};

pub(crate) use self::files::text_of_contents;
use crate::ConsoleState;
use crate::http::{ConsoleRouter, limited};
use crate::session::protected;

/// Pages that handle a missing sign-in themselves instead of answering `401`.
pub fn public_routes() -> ConsoleRouter {
    ConsoleRouter::new().route("/f/{id}", get(files::open_file))
}

pub fn router(state: &Arc<ConsoleState>) -> ConsoleRouter {
    let timeout = state.options.file_request_timeout;
    limited(protected(files::router(), state), 16, timeout).merge(upload::router(state, timeout))
}

fn is_body_limit(err: &(dyn std::error::Error + 'static)) -> bool {
    std::iter::successors(Some(err), |cause| cause.source())
        .any(|cause| cause.is::<http_body_util::LengthLimitError>())
}

pub(crate) fn upload_stream_error(
    budget: UploadBudget,
    maximum: u64,
    err: TransferError,
) -> TransferError {
    // The store also counts, and refuses a raw body.
    let too_large = matches!(
        err,
        TransferError::TooLarge(_) | TransferError::Store(BlobError::PayloadTooLarge(_))
    );
    if too_large && budget.file_limit(maximum) < maximum {
        return ServiceError::quota_exceeded(QuotaResource::FileBytes).into();
    }
    err
}

#[cfg(test)]
mod tests {
    use myctx_database::ErrorCode;
    use myctx_database::records::quotas::UploadBudget;
    use myctx_transfers::TransferError;
    use myctx_types::BlobError;

    use super::upload_stream_error;
    use crate::error::of_transfer;

    #[test]
    fn upload_stream_error_maps_only_quota_clamped_payload_too_large() {
        let tighter = UploadBudget::with_limits(Some(512), None);
        [
            TransferError::TooLarge("too big".to_string()),
            BlobError::PayloadTooLarge("too big".to_string()).into(),
        ]
        .into_iter()
        .for_each(|err| {
            let mapped = of_transfer(upload_stream_error(tighter, 1024, err));
            assert_eq!(mapped.code(), ErrorCode::QuotaExceeded);
            assert_eq!(mapped.public_message(), "File storage quota exceeded.");
        });

        let looser = UploadBudget::with_limits(Some(2048), None);
        let kept_limit = upload_stream_error(
            looser,
            1024,
            TransferError::TooLarge("exceeds server limit".to_string()),
        );
        assert!(matches!(
            kept_limit,
            TransferError::TooLarge(ref msg) if msg == "exceeds server limit"
        ));

        let unlimited = UploadBudget::default();
        let kept_unlimited = upload_stream_error(
            unlimited,
            1024,
            TransferError::TooLarge("exceeds server limit".to_string()),
        );
        assert!(matches!(kept_unlimited, TransferError::TooLarge(_)));

        let other = upload_stream_error(
            tighter,
            1024,
            TransferError::Invalid("bad framing".to_string()),
        );
        assert!(matches!(
            other,
            TransferError::Invalid(ref msg) if msg == "bad framing"
        ));
    }
}
