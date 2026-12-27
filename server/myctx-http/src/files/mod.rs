pub mod download;
pub mod form;
pub mod headers;
pub mod links;
pub mod parts;
pub mod views;

use myctx_core::db::UploadBudget;
use myctx_core::error::AppError;
use myctx_types::QuotaResource;

fn is_body_limit(err: &(dyn std::error::Error + 'static)) -> bool {
    std::iter::successors(Some(err), |cause| cause.source())
        .any(|cause| cause.is::<http_body_util::LengthLimitError>())
}

pub(crate) fn upload_stream_error(budget: UploadBudget, maximum: u64, err: AppError) -> AppError {
    if matches!(err, AppError::PayloadTooLarge(_)) && budget.file_limit(maximum) < maximum {
        return AppError::quota_exceeded(QuotaResource::FileBytes);
    }
    err
}
