pub mod download;
pub mod form;
pub mod headers;
pub mod links;
pub mod parts;
pub mod views;

fn is_body_limit(err: &(dyn std::error::Error + 'static)) -> bool {
    std::iter::successors(Some(err), |cause| cause.source())
        .any(|cause| cause.is::<http_body_util::LengthLimitError>())
}
