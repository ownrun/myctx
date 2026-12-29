use axum::body::{Body, HttpBody as _};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use futures_util::StreamExt as _;
use myctx_caller::ServiceError;
use myctx_transfers::{
    FileTransfers, MultipartCaller, MultipartPartResponse, UploadCompletion, UploadError,
    format_bytes,
};
use myctx_types::UploadUuid;

use crate::error::HttpError as _;

pub fn completion_status(completion: UploadCompletion) -> StatusCode {
    match completion {
        UploadCompletion::Created => StatusCode::CREATED,
        UploadCompletion::AlreadyPublished => StatusCode::OK,
    }
}

/// Additional framing slack above `max_proxied_plaintext_part_bytes` for the hard raw-body cap.
pub const PART_BODY_LIMIT_SLACK_BYTES: u64 = 64 * 1024;

/// Convert an `ServiceError` or `UploadError` into an HTTP `Response` for multipart endpoints,
/// appending `Retry-After: 5` on `503 Service Unavailable` responses so clients back off cleanly.
pub fn multipart_error_response(err: impl Into<UploadError>) -> Response {
    let mut resp = err.into().into_response();
    if resp.status() == StatusCode::SERVICE_UNAVAILABLE {
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
    }
    resp
}

/// `PUT .../multipart/{upload_id}/parts/{part_number}` accepting an Axum `Body`.
///
/// Enforces a hard raw-body cap of `max_proxied_plaintext_part_bytes() + 64 KiB` on the
/// incoming stream (since Axum 0.8 `DefaultBodyLimit` does not wrap raw `Body` extractors).
pub async fn upload_part(
    transfers: &FileTransfers,
    caller: &MultipartCaller,
    upload_id: UploadUuid,
    part_number: u32,
    body: Body,
) -> Result<MultipartPartResponse, UploadError> {
    let max_part_bytes = transfers
        .options()
        .max_proxied_plaintext_part_bytes()
        .saturating_add(PART_BODY_LIMIT_SLACK_BYTES);
    if let Some(exact) = body.size_hint().exact()
        && exact > max_part_bytes
    {
        return Err(ServiceError::PayloadTooLarge(format!(
            "Part payload exceeds maximum allowed size of {max_part_bytes} bytes."
        ))
        .into());
    }
    let body_stream = body
        .into_data_stream()
        .map(move |res| res.map_err(|err| map_part_body_error(err, max_part_bytes)));
    transfers
        .upload_part_stream(caller, upload_id, part_number, body_stream)
        .await
}

fn map_part_body_error(err: axum::Error, max_part_bytes: u64) -> ServiceError {
    if super::is_body_limit(&err) {
        return ServiceError::PayloadTooLarge(format!(
            "Part exceeds maximum allowed size of {}.",
            format_bytes(max_part_bytes)
        ));
    }
    ServiceError::BadRequest(format!("Part upload stream interrupted: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn part_limit_uses_the_error_cause_instead_of_the_message() -> anyhow::Result<()> {
        let Err(limit) = axum::body::to_bytes(Body::from("ab"), 1).await else {
            anyhow::bail!("expected a body limit error");
        };
        assert!(matches!(
            map_part_body_error(axum::Error::new(limit), 1),
            ServiceError::PayloadTooLarge(_)
        ));
        let interrupted = std::io::Error::other("length limit exceeded");
        assert!(matches!(
            map_part_body_error(axum::Error::new(interrupted), 1),
            ServiceError::BadRequest(_)
        ));
        Ok(())
    }

    #[test]
    fn completion_distinguishes_publication_from_retry() {
        assert_eq!(
            completion_status(UploadCompletion::Created),
            StatusCode::CREATED
        );
        assert_eq!(
            completion_status(UploadCompletion::AlreadyPublished),
            StatusCode::OK
        );
    }

    #[test]
    fn busy_part_response_includes_retry_after() {
        let resp = multipart_error_response(ServiceError::ServiceUnavailable("retry".to_string()));
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("5")
        );
    }
}
