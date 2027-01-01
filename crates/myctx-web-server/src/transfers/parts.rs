use axum::body::{Body, HttpBody as _};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use futures_util::StreamExt as _;
use myctx_transfers::{
    FileTransfers, MultipartCaller, MultipartPartResponse, TransferError, UploadCompletion,
    UploadError,
};
use myctx_types::{UploadUuid, format_bytes};

use crate::error::HttpError as _;
use crate::transfers::is_body_limit;

pub fn completion_status(completion: UploadCompletion) -> StatusCode {
    match completion {
        UploadCompletion::Created => StatusCode::CREATED,
        UploadCompletion::AlreadyPublished => StatusCode::OK,
    }
}

/// A body may say that it is this much larger than `max_part_bytes`.
const PART_BODY_LIMIT_SLACK_BYTES: u64 = 64 * 1024;

/// Convert a `TransferError` or `UploadError` into an HTTP `Response` for multipart endpoints,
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
/// A body that says that it is too large is refused before it is read. `myctx-transfers` counts the bytes of the others and
/// stops at the size that the part must have.
pub async fn upload_part(
    transfers: &FileTransfers,
    caller: &MultipartCaller,
    upload_id: UploadUuid,
    part_number: u32,
    body: Body,
) -> Result<MultipartPartResponse, UploadError> {
    let max_part_bytes = transfers
        .options()
        .max_part_bytes
        .saturating_add(PART_BODY_LIMIT_SLACK_BYTES);
    if let Some(exact) = body.size_hint().exact()
        && exact > max_part_bytes
    {
        return Err(TransferError::TooLarge(format!(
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

fn map_part_body_error(err: axum::Error, max_part_bytes: u64) -> TransferError {
    if is_body_limit(&err) {
        return TransferError::TooLarge(format!(
            "Part exceeds maximum allowed size of {}.",
            format_bytes(max_part_bytes)
        ));
    }
    TransferError::Interrupted(format!("Part upload stream interrupted: {err}"))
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
            TransferError::TooLarge(_)
        ));
        let interrupted = std::io::Error::other("length limit exceeded");
        assert!(matches!(
            map_part_body_error(axum::Error::new(interrupted), 1),
            TransferError::Interrupted(_)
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
        let resp = multipart_error_response(TransferError::Unavailable("retry".to_string()));
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("5")
        );
    }
}
