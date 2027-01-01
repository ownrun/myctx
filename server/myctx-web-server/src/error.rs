use std::borrow::Cow;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use myctx_caller::{ErrorCode, ServiceError};
use myctx_connector_host::ConnectedAccountError;
use myctx_transfers::{UploadError, UploadErrorKind};
use serde::Serialize;
use serde_json::Value;

use crate::http_util::apply_json_security_headers;

#[derive(Debug, Serialize)]
struct HttpErrorEnvelope<'a> {
    error: HttpErrorPayload<'a>,
}

#[derive(Debug, Serialize)]
struct HttpErrorPayload<'a> {
    code: ErrorCode,
    message: Cow<'a, str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<&'a Value>,
}

pub trait HttpError {
    fn status_code(&self) -> StatusCode;
    fn into_response(self) -> Response;
}

impl HttpError for ServiceError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::Tool { code, .. } => match code {
                ErrorCode::NotFound => StatusCode::NOT_FOUND,
                ErrorCode::QuotaExceeded | ErrorCode::TooManyRequests => {
                    StatusCode::TOO_MANY_REQUESTS
                }
                ErrorCode::SpaceAccessDenied
                | ErrorCode::VaultAccessDenied
                | ErrorCode::WriteAccessDenied
                | ErrorCode::OwnerAccessRequired
                | ErrorCode::CannotModifyCoOwner
                | ErrorCode::InsufficientScope
                | ErrorCode::ApprovalRequired
                | ErrorCode::AccountNotAllowed
                | ErrorCode::RequestDenied
                | ErrorCode::InviteIssuerMismatch
                | ErrorCode::InviteEmailMismatch
                | ErrorCode::UserDisabled => StatusCode::FORBIDDEN,
                ErrorCode::VersionConflict
                | ErrorCode::PersonRequired
                | ErrorCode::RecordArchived
                | ErrorCode::ExternalKeyConflict
                | ErrorCode::Conflict
                | ErrorCode::LastOwnerProtected
                | ErrorCode::IdentityAlreadyLinked
                | ErrorCode::VerifiedEmailExists => StatusCode::CONFLICT,
                ErrorCode::InvalidInput
                | ErrorCode::InviteInvalidOrExpired
                | ErrorCode::LastIdentityProtected => StatusCode::BAD_REQUEST,
                ErrorCode::QueryTimeout | ErrorCode::LockTimeout | ErrorCode::Unavailable => {
                    StatusCode::SERVICE_UNAVAILABLE
                }
                ErrorCode::ConnectedAccountFailed => StatusCode::BAD_GATEWAY,
                ErrorCode::InternalError => StatusCode::INTERNAL_SERVER_ERROR,
            },
            Self::Validation(_) | Self::Invalid(_) => StatusCode::BAD_REQUEST,
            Self::NotAllowed(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Ended(_) => StatusCode::GONE,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::TooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::WrongFileType(_) => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::Unusable(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::LimitReached(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::Unavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Database(_) | Self::Io(_) | Self::Internal(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }

    fn into_response(self) -> Response {
        self.log_hidden_cause();
        let status = self.status_code();
        let payload = HttpErrorEnvelope {
            error: HttpErrorPayload {
                code: self.code(),
                message: self.public_message(),
                details: self.details(),
            },
        };
        let mut resp = (status, Json(payload)).into_response();
        apply_json_security_headers(resp.headers_mut());
        resp
    }
}

impl HttpError for UploadError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::Coded { code, .. } => match code.kind() {
                UploadErrorKind::InvalidInput => StatusCode::BAD_REQUEST,
                UploadErrorKind::Conflict => StatusCode::CONFLICT,
                UploadErrorKind::LimitExceeded => StatusCode::TOO_MANY_REQUESTS,
                UploadErrorKind::ChecksumMismatch => StatusCode::UNPROCESSABLE_ENTITY,
            },
            Self::App(err) => err.status_code(),
        }
    }

    fn into_response(self) -> Response {
        let status = self.status_code();
        match self {
            Self::Coded {
                code,
                message,
                details,
            } => {
                let code = serde_json::json!(code);
                let mut err_obj = serde_json::Map::new();
                err_obj.insert("code".to_string(), code.clone());
                err_obj.insert("message".to_string(), Value::String(message));
                if let Some(ref det) = details {
                    err_obj.insert("details".to_string(), det.clone());
                }

                let mut body = serde_json::Map::new();
                body.insert("code".to_string(), code);
                if let Some(Value::Object(map)) = details {
                    body.extend(map.into_iter().filter(|(k, _)| k != "code" && k != "error"));
                }
                body.insert("error".to_string(), Value::Object(err_obj));
                let mut resp = (status, Json(Value::Object(body))).into_response();
                apply_json_security_headers(resp.headers_mut());
                resp
            }
            Self::App(err) => err.into_response(),
        }
    }
}

/// The answer if the work with a connected account failed.
pub fn of_connected_account(err: ConnectedAccountError) -> ServiceError {
    match err {
        ConnectedAccountError::Database(err) => err,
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

/// Hides why somebody cannot open a record, because that tells them that it exists. They hear "not found" instead. A
/// server that is busy, or an account that is disabled, tells nothing about the record.
pub fn hide_reason<T>(found: Result<Option<T>, ServiceError>) -> Result<Option<T>, ServiceError> {
    match found {
        Err(err) if tells_about_record(err.code()) => Ok(None),
        found => found,
    }
}

fn tells_about_record(code: ErrorCode) -> bool {
    match code {
        ErrorCode::NotFound
        | ErrorCode::SpaceAccessDenied
        | ErrorCode::VaultAccessDenied
        | ErrorCode::WriteAccessDenied
        | ErrorCode::OwnerAccessRequired
        | ErrorCode::CannotModifyCoOwner
        | ErrorCode::LastOwnerProtected
        | ErrorCode::InsufficientScope
        | ErrorCode::InviteInvalidOrExpired
        | ErrorCode::InviteIssuerMismatch
        | ErrorCode::InviteEmailMismatch
        | ErrorCode::IdentityAlreadyLinked
        | ErrorCode::VerifiedEmailExists
        | ErrorCode::LastIdentityProtected
        | ErrorCode::VersionConflict
        | ErrorCode::RecordArchived
        | ErrorCode::ExternalKeyConflict
        | ErrorCode::Conflict
        | ErrorCode::ApprovalRequired
        | ErrorCode::PersonRequired
        | ErrorCode::AccountNotAllowed
        | ErrorCode::RequestDenied => true,
        ErrorCode::UserDisabled
        | ErrorCode::QuotaExceeded
        | ErrorCode::TooManyRequests
        | ErrorCode::InvalidInput
        | ErrorCode::QueryTimeout
        | ErrorCode::LockTimeout
        | ErrorCode::Unavailable
        | ErrorCode::ConnectedAccountFailed
        | ErrorCode::InternalError => false,
    }
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderValue, StatusCode, header};
    use myctx_transfers::{UploadError, UploadErrorCode};
    use myctx_types::{BlobError, UsernameError};

    use super::*;

    #[tokio::test]
    async fn internal_causes_reach_the_log_but_not_the_response() -> anyhow::Result<()> {
        use std::io::Read as _;

        // With a single subscriber, a parallel test that logs first can disable the log line.
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
        let responses = [
            HttpError::into_response as fn(ServiceError) -> Response,
            |err: ServiceError| UploadError::App(err).into_response(),
            crate::http::app_error_response,
        ];
        for (respond, on_a_stream) in responses
            .into_iter()
            .flat_map(|respond| [(respond, false), (respond, true)])
        {
            let (mut logs, writer) = std::io::pipe()?;
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(std::sync::Arc::new(writer))
                .finish();
            let cause = || anyhow::anyhow!("disk 7 offline").context("blob write");
            let err = if on_a_stream {
                ServiceError::Io(std::io::Error::other(cause()))
            } else {
                ServiceError::Internal(cause())
            };
            let resp = tracing::subscriber::with_default(subscriber, || respond(err));
            assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
            let mut logged = String::new();
            logs.read_to_string(&mut logged)?;
            assert_eq!(
                logged.matches("blob write: disk 7 offline").count(),
                1,
                "{logged}"
            );

            let body = axum::body::to_bytes(resp.into_body(), 4096).await?;
            let body = std::str::from_utf8(&body)?;
            assert!(!body.contains("disk 7"), "{body}");
            assert!(!body.contains("blob write"), "{body}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn upload_details_flattening_never_overwrites_code_or_error() -> anyhow::Result<()> {
        let err = UploadError::coded_with_details(
            UploadErrorCode::PartAlreadyUploaded,
            "Part has already been uploaded.",
            serde_json::json!({
                "code": "spoof",
                "error": "spoof",
                "next_part_number": 3,
            }),
        );
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let bytes = axum::body::to_bytes(resp.into_body(), 4096).await?;
        let json: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(json["code"].as_str(), Some("PART_ALREADY_UPLOADED"));
        assert_eq!(json["next_part_number"].as_u64(), Some(3));
        assert_eq!(
            json["error"]["code"].as_str(),
            Some("PART_ALREADY_UPLOADED")
        );
        assert_eq!(
            json["error"]["message"].as_str(),
            Some("Part has already been uploaded.")
        );
        assert_eq!(json["error"]["details"]["code"].as_str(), Some("spoof"));
        assert_eq!(json["error"]["details"]["error"].as_str(), Some("spoof"));
        assert_eq!(
            json["error"]["details"]["next_part_number"].as_u64(),
            Some(3)
        );
        Ok(())
    }

    #[tokio::test]
    async fn upload_codes_preserve_the_wire_contract() -> anyhow::Result<()> {
        use UploadErrorCode::*;
        for (code, name, status) in [
            (
                InvalidPartNumber,
                "INVALID_PART_NUMBER",
                StatusCode::BAD_REQUEST,
            ),
            (PartInFlight, "PART_IN_FLIGHT", StatusCode::CONFLICT),
            (
                ChecksumMismatch,
                "CHECKSUM_MISMATCH",
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                TooManyOpenUploads,
                "TOO_MANY_OPEN_UPLOADS",
                StatusCode::TOO_MANY_REQUESTS,
            ),
        ] {
            let err = UploadError::coded(code, "test");
            let response = err.into_response();
            assert_eq!(response.status(), status);
            let bytes = axum::body::to_bytes(response.into_body(), 4096).await?;
            let body: Value = serde_json::from_slice(&bytes)?;
            assert_eq!(
                body,
                serde_json::json!({"code":name, "error":{"code":name, "message":"test"}})
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn upload_and_gone_errors_serialize_status_headers_and_fields() -> anyhow::Result<()> {
        let gone = ServiceError::Ended("Upload session has expired.".to_string());
        assert_eq!(gone.status_code(), StatusCode::GONE);
        let gone_resp = gone.into_response();
        assert_eq!(gone_resp.status(), StatusCode::GONE);
        assert_eq!(
            gone_resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );

        let conflict = UploadError::coded_with_details(
            UploadErrorCode::PartAlreadyUploaded,
            "Part has already been uploaded.",
            serde_json::json!({ "next_part_number": 3 }),
        );
        assert_eq!(conflict.status_code(), StatusCode::CONFLICT);
        let resp = conflict.into_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS),
            Some(&HeaderValue::from_static("nosniff"))
        );
        let bytes = axum::body::to_bytes(resp.into_body(), 4096).await?;
        let json: Value = serde_json::from_slice(&bytes)?;
        assert_eq!(json["code"].as_str(), Some("PART_ALREADY_UPLOADED"));
        assert_eq!(json["next_part_number"].as_u64(), Some(3));
        assert_eq!(
            json["error"]["code"].as_str(),
            Some("PART_ALREADY_UPLOADED")
        );
        assert_eq!(
            json["error"]["message"].as_str(),
            Some("Part has already been uploaded.")
        );
        assert_eq!(
            json["error"]["details"]["next_part_number"].as_u64(),
            Some(3)
        );

        let unproc = UploadError::coded(
            UploadErrorCode::ChecksumMismatch,
            "Uploaded content SHA-256 does not match expected_sha256.",
        );
        assert_eq!(unproc.status_code(), StatusCode::UNPROCESSABLE_ENTITY);
        Ok(())
    }

    #[tokio::test]
    async fn acl_error_codes_serialize_and_map_http_status_codes() -> anyhow::Result<()> {
        let cases = [
            (ErrorCode::Conflict, "CONFLICT", StatusCode::CONFLICT),
            (
                ErrorCode::Unavailable,
                "UNAVAILABLE",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                ErrorCode::ConnectedAccountFailed,
                "CONNECTED_ACCOUNT_FAILED",
                StatusCode::BAD_GATEWAY,
            ),
            (
                ErrorCode::WriteAccessDenied,
                "WRITE_ACCESS_DENIED",
                StatusCode::FORBIDDEN,
            ),
            (
                ErrorCode::OwnerAccessRequired,
                "OWNER_ACCESS_REQUIRED",
                StatusCode::FORBIDDEN,
            ),
            (
                ErrorCode::CannotModifyCoOwner,
                "CANNOT_MODIFY_CO_OWNER",
                StatusCode::FORBIDDEN,
            ),
            (
                ErrorCode::LastOwnerProtected,
                "LAST_OWNER_PROTECTED",
                StatusCode::CONFLICT,
            ),
            (
                ErrorCode::InsufficientScope,
                "INSUFFICIENT_SCOPE",
                StatusCode::FORBIDDEN,
            ),
            (
                ErrorCode::UserDisabled,
                "USER_DISABLED",
                StatusCode::FORBIDDEN,
            ),
            (
                ErrorCode::InviteInvalidOrExpired,
                "INVITE_INVALID_OR_EXPIRED",
                StatusCode::BAD_REQUEST,
            ),
            (
                ErrorCode::InviteIssuerMismatch,
                "INVITE_ISSUER_MISMATCH",
                StatusCode::FORBIDDEN,
            ),
            (
                ErrorCode::InviteEmailMismatch,
                "INVITE_EMAIL_MISMATCH",
                StatusCode::FORBIDDEN,
            ),
            (
                ErrorCode::IdentityAlreadyLinked,
                "IDENTITY_ALREADY_LINKED",
                StatusCode::CONFLICT,
            ),
            (
                ErrorCode::VerifiedEmailExists,
                "VERIFIED_EMAIL_EXISTS",
                StatusCode::CONFLICT,
            ),
            (
                ErrorCode::LastIdentityProtected,
                "LAST_IDENTITY_PROTECTED",
                StatusCode::BAD_REQUEST,
            ),
        ];

        for (code, wire_name, expected_status) in cases {
            let err = ServiceError::tool(code, "test");
            assert_eq!(err.status_code(), expected_status);
            let resp = err.into_response();
            assert_eq!(resp.status(), expected_status);
            let bytes = axum::body::to_bytes(resp.into_body(), 4096).await?;
            let json: Value = serde_json::from_slice(&bytes)?;
            assert_eq!(json["error"]["code"].as_str(), Some(wire_name));
        }
        Ok(())
    }

    #[test]
    fn only_what_tells_nothing_about_a_record_is_said() {
        let said: Vec<_> = ErrorCode::VARIANTS
            .iter()
            .filter(|code| hide_reason::<()>(Err(ServiceError::tool(**code, "test"))).is_err())
            .map(|code| code.slug())
            .collect();
        assert_eq!(
            said,
            [
                "user_disabled",
                "quota_exceeded",
                "too_many_requests",
                "invalid_input",
                "query_timeout",
                "lock_timeout",
                "unavailable",
                "connected_account_failed",
                "internal_error"
            ]
        );
        let refused = ServiceError::NotAllowed("test".into());
        assert!(matches!(hide_reason::<()>(Err(refused)), Ok(None)));
    }

    #[test]
    fn each_failure_of_a_connected_account_has_its_status_and_code() {
        let text = || "test".to_owned();
        let of_database = ServiceError::LimitReached(text());
        [
            (
                ConnectedAccountError::Database(of_database),
                429,
                "too_many_requests",
            ),
            (ConnectedAccountError::Invalid(text()), 400, "invalid_input"),
            (ConnectedAccountError::NotFound(text()), 404, "not_found"),
            (ConnectedAccountError::Changed(text()), 409, "conflict"),
            (
                ConnectedAccountError::TooLarge(text()),
                413,
                "invalid_input",
            ),
            (
                ConnectedAccountError::WrongFile(text()),
                422,
                "invalid_input",
            ),
            (
                ConnectedAccountError::Failed(text()),
                502,
                "connected_account_failed",
            ),
            (
                ConnectedAccountError::PersonRequired,
                409,
                "person_required",
            ),
            (
                ConnectedAccountError::Internal(anyhow::anyhow!("test")),
                500,
                "internal_error",
            ),
        ]
        .into_iter()
        .for_each(|(err, status, code)| {
            let err = of_connected_account(err);
            assert_eq!(
                (err.status_code().as_u16(), err.code().slug()),
                (status, code)
            );
        });
    }

    #[test]
    fn validation_errors_map_to_bad_request_and_invalid_input() -> anyhow::Result<()> {
        let err: ServiceError = UsernameError::InvalidCharacters.into();
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(err.code(), ErrorCode::InvalidInput);
        assert!(err.public_message().contains("username"));
        Ok(())
    }

    #[test]
    fn blob_errors_convert_to_expected_app_error_status_and_error_code() -> anyhow::Result<()> {
        let bad_req: ServiceError = BlobError::BadRequest("bad blob uri".to_string()).into();
        assert!(matches!(bad_req, ServiceError::Invalid(ref m) if m == "bad blob uri"));
        assert_eq!(bad_req.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(bad_req.code(), ErrorCode::InvalidInput);

        let forbidden: ServiceError = BlobError::Forbidden("store read-only".to_string()).into();
        assert!(matches!(forbidden, ServiceError::NotAllowed(ref m) if m == "store read-only"));
        assert_eq!(forbidden.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(forbidden.code(), ErrorCode::SpaceAccessDenied);

        let not_found: ServiceError = BlobError::NotFound("blob missing".to_string()).into();
        assert!(matches!(not_found, ServiceError::NotFound(ref m) if m == "blob missing"));
        assert_eq!(not_found.status_code(), StatusCode::NOT_FOUND);
        assert_eq!(not_found.code(), ErrorCode::NotFound);

        let too_large: ServiceError =
            BlobError::PayloadTooLarge("exceeds limit".to_string()).into();
        assert!(matches!(too_large, ServiceError::TooLarge(ref m) if m == "exceeds limit"));
        assert_eq!(too_large.status_code(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(too_large.code(), ErrorCode::InvalidInput);

        let io_err: ServiceError = BlobError::Io(std::io::Error::other("disk error")).into();
        assert!(matches!(io_err, ServiceError::Io(_)));
        assert_eq!(io_err.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(io_err.code(), ErrorCode::InternalError);

        let internal: ServiceError =
            BlobError::Internal(anyhow::anyhow!("lcb2 auth failed")).into();
        assert!(matches!(internal, ServiceError::Internal(_)));
        assert_eq!(internal.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(internal.code(), ErrorCode::InternalError);

        let parse_err: ServiceError = "paperless:doc/42"
            .parse::<myctx_types::BlobRef>()
            .err()
            .ok_or_else(|| anyhow::anyhow!("invalid blob URI must error"))?
            .into();
        assert!(matches!(parse_err, ServiceError::Invalid(_)));
        assert_eq!(parse_err.status_code(), StatusCode::BAD_REQUEST);
        Ok(())
    }
}
