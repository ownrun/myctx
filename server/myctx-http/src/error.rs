use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use myctx_core::error::{AppError, McpErrorCode, UploadErrorKind};
use serde_json::Value;

use crate::http_util::apply_json_security_headers;

pub trait HttpError {
    fn status_code(&self) -> StatusCode;
    fn into_response(self) -> Response;
}

impl HttpError for AppError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::Tool { code, .. } => match code {
                McpErrorCode::NotFound => StatusCode::NOT_FOUND,
                McpErrorCode::QuotaExceeded => StatusCode::TOO_MANY_REQUESTS,
                McpErrorCode::EligibilityRecheckRequired => StatusCode::UNAUTHORIZED,
                McpErrorCode::SpaceAccessDenied
                | McpErrorCode::VaultAccessDenied
                | McpErrorCode::WriteAccessDenied
                | McpErrorCode::OwnerAccessRequired
                | McpErrorCode::CannotModifyCoOwner
                | McpErrorCode::InsufficientScope
                | McpErrorCode::FreshAuthRequired
                | McpErrorCode::InviteIssuerMismatch
                | McpErrorCode::InviteEmailMismatch
                | McpErrorCode::UserDisabled => StatusCode::FORBIDDEN,
                McpErrorCode::VersionConflict
                | McpErrorCode::DocumentArchived
                | McpErrorCode::ExternalKeyConflict
                | McpErrorCode::LastOwnerProtected
                | McpErrorCode::InviteLimitExceeded
                | McpErrorCode::IdentityAlreadyLinked
                | McpErrorCode::VerifiedEmailExists
                | McpErrorCode::SecretShareConfirmationRequired => StatusCode::CONFLICT,
                McpErrorCode::InvalidInput
                | McpErrorCode::InviteInvalidOrExpired
                | McpErrorCode::LastIdentityProtected => StatusCode::BAD_REQUEST,
                McpErrorCode::QueryTimeout | McpErrorCode::LockTimeout => {
                    StatusCode::SERVICE_UNAVAILABLE
                }
                McpErrorCode::InternalError => StatusCode::INTERNAL_SERVER_ERROR,
            },
            Self::Validation(_) | Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Gone(_) => StatusCode::GONE,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::Upload { code, .. } => match code.kind() {
                UploadErrorKind::InvalidInput => StatusCode::BAD_REQUEST,
                UploadErrorKind::Conflict => StatusCode::CONFLICT,
                UploadErrorKind::LimitExceeded => StatusCode::TOO_MANY_REQUESTS,
                UploadErrorKind::ChecksumMismatch => StatusCode::UNPROCESSABLE_ENTITY,
            },
            Self::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::UnsupportedMediaType(_) => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::UnprocessableEntity(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::BadGateway(_) => StatusCode::BAD_GATEWAY,
            Self::ServiceUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Database(_) | Self::Io(_) | Self::Internal(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }

    fn into_response(self) -> Response {
        self.log_hidden_cause();
        let status = self.status_code();
        let mut resp = match self {
            Self::Upload {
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
                    for (k, v) in map {
                        if k != "code" && k != "error" {
                            body.insert(k, v);
                        }
                    }
                }
                body.insert("error".to_string(), Value::Object(err_obj));
                (status, Json(Value::Object(body))).into_response()
            }
            other => {
                let payload = other.mcp_error_payload();
                (status, Json(payload)).into_response()
            }
        };
        apply_json_security_headers(resp.headers_mut());
        resp
    }
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderValue, StatusCode, header};
    use myctx_core::error::{BlobError, UploadErrorCode};
    use myctx_core::validated::UsernameError;

    use super::*;

    #[tokio::test]
    async fn internal_causes_reach_the_log_but_not_the_response() -> anyhow::Result<()> {
        use std::io::Read as _;

        // With a single subscriber, a parallel test that logs first can disable the log line.
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
        for respond in [
            HttpError::into_response as fn(AppError) -> Response,
            crate::http::app_error_response,
        ] {
            let (mut logs, writer) = std::io::pipe()?;
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(std::sync::Arc::new(writer))
                .finish();
            let err = AppError::Internal(anyhow::anyhow!("disk 7 offline").context("blob write"));
            let resp = tracing::subscriber::with_default(subscriber, || respond(err));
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
    async fn upload_codes_preserve_the_wire_contract() -> anyhow::Result<()> {
        use UploadErrorCode::*;
        for (code, name, status, mcp_code) in [
            (
                InvalidPartNumber,
                "INVALID_PART_NUMBER",
                StatusCode::BAD_REQUEST,
                McpErrorCode::InvalidInput,
            ),
            (
                PartInFlight,
                "PART_IN_FLIGHT",
                StatusCode::CONFLICT,
                McpErrorCode::ExternalKeyConflict,
            ),
            (
                ChecksumMismatch,
                "CHECKSUM_MISMATCH",
                StatusCode::UNPROCESSABLE_ENTITY,
                McpErrorCode::InvalidInput,
            ),
            (
                TooManyOpenUploads,
                "TOO_MANY_OPEN_UPLOADS",
                StatusCode::TOO_MANY_REQUESTS,
                McpErrorCode::LockTimeout,
            ),
        ] {
            let err = AppError::upload(code, "test");
            assert_eq!(err.mcp_error_payload().error.code, mcp_code);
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
        let gone = AppError::Gone("Upload session has expired.".to_string());
        assert_eq!(gone.status_code(), StatusCode::GONE);
        let gone_resp = gone.into_response();
        assert_eq!(gone_resp.status(), StatusCode::GONE);
        assert_eq!(
            gone_resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );

        let conflict = AppError::upload_with_details(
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

        let unproc = AppError::upload(
            UploadErrorCode::ChecksumMismatch,
            "Uploaded content SHA-256 does not match expected_sha256.",
        );
        assert_eq!(unproc.status_code(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            unproc.mcp_error_payload().error.code,
            McpErrorCode::InvalidInput
        );
        Ok(())
    }

    #[test]
    fn acl_error_codes_serialize_and_map_http_status_codes() -> anyhow::Result<()> {
        let cases = [
            (
                McpErrorCode::WriteAccessDenied,
                "WRITE_ACCESS_DENIED",
                StatusCode::FORBIDDEN,
            ),
            (
                McpErrorCode::OwnerAccessRequired,
                "OWNER_ACCESS_REQUIRED",
                StatusCode::FORBIDDEN,
            ),
            (
                McpErrorCode::CannotModifyCoOwner,
                "CANNOT_MODIFY_CO_OWNER",
                StatusCode::FORBIDDEN,
            ),
            (
                McpErrorCode::LastOwnerProtected,
                "LAST_OWNER_PROTECTED",
                StatusCode::CONFLICT,
            ),
            (
                McpErrorCode::InsufficientScope,
                "INSUFFICIENT_SCOPE",
                StatusCode::FORBIDDEN,
            ),
            (
                McpErrorCode::FreshAuthRequired,
                "FRESH_AUTH_REQUIRED",
                StatusCode::FORBIDDEN,
            ),
            (
                McpErrorCode::EligibilityRecheckRequired,
                "ELIGIBILITY_RECHECK_REQUIRED",
                StatusCode::UNAUTHORIZED,
            ),
            (
                McpErrorCode::UserDisabled,
                "USER_DISABLED",
                StatusCode::FORBIDDEN,
            ),
            (
                McpErrorCode::InviteInvalidOrExpired,
                "INVITE_INVALID_OR_EXPIRED",
                StatusCode::BAD_REQUEST,
            ),
            (
                McpErrorCode::InviteIssuerMismatch,
                "INVITE_ISSUER_MISMATCH",
                StatusCode::FORBIDDEN,
            ),
            (
                McpErrorCode::InviteEmailMismatch,
                "INVITE_EMAIL_MISMATCH",
                StatusCode::FORBIDDEN,
            ),
            (
                McpErrorCode::InviteLimitExceeded,
                "INVITE_LIMIT_EXCEEDED",
                StatusCode::CONFLICT,
            ),
            (
                McpErrorCode::IdentityAlreadyLinked,
                "IDENTITY_ALREADY_LINKED",
                StatusCode::CONFLICT,
            ),
            (
                McpErrorCode::VerifiedEmailExists,
                "VERIFIED_EMAIL_EXISTS",
                StatusCode::CONFLICT,
            ),
            (
                McpErrorCode::LastIdentityProtected,
                "LAST_IDENTITY_PROTECTED",
                StatusCode::BAD_REQUEST,
            ),
        ];

        cases
            .into_iter()
            .try_for_each(|(code, wire_name, expected_status)| {
                let err = AppError::tool(code, "test");
                assert_eq!(err.status_code(), expected_status);
                let json = serde_json::to_value(err.mcp_error_payload())?;
                assert_eq!(json["error"]["code"].as_str(), Some(wire_name));
                anyhow::Ok(())
            })?;
        Ok(())
    }

    #[test]
    fn validation_errors_map_to_bad_request_and_invalid_input() -> anyhow::Result<()> {
        let err: AppError = UsernameError::Reserved("postgres".to_string()).into();
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        let payload = err.mcp_error_payload();
        assert_eq!(payload.error.code, McpErrorCode::InvalidInput);
        assert!(payload.error.message.contains("postgres"));
        Ok(())
    }

    #[test]
    fn blob_errors_convert_to_expected_app_error_status_and_mcp_code() -> anyhow::Result<()> {
        let bad_req: AppError = BlobError::BadRequest("bad blob uri".to_string()).into();
        assert!(matches!(bad_req, AppError::BadRequest(ref m) if m == "bad blob uri"));
        assert_eq!(bad_req.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(
            bad_req.mcp_error_payload().error.code,
            McpErrorCode::InvalidInput
        );

        let forbidden: AppError = BlobError::Forbidden("store read-only".to_string()).into();
        assert!(matches!(forbidden, AppError::Forbidden(ref m) if m == "store read-only"));
        assert_eq!(forbidden.status_code(), StatusCode::FORBIDDEN);
        assert_eq!(
            forbidden.mcp_error_payload().error.code,
            McpErrorCode::SpaceAccessDenied
        );

        let not_found: AppError = BlobError::NotFound("blob missing".to_string()).into();
        assert!(matches!(not_found, AppError::NotFound(ref m) if m == "blob missing"));
        assert_eq!(not_found.status_code(), StatusCode::NOT_FOUND);
        assert_eq!(
            not_found.mcp_error_payload().error.code,
            McpErrorCode::NotFound
        );

        let too_large: AppError = BlobError::PayloadTooLarge("exceeds limit".to_string()).into();
        assert!(matches!(too_large, AppError::PayloadTooLarge(ref m) if m == "exceeds limit"));
        assert_eq!(too_large.status_code(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            too_large.mcp_error_payload().error.code,
            McpErrorCode::InvalidInput
        );

        let io_err: AppError = BlobError::Io(std::io::Error::other("disk error")).into();
        assert!(matches!(io_err, AppError::Io(_)));
        assert_eq!(io_err.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            io_err.mcp_error_payload().error.code,
            McpErrorCode::InternalError
        );

        let internal: AppError = BlobError::Internal(anyhow::anyhow!("lcb2 auth failed")).into();
        assert!(matches!(internal, AppError::Internal(_)));
        assert_eq!(internal.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            internal.mcp_error_payload().error.code,
            McpErrorCode::InternalError
        );

        let parse_err: AppError = "paperless:doc/42"
            .parse::<myctx_core::types::BlobRef>()
            .err()
            .ok_or_else(|| anyhow::anyhow!("invalid blob URI must error"))?
            .into();
        assert!(matches!(parse_err, AppError::BadRequest(_)));
        assert_eq!(parse_err.status_code(), StatusCode::BAD_REQUEST);
        Ok(())
    }
}
