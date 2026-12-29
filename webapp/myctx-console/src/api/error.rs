use std::fmt;

use myctx_console_api::ApiErrorEnvelope;
use myctx_console_api::access::ConfirmView;
use myctx_console_api::transfers::UploadedFileView;
use myctx_types::RecordUuid;
use serde::Deserialize as _;

/// Whether an HTTP endpoint is a pure read or can mutate server state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Read,
    Mutation,
}

/// How an in-flight transport operation terminated without producing a decoded HTTP response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    Caller,
    Timeout,
    Network,
    BodyRead,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ApiClientError {
    pub status: u16,
    pub code: Option<String>,
    pub message: String,
    pub reauth_url: Option<String>,
    pub details: Option<Box<serde_json::Value>>,
    pub retry_after: Option<Box<str>>,
    /// True when the caller deliberately cancelled this request via an `AbortSignal`.
    pub aborted: bool,
    /// True when the client's own request deadline expired before completion.
    pub timed_out: bool,
    /// True when the client cannot determine whether a server-side mutation took effect.
    pub ambiguous: bool,
}

fn is_definitive_client_rejection(status: u16) -> bool {
    (400..500).contains(&status) && status != 408 && status != 429
}

impl ApiClientError {
    pub fn local(message: impl Into<String>) -> Self {
        Self {
            status: 0,
            code: None,
            message: message.into(),
            reauth_url: None,
            details: None,
            retry_after: None,
            aborted: false,
            timed_out: false,
            ambiguous: false,
        }
    }

    pub fn version_conflict(message: impl Into<String>) -> Self {
        Self {
            status: 409,
            code: Some("version_conflict".to_string()),
            message: message.into(),
            reauth_url: None,
            details: None,
            retry_after: None,
            aborted: false,
            timed_out: false,
            ambiguous: false,
        }
    }

    pub fn caller_aborted_before_dispatch() -> Self {
        Self {
            status: 0,
            code: None,
            message: "Request aborted.".to_string(),
            reauth_url: None,
            details: None,
            retry_after: None,
            aborted: true,
            timed_out: false,
            ambiguous: false,
        }
    }

    pub fn timed_out_before_dispatch() -> Self {
        Self {
            status: 0,
            code: None,
            message: "Request timed out before dispatch.".to_string(),
            reauth_url: None,
            details: None,
            retry_after: None,
            aborted: false,
            timed_out: true,
            ambiguous: false,
        }
    }

    pub(crate) fn transport(
        effect: Effect,
        end: End,
        status_seen: Option<u16>,
        retry_after: Option<String>,
        detail: &str,
    ) -> Self {
        let status = status_seen.unwrap_or(0);
        let is_mutation = matches!(effect, Effect::Mutation);
        let definitive_rejection = status_seen.is_some_and(is_definitive_client_rejection);
        let ambiguous = is_mutation && !definitive_rejection;
        let (aborted, timed_out, message) = match end {
            End::Caller => (true, false, "Request aborted.".to_string()),
            End::Timeout => {
                let msg = if ambiguous {
                    "Request timed out (server outcome uncertain).".to_string()
                } else {
                    "Request timed out.".to_string()
                };
                (false, true, msg)
            }
            End::Network => {
                let msg = if ambiguous {
                    format!("Network error (outcome uncertain): {detail}")
                } else {
                    format!("Network error: {detail}")
                };
                (false, false, msg)
            }
            End::BodyRead => (
                false,
                false,
                format!("Failed reading response body ({status}): {detail}"),
            ),
        };
        Self {
            status,
            code: None,
            message,
            reauth_url: None,
            details: None,
            retry_after: retry_after.map(String::into_boxed_str),
            aborted,
            timed_out,
            ambiguous,
        }
    }

    pub(crate) fn decode(
        effect: Effect,
        status: u16,
        retry_after: Option<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status,
            code: None,
            message: message.into(),
            reauth_url: None,
            details: None,
            retry_after: retry_after.map(String::into_boxed_str),
            aborted: false,
            timed_out: false,
            ambiguous: matches!(effect, Effect::Mutation),
        }
    }

    pub fn is_unauthorized(&self) -> bool {
        self.status == 401
    }

    /// The record changed, or the person lost it. What the page shows is out of date.
    pub fn is_out_of_date(&self) -> bool {
        matches!(self.status, 404 | 409)
    }

    /// Returns `true` when this error requires transitioning to sign-in or fresh reauthentication:
    /// HTTP 401 Unauthorized, or HTTP 403 `fresh_auth_required` with a reauthentication URL.
    pub fn requires_auth_redirect(&self) -> bool {
        self.is_unauthorized()
            || (self.status == 403
                && self.code.as_deref() == Some("fresh_auth_required")
                && self.reauth_url.is_some())
    }

    /// What the person has to look at before the server makes this change.
    pub fn to_confirm(&self) -> Option<ConfirmView> {
        (self.status == 409 && self.code.as_deref() == Some("person_required"))
            .then(|| ConfirmView::deserialize(self.details.as_deref()?).ok())
            .flatten()
    }

    pub fn requires_sensitive_share_confirm(&self) -> bool {
        self.status == 409 && self.code.as_deref() == Some("sensitive_share_confirmation_required")
    }

    pub fn next_part_number(&self) -> Option<u32> {
        self.details
            .as_ref()
            .and_then(|d| d.get("next_part_number"))
            .and_then(serde_json::Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| n >= 1)
    }
}

impl fmt::Display for ApiClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ApiClientError {}

#[cfg(test)]
pub(crate) fn parse_api_error(status: u16, body: &str) -> ApiClientError {
    parse_api_error_for_effect(Effect::Mutation, status, body, None)
}

#[cfg(test)]
pub(crate) fn parse_api_error_with_retry_after(
    status: u16,
    body: &str,
    retry_after: Option<String>,
) -> ApiClientError {
    parse_api_error_for_effect(Effect::Mutation, status, body, retry_after)
}

pub fn parse_api_error_for_effect(
    effect: Effect,
    status: u16,
    body: &str,
    retry_after: Option<String>,
) -> ApiClientError {
    let retry_after = retry_after.map(String::into_boxed_str);
    let ambiguous = matches!(effect, Effect::Mutation) && (status == 408 || status >= 500);
    if let Ok(env) = serde_json::from_str::<ApiErrorEnvelope>(body) {
        let mut details = env.error.details;
        // Multipart conflict responses can also carry top-level `next_part_number`.
        if details
            .as_ref()
            .and_then(|d| d.get("next_part_number"))
            .is_none()
            && let Ok(serde_json::Value::Object(top)) =
                serde_json::from_str::<serde_json::Value>(body)
            && let Some(npn) = top.get("next_part_number").cloned()
        {
            let mut map = details
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default();
            map.insert("next_part_number".to_string(), npn);
            details = Some(serde_json::Value::Object(map));
        }
        return ApiClientError {
            status,
            code: env.code.or(env.error.code),
            message: env.error.message,
            reauth_url: env.error.reauth_url,
            details: details.map(Box::new),
            retry_after,
            aborted: false,
            timed_out: false,
            ambiguous,
        };
    }
    ApiClientError {
        status,
        code: None,
        message: format!("Request failed ({status})"),
        reauth_url: None,
        details: None,
        retry_after,
        aborted: false,
        timed_out: false,
        ambiguous,
    }
}

#[cfg(test)]
pub(crate) fn parse_and_validate_uploaded_file(
    status: u16,
    body: &str,
    allowed_statuses: &[u16],
    expected_document_id: Option<RecordUuid>,
    retry_after: Option<String>,
) -> Result<UploadedFileView, ApiClientError> {
    parse_and_validate_uploaded_file_for_effect(
        Effect::Mutation,
        status,
        body,
        allowed_statuses,
        expected_document_id,
        retry_after,
    )
}

pub fn parse_and_validate_uploaded_file_for_effect(
    effect: Effect,
    status: u16,
    body: &str,
    allowed_statuses: &[u16],
    expected_document_id: Option<RecordUuid>,
    retry_after: Option<String>,
) -> Result<UploadedFileView, ApiClientError> {
    if !allowed_statuses.contains(&status) {
        return Err(ApiClientError::decode(
            effect,
            status,
            retry_after,
            format!("Unexpected HTTP status ({status}) from upload endpoint."),
        ));
    }
    let parsed = serde_json::from_str::<UploadedFileView>(body).map_err(|err| {
        ApiClientError::decode(
            effect,
            status,
            retry_after.clone(),
            format!("Unexpected malformed response from upload endpoint ({status}): {err}"),
        )
    })?;
    if let Err(reason) = parsed.validate(expected_document_id) {
        return Err(ApiClientError::decode(
            effect,
            status,
            retry_after,
            reason.to_string(),
        ));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_error_classification_matrix() {
        // Pre-dispatch abort/timeout are never ambiguous even for mutations.
        let pre_abort = ApiClientError::caller_aborted_before_dispatch();
        assert!(pre_abort.aborted);
        assert!(!pre_abort.timed_out);
        assert!(!pre_abort.ambiguous);

        let pre_timeout = ApiClientError::timed_out_before_dispatch();
        assert!(!pre_timeout.aborted);
        assert!(pre_timeout.timed_out);
        assert!(!pre_timeout.ambiguous);

        // Reads are never ambiguous across transport or HTTP errors.
        [
            (End::Caller, None),
            (End::Timeout, None),
            (End::Timeout, Some(200)),
            (End::Network, None),
            (End::BodyRead, Some(200)),
        ]
        .into_iter()
        .for_each(|(end, status)| {
            let err = ApiClientError::transport(Effect::Read, end, status, None, "boom");
            assert!(!err.ambiguous, "read end={end:?} must not be ambiguous");
            assert!(!(err.aborted && err.timed_out));
        });
        assert!(
            !parse_api_error_for_effect(Effect::Read, 503, "Service Unavailable", None).ambiguous
        );
        assert!(!parse_api_error_for_effect(Effect::Read, 408, "Timeout", None).ambiguous);
        assert!(!ApiClientError::decode(Effect::Read, 200, None, "bad json").ambiguous);

        // Mutations are ambiguous on in-flight abort, timeout, network, body-read, 408, 5xx, and decode error.
        let mut_abort = ApiClientError::transport(Effect::Mutation, End::Caller, None, None, "");
        assert!(mut_abort.aborted);
        assert!(!mut_abort.timed_out);
        assert!(mut_abort.ambiguous);

        let mut_timeout_headers =
            ApiClientError::transport(Effect::Mutation, End::Timeout, None, None, "");
        assert!(!mut_timeout_headers.aborted);
        assert!(mut_timeout_headers.timed_out);
        assert!(mut_timeout_headers.ambiguous);
        assert_eq!(mut_timeout_headers.status, 0);

        let mut_timeout_body = ApiClientError::transport(
            Effect::Mutation,
            End::Timeout,
            Some(201),
            Some("3".to_string()),
            "",
        );
        assert!(!mut_timeout_body.aborted);
        assert!(mut_timeout_body.timed_out);
        assert!(mut_timeout_body.ambiguous);
        assert_eq!(mut_timeout_body.status, 201);
        assert_eq!(mut_timeout_body.retry_after.as_deref(), Some("3"));

        let mut_net =
            ApiClientError::transport(Effect::Mutation, End::Network, None, None, "offline");
        assert!(!mut_net.aborted);
        assert!(!mut_net.timed_out);
        assert!(mut_net.ambiguous);

        assert!(parse_api_error_for_effect(Effect::Mutation, 408, "Timeout", None).ambiguous);
        assert!(parse_api_error_for_effect(Effect::Mutation, 502, "Bad Gateway", None).ambiguous);
        assert!(!parse_api_error_for_effect(Effect::Mutation, 409, "Conflict", None).ambiguous);
        assert!(!parse_api_error_for_effect(Effect::Mutation, 403, "Forbidden", None).ambiguous);
        assert!(ApiClientError::decode(Effect::Mutation, 200, None, "bad json").ambiguous);

        // Definitive 4xx status headers (e.g. 413/400/403) remain non-ambiguous even if reading
        // the error body fails or times out, while 408/429/5xx/2xx stay ambiguous for mutations.
        let mut_413_body =
            ApiClientError::transport(Effect::Mutation, End::BodyRead, Some(413), None, "eof");
        assert_eq!(mut_413_body.status, 413);
        assert!(!mut_413_body.ambiguous);

        let mut_400_timeout =
            ApiClientError::transport(Effect::Mutation, End::Timeout, Some(400), None, "");
        assert!(mut_400_timeout.timed_out);
        assert!(!mut_400_timeout.ambiguous);

        let mut_500_body =
            ApiClientError::transport(Effect::Mutation, End::BodyRead, Some(500), None, "eof");
        assert!(mut_500_body.ambiguous);
    }

    #[test]
    fn parses_structured_api_error_envelope() {
        let raw = r#"{"error":{"message":"Version conflict","code":"version_conflict","details":{"current_revision":7}},"code":"version_conflict"}"#;
        let err = parse_api_error(409, raw);
        assert_eq!(err.status, 409);
        assert_eq!(err.code.as_deref(), Some("version_conflict"));
        assert_eq!(err.message, "Version conflict");
        assert!(!err.requires_sensitive_share_confirm());
        assert!(!err.ambiguous);
        assert!(!err.timed_out);
        assert!(err.details.is_some());
    }

    #[test]
    fn a_question_of_the_server_has_its_text() {
        let seen = "a".repeat(64);
        let question = |code: &str| {
            let raw = format!(
                r#"{{"error":{{"message":"Look","code":"{code}","details":{{"seen":"{seen}","title":"Give up your own access","reason":null,"records":[],"effects":["You can no longer open it."],"lasting":[],"files_left_out":[]}}}},"code":"{code}"}}"#
            );
            parse_api_error(409, &raw).to_confirm()
        };
        let look = question("person_required");
        assert_eq!(
            look.map(|look| look.change.effects),
            Some(vec!["You can no longer open it.".to_string()])
        );
        assert_eq!(question("version_conflict"), None);
    }

    #[test]
    fn parses_multipart_conflict_next_part_and_retry_after() {
        let raw = r#"{"error":{"message":"Part already uploaded","code":"PART_ALREADY_UPLOADED"},"next_part_number":4}"#;
        let err = parse_api_error_with_retry_after(409, raw, Some("5".to_string()));
        assert_eq!(err.code.as_deref(), Some("PART_ALREADY_UPLOADED"));
        assert_eq!(err.next_part_number(), Some(4));
        assert_eq!(err.retry_after.as_deref(), Some("5"));
        assert!(!err.aborted);
        assert!(!err.timed_out);
    }

    #[test]
    fn validates_uploaded_file_status_storage_checksum_and_document_id() -> anyhow::Result<()> {
        let doc_id = RecordUuid::from_non_nil(uuid::Uuid::from_u128(77))?;
        let file_id = myctx_types::RecordUuid::from_non_nil(uuid::Uuid::from_u128(88))?;
        let checksum = "a".repeat(64);
        let valid_body = format!(
            r#"{{"file_id":"{file_id}","version_id":"{file_id}","version":1,"revision":1,"document_id":"{doc_id}","space":"personal","prefix":"/","filename":"doc.pdf","description":"","mime_type":"application/pdf","size_bytes":100,"checksum":"{checksum}","storage":"blob","created_by":"alice","created_at":"2026-12-20T00:00:00Z"}}"#
        );

        assert!(
            parse_and_validate_uploaded_file(201, &valid_body, &[201], Some(doc_id), None).is_ok()
        );
        assert!(matches!(
            parse_and_validate_uploaded_file(200, &valid_body, &[201], Some(doc_id), None),
            Err(err) if err.ambiguous
        ));
        assert!(
            parse_and_validate_uploaded_file(200, &valid_body, &[200, 201], Some(doc_id), None)
                .is_ok()
        );
        assert!(matches!(
            parse_and_validate_uploaded_file(
                201,
                &valid_body,
                &[201],
                Some(RecordUuid::from_non_nil(uuid::Uuid::from_u128(99))?),
                None,
            ),
            Err(err) if err.ambiguous
        ));

        let bad_storage_body = valid_body.replace(r#""storage":"blob""#, r#""storage":"unknown""#);
        assert!(
            parse_and_validate_uploaded_file(201, &bad_storage_body, &[201], Some(doc_id), None)
                .is_err()
        );

        let missing_checksum = valid_body.replace(&format!(r#""checksum":"{checksum}","#), "");
        assert!(
            parse_and_validate_uploaded_file(201, &missing_checksum, &[201], Some(doc_id), None)
                .is_err()
        );
        let bad_checksum = valid_body.replace(&checksum, "abc123");
        assert!(
            parse_and_validate_uploaded_file(201, &bad_checksum, &[201], Some(doc_id), None)
                .is_err()
        );

        let share_raw = r#"{"error":{"message":"Confirm sharing","code":"sensitive_share_confirmation_required"},"code":"sensitive_share_confirmation_required"}"#;
        let share_err = parse_api_error(409, share_raw);
        assert!(share_err.requires_sensitive_share_confirm());
        Ok(())
    }

    #[test]
    fn falls_back_for_non_json_error_bodies() {
        let err = parse_api_error(502, "Bad Gateway");
        assert_eq!(err.status, 502);
        assert_eq!(err.code, None);
        assert_eq!(err.message, "Request failed (502)");
        assert!(err.ambiguous);
        assert!(!err.timed_out);
    }
}
