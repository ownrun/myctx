use uuid::Uuid;

use crate::agents::{AgentDocumentsQuery, AgentLimitsRequest};
use crate::auth::{MeResponse, UploadCapabilitiesView};
use crate::content::{PutSecretRequest, SecretRevealResponse, UpdateContentDocumentRequest};
use crate::sources::{EmailImportStatusWire, ImapTlsModeWire, SourcePayload, SyncModeWire};
use crate::{ApiErrorBody, ApiErrorEnvelope, DeletedResponse, OkResponse};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn error_envelope_roundtrips_with_optional_fields() -> TestResult {
    let env = ApiErrorEnvelope {
        error: ApiErrorBody {
            message: "Conflict".to_string(),
            code: Some("version_conflict".to_string()),
            reauth_url: None,
            details: Some(serde_json::json!({ "current_version": 4 })),
        },
        code: Some("version_conflict".to_string()),
    };
    let json = serde_json::to_string(&env)?;
    assert!(!json.contains("reauth_url"));
    let back: ApiErrorEnvelope = serde_json::from_str(&json)?;
    assert_eq!(back, env);
    Ok(())
}

#[test]
fn secret_and_source_debug_redacts_sensitive_fields() -> TestResult {
    let reveal = SecretRevealResponse {
        document_id: Uuid::now_v7(),
        space: "personal".to_string(),
        version: 1,
        latest_version: 1,
        is_historical: false,
        updated_by: "alice".to_string(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
        data: serde_json::json!({ "password": "super-secret-value" }),
    };
    let debug = format!("{reveal:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains("super-secret-value"));

    let put = PutSecretRequest {
        data: serde_json::json!({ "pin": "998877" }),
        expected_version: Some(1),
        reason: None,
    };
    let put_debug = format!("{put:?}");
    assert!(put_debug.contains("[REDACTED]"));
    assert!(!put_debug.contains("998877"));

    let src: SourcePayload = serde_json::from_value(serde_json::json!({
        "name": "Inbox",
        "password": "imap-password-123",
        "api_token": "paperless-token-456"
    }))?;
    let src_debug = format!("{src:?}");
    assert!(!src_debug.contains("imap-password-123"));
    assert!(!src_debug.contains("paperless-token-456"));
    Ok(())
}

#[test]
fn request_structs_reject_unknown_fields() {
    let bad = serde_json::from_value::<UpdateContentDocumentRequest>(serde_json::json!({
        "expected_version": 1,
        "unexpected": true
    }));
    assert!(bad.is_err());

    let bad_limits = serde_json::from_value::<AgentLimitsRequest>(serde_json::json!({
        "revision": 1,
        "selected": false,
        "files": true,
        "documents": [],
        "circles": [],
        "extra": true
    }));
    assert!(bad_limits.is_err());

    let bad_browse = serde_json::from_value::<AgentDocumentsQuery>(serde_json::json!({
        "q": "tax",
        "extra": 1
    }));
    assert!(bad_browse.is_err());
}

#[test]
fn me_response_distinguishes_signed_in_and_signed_out() -> TestResult {
    let signed_out = MeResponse::SignedOut {
        authenticated: false,
        sources_enabled: false,
        allow_secrets: true,
        oidc_display_name: "Dex".to_string(),
    };
    let json = serde_json::to_string(&signed_out)?;
    let back: MeResponse = serde_json::from_str(&json)?;
    assert_eq!(back, signed_out);

    let signed_in = MeResponse::SignedIn {
        authenticated: true,
        sources_enabled: true,
        allow_secrets: true,
        user_id: myctx_types::UserId::from_non_nil(Uuid::now_v7())?,
        user: "alice".to_string(),
        display_name: "Alice".to_string(),
        target_space: "personal".to_string(),
        csrf_token: "tok".to_string(),
        oidc_display_name: "Dex".to_string(),
        uploads: UploadCapabilitiesView {
            multipart_enabled: false,
            single_shot_enabled: true,
            upload_cutoff_bytes: 1024,
            max_blob_bytes: 4096,
        },
        defaults: None,
        sources: Vec::new(),
    };
    let in_json = serde_json::to_string(&signed_in)?;
    let in_back: MeResponse = serde_json::from_str(&in_json)?;
    assert_eq!(in_back, signed_in);
    Ok(())
}

#[test]
fn source_wire_enums_match_expected_json_values() -> TestResult {
    assert_eq!(
        serde_json::to_string(&ImapTlsModeWire::StartTls)?,
        "\"starttls\""
    );
    assert_eq!(serde_json::to_string(&SyncModeWire::Manual)?, "\"manual\"");
    assert_eq!(
        serde_json::to_string(&EmailImportStatusWire::Dismissed)?,
        "\"dismissed\""
    );
    assert_eq!(serde_json::to_string(&OkResponse::OK)?, "{\"ok\":true}");
    assert_eq!(
        serde_json::to_string(&DeletedResponse { deleted: true })?,
        "{\"deleted\":true}"
    );
    Ok(())
}
