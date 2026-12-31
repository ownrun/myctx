use std::collections::HashSet;
use std::time::Duration;

use myctx_types::{
    AgentId, CircleAccess, CircleName, DocumentTitle, ExternalKey, LinkRelation, QuestionUuid,
    RecordPrefix, RecordTitle, RecordUuid, Sha256Hex, ShortDescription, SpaceName, UserId,
    Username,
};
use uuid::Uuid;

use crate::access::{
    AclRole, AgentLimitsRequest, AgentNameRequest, AgentRecordsQuery, AgentView,
    AnswerQuestionRequest, ApprovalTime, ChangeAccessRequest, CreateCircleRequest,
    InviteCircleMemberRequest, MoveRecordsRequest, QuestionView, RecordLevel, RecordReadView,
};
use crate::auth::{ConsoleFlashError, LinkIdentityPayload, MeResponse, UploadCapabilitiesView};
use crate::connected_accounts::{
    ConnectedAccountPayload, EmailImportStatusWire, ImapTlsModeWire, SyncModeWire,
};
use crate::records::{CreateDocumentLinkRequest, UpdateContentDocumentRequest};
use crate::search::RecordsQuery;
use crate::transfers::{FileStorageKind, MultipartInitRequest, UploadFileQuery, UploadedFileView};
use crate::{ApiErrorBody, ApiErrorEnvelope, DeletedResponse, OkResponse, endpoints};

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

/// All settings of a mailbox, as a form sends them.
fn mail_settings(folder: &str) -> Result<serde_json::Value, serde_json::Error> {
    let settings: myctx_types::MailSettings = serde_json::from_value(serde_json::json!({
        "host": "imap.example.com", "sync_mode": "manual"
    }))?;
    let mut settings = serde_json::to_value(settings)?;
    settings["folders"] = serde_json::json!([folder]);
    Ok(settings)
}

#[test]
fn connected_account_debug_redacts_sensitive_fields() -> TestResult {
    [
        serde_json::json!({ "imap": {
            "settings": mail_settings("INBOX")?,
            "login": { "username": "alice@example.com", "password": "the-secret" },
        } }),
        serde_json::json!({ "paperless": {
            "settings": {
                "base_url": "https://paperless.example.com", "default_tags": [], "include_tags": [],
                "save_pdf": false, "sync_mode": "manual"
            },
            "login": { "api_token": "the-secret" },
        } }),
        serde_json::json!({ "bitwarden": {
            "settings": { "base_url": "https://vault.example.com" },
            "login": { "email": "alice@example.com", "client_id": "the-secret", "client_secret": "the-secret" },
        } }),
    ]
    .into_iter()
    .try_for_each(|system| {
        let sent = serde_json::json!({ "name": "Mine", "enabled": true, "system": system });
        let payload: ConnectedAccountPayload = serde_json::from_value(sent)?;
        let shown = format!("{payload:?}");
        assert!(shown.contains("Mine") && !shown.contains("the-secret"), "{shown}");
        // The secret still reaches the server.
        assert!(serde_json::to_string(&payload)?.contains("the-secret"));
        Ok::<_, serde_json::Error>(())
    })?;
    Ok(())
}

#[test]
fn request_structs_reject_unknown_fields() {
    let bad = serde_json::from_value::<UpdateContentDocumentRequest>(serde_json::json!({
        "expected_revision": 1,
        "unexpected": true
    }));
    assert!(bad.is_err());

    let limits = serde_json::json!({ "revision": 1, "selected": false, "level": "edit" });
    assert!(serde_json::from_value::<AgentLimitsRequest>(limits.clone()).is_ok());
    // An open page of an older version still sends two levels.
    assert!(["documents", "files"].into_iter().all(|old| {
        let mut limits = limits.clone();
        limits[old] = serde_json::json!("edit");
        serde_json::from_value::<AgentLimitsRequest>(limits).is_err()
    }));

    let bad_browse = serde_json::from_value::<AgentRecordsQuery>(serde_json::json!({
        "q": "tax",
        "extra": 1
    }));
    assert!(bad_browse.is_err());
}

#[test]
fn me_response_distinguishes_signed_in_and_signed_out() -> TestResult {
    let signed_out = MeResponse::SignedOut {
        authenticated: false,
        connectors_enabled: false,
        oidc_display_name: "Dex".to_string(),
    };
    let json = serde_json::to_string(&signed_out)?;
    let back: MeResponse = serde_json::from_str(&json)?;
    assert_eq!(back, signed_out);

    let signed_in = MeResponse::SignedIn {
        authenticated: true,
        connectors_enabled: true,
        user_id: UserId::from_non_nil(Uuid::now_v7())?,
        user: Username::try_new("alice")?,
        display_name: myctx_types::DisplayName::try_new("Alice")?,
        target_space: SpaceName::try_new("personal")?,
        csrf_token: "tok".to_string(),
        oidc_display_name: "Dex".to_string(),
        uploads: UploadCapabilitiesView {
            multipart_enabled: false,
            single_shot_enabled: true,
            upload_cutoff_bytes: 1024,
            max_blob_bytes: 4096,
        },
        trash_days: 30,
        defaults: None,
        connected_accounts: Vec::new(),
    };
    let in_json = serde_json::to_string(&signed_in)?;
    let in_back: MeResponse = serde_json::from_str(&in_json)?;
    assert_eq!(in_back, signed_in);
    let text = format!("{signed_in:?} {signed_in}");
    assert!(!text.contains("tok"), "{text}");
    Ok(())
}

#[test]
fn connected_account_wire_enums_match_expected_json_values() -> TestResult {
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

#[test]
fn wire_nutype_fields_sanitize_and_reject_invalid_values() -> TestResult {
    let circle: CreateCircleRequest = serde_json::from_value(serde_json::json!({
        "name": "  Family-Home ",
        "description": "  Shared docs  "
    }))?;
    assert_eq!(circle.name, CircleName::try_new("family-home")?);
    assert_eq!(
        circle.description.as_ref().map(ShortDescription::as_str),
        Some("Shared docs")
    );
    assert!(
        serde_json::from_value::<CreateCircleRequest>(serde_json::json!({ "name": "BAD SPACE" }))
            .is_err()
    );

    let moved: MoveRecordsRequest = serde_json::from_value(serde_json::json!({
        "ids": [Uuid::now_v7()], "space": "  Family "
    }))?;
    assert_eq!(moved.space, SpaceName::try_new("family")?);

    let del_link: crate::records::DeleteDocumentLinkRequest =
        serde_json::from_value(serde_json::json!({
            "to_id": Uuid::now_v7(),
            "relation": "  Related_To ",
            "direction": "incoming"
        }))?;
    assert_eq!(
        del_link.direction,
        Some(crate::records::DocumentLinkDirection::Incoming)
    );
    assert!(
        serde_json::from_value::<crate::records::DeleteDocumentLinkRequest>(serde_json::json!({
            "to_id": Uuid::now_v7(),
            "relation": "related_to",
            "direction": "sideways"
        }))
        .is_err()
    );

    let hidden: crate::connected_accounts::ItemsPayload =
        serde_json::from_value(serde_json::json!({
            "items": ["  WyJhIl0  "]
        }))?;
    assert_eq!(hidden.items[0].as_str(), "WyJhIl0");
    ["   ", "a b", "WyJhIl0=", "a/b"]
        .into_iter()
        .for_each(|bad| {
            let bad = serde_json::json!({ "items": [bad] });
            assert!(
                serde_json::from_value::<crate::connected_accounts::ItemsPayload>(bad).is_err()
            );
        });

    let prefix =
        myctx_types::ConnectedAccountPrefix::from_email_external_key("email:0194F0A01111:42");
    assert_eq!(prefix.as_ref().map(|p| p.as_str()), Some("0194f0a01111"));
    assert_eq!(
        prefix.map(|p| p.email_external_key_prefix()).as_deref(),
        Some("email:0194f0a01111:")
    );
    assert!(myctx_types::ConnectedAccountPrefix::try_new("xyz").is_err());

    let renamed: AgentNameRequest = serde_json::from_value(serde_json::json!({
        "name": "  Work Bot  "
    }))?;
    assert_eq!(renamed.name.as_str(), "Work Bot");
    assert!(
        serde_json::from_value::<AgentNameRequest>(serde_json::json!({ "name": "a\nb" })).is_err()
    );

    let link: CreateDocumentLinkRequest = serde_json::from_value(serde_json::json!({
        "to_id": Uuid::now_v7(),
        "relation": " Evidence_For ",
        "note": "  Exhibit A  "
    }))?;
    assert_eq!(link.relation.as_str(), "evidence_for");
    assert_eq!(
        link.note.as_ref().map(ShortDescription::as_str),
        Some("Exhibit A")
    );

    let link_id: LinkIdentityPayload = serde_json::from_value(serde_json::json!({
        "provider_id": "  Dex "
    }))?;
    assert_eq!(link_id.provider_id.as_str(), "dex");

    let digest = "0123456789abcdef".repeat(4);
    let agent: AgentView = serde_json::from_value(serde_json::json!({
        "id": digest,
        "name": "Bot",
        "client": "dyn$1",
        "issuer": "https://idp.example.com",
        "seen": "2026-12-20T00:00:00Z",
        "revision": 1,
        "selected": false,
        "level": "read",
        "records": [],
        "circles": ["family"],
        "tokens": []
    }))?;
    assert_eq!(agent.id, AgentId::try_new(&digest)?);
    assert_eq!(agent.level, RecordLevel::Read);

    let mut question = serde_json::json!({
        "id": Uuid::now_v7(),
        "agent_id": digest,
        "agent_name": "Bot",
        "client": "dyn$1",
        "issuer": "https://idp.example.com",
        "unidentified": false,
        "why": "To compare the leases",
        "asked_at": "2026-12-20T00:00:00Z",
        "answer_until": "2026-12-21T00:00:00Z",
        "records": [{
            "id": Uuid::now_v7(),
            "kind": "file",
            "title": "lease.pdf",
            "space": "alice",
            "prefix": "Home",
            "sensitive": true,
            "archived": false,
            "asked": "read",
            "most": "edit",
            "access": { "members": [], "circles": [] }
        }]
    });
    let view: QuestionView = serde_json::from_value(question.clone())?;
    assert_eq!(view.records[0].asked, RecordLevel::Read);
    question["records"][0]["space"] = "a".repeat(64).into();
    assert!(serde_json::from_value::<QuestionView>(question).is_err());

    let invite: InviteCircleMemberRequest = serde_json::from_value(serde_json::json!({
        "member": "alice",
        "role": "owner"
    }))?;
    assert_eq!(invite.role, AclRole::Owner);
    assert!(
        serde_json::from_value::<ChangeAccessRequest>(serde_json::json!({
            "ids": [], "role": "admin"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<InviteCircleMemberRequest>(serde_json::json!({
            "member": "alice", "role": "read", "confirm_share_sensitive": true
        }))
        .is_err()
    );
    // The old names do not work any more, so that nothing is shared by mistake.
    ["access", "confirm_share_sensitive"]
        .into_iter()
        .for_each(|old| {
            let old = serde_json::json!({ "ids": [], old: null });
            assert!(serde_json::from_value::<ChangeAccessRequest>(old).is_err());
        });

    let answer = |level: &str, time: &str| {
        serde_json::from_value::<AnswerQuestionRequest>(serde_json::json!({
            "allow": [{ "id": Uuid::now_v7(), "level": level, "time": time }]
        }))
    };
    assert_eq!(
        answer("edit", "until_ended")?.allow[0].time,
        ApprovalTime::UntilEnded
    );
    assert!(answer("write", "one_day").is_err());
    assert!(answer("read", "always").is_err());

    let init: MultipartInitRequest = serde_json::from_value(serde_json::json!({
        "filename": "  scan.pdf  ",
        "total_size_bytes": 1024,
        "description": "One\ntwo",
        "details": { "tags": ["home"] },
        "expected_sha256": digest
    }))?;
    assert_eq!(init.filename.as_str(), "scan.pdf");
    assert_eq!(
        init.description.as_ref().map(|text| text.as_ref().expose()),
        Some("One\ntwo")
    );
    assert_eq!(init.details.tags, ["home"]);
    assert!(
        serde_json::from_value::<MultipartInitRequest>(serde_json::json!({
            "filename": "bad\nname.pdf",
            "total_size_bytes": 1024
        }))
        .is_err()
    );

    let uploaded: UploadedFileView = serde_json::from_value(serde_json::json!({
        "file_id": Uuid::now_v7(),
        "version_id": Uuid::now_v7(),
        "version": 1,
        "revision": 1,
        "document_id": null,
        "space": "alice",
        "prefix": "",
        "filename": "scan.pdf",
        "mime_type": "application/pdf",
        "size_bytes": 1024,
        "checksum": digest,
        "storage": "blob",
        "created_by": "alice",
        "created_at": "2026-12-20T00:00:00Z"
    }))?;
    assert_eq!(uploaded.storage, FileStorageKind::Blob);
    assert!(
        serde_json::from_value::<UploadedFileView>(serde_json::json!({
            "file_id": Uuid::now_v7(),
            "version_id": Uuid::now_v7(),
            "version": 1,
            "revision": 1,
            "document_id": null,
            "space": "alice",
            "prefix": "",
            "filename": "scan.pdf",
            "mime_type": "application/pdf",
            "size_bytes": 1024,
            "checksum": digest,
            "storage": "disk",
            "created_by": "alice",
            "created_at": "2026-12-20T00:00:00Z"
        }))
        .is_err()
    );
    Ok(())
}

#[test]
fn connected_account_feed_preview_and_import_views_deserialize_cleanly()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::connected_accounts::{
        ConnectedAccountTestResponse, EmailFeedResponse, ImportEmailOutcomeView,
        ImportEmailStatusWire, ItemPreviewView, ItemsStatusResponse,
    };

    let src_id = Uuid::now_v7();
    let doc_id = Uuid::now_v7();

    let imap_test: ConnectedAccountTestResponse =
        serde_json::from_value(serde_json::json!({ "folders": ["INBOX", "Sent"] }))?;
    assert!(
        matches!(imap_test, ConnectedAccountTestResponse::Imap(mail) if mail.folders == ["INBOX", "Sent"])
    );

    let pl_test: ConnectedAccountTestResponse = serde_json::from_value(serde_json::json!({
        "ok": true,
        "document_count": 12,
        "tags": ["tax", "medical"]
    }))?;
    assert!(
        matches!(pl_test, ConnectedAccountTestResponse::Paperless(server)
        if server.document_count == 12 && server.tags.len() == 2)
    );

    // Empty objects must not be accepted as valid test or feed responses.
    assert!(serde_json::from_value::<ConnectedAccountTestResponse>(serde_json::json!({})).is_err());
    assert!(serde_json::from_value::<EmailFeedResponse>(serde_json::json!({})).is_err());

    let feed: EmailFeedResponse = serde_json::from_value(serde_json::json!({
        "cached": false,
        "connected_accounts": [{
            "connected_account_id": src_id,
            "connected_account_name": "Personal Gmail",
            "kind": "imap",
            "folder": "INBOX",
            "ok": true,
            "error": null,
            "hit_count": 1,
            "new_count": 1
        }],
        "counts": { "new": 1, "imported": 0, "dismissed": 0, "archived": 0, "total": 1 },
        "messages": [{
            "connected_account_id": src_id,
            "connected_account_name": "Personal Gmail",
            "kind": "imap",
            "item": "WyJhIl0",
            "from": "Lee <lee@example.com>",
            "to": "alice@example.com",
            "subject": "Quarterly receipt",
            "date": "2026-12-20T10:00:00Z",
            "message_id": "<msg-1@example.com>",
            "size_bytes": 4096,
            "unseen": true,
            "has_attachments": true,
            "external_key": "email:abc",
            "import_status": "new",
            "existing_document_id": null,
            "existing_space": null,
            "thread_id": "t1",
            "thread_count": 1,
            "thread_participants": ["Lee"]
        }],
        "next_cursor": "WyJhIl0"
    }))?;
    assert_eq!(feed.messages.len(), 1);
    assert_eq!(feed.messages[0].import_status, EmailImportStatusWire::New);
    assert_eq!(feed.next_cursor.as_deref(), Some("WyJhIl0"));

    let email_prev: ItemPreviewView = serde_json::from_value(serde_json::json!({
        "kind": "imap",
        "connected_account_id": src_id,
        "connected_account_name": "Personal Gmail",
        "folder": "INBOX",
        "from": "Lee <lee@example.com>",
        "subject": "Quarterly receipt",
        "external_key": "email:abc",
        "import_status": "new",
        "body": "Hello",
        "body_total_chars": 5,
        "body_truncated": false,
        "attachments": [{
            "filename": "receipt.pdf",
            "mime_type": "application/pdf",
            "size_bytes": 1024,
            "importable": true,
            "is_inline": false
        }]
    }))?;
    assert!(matches!(email_prev, ItemPreviewView::Imap(mail) if mail.attachments.len() == 1));

    let pl_prev: ItemPreviewView = serde_json::from_value(serde_json::json!({
        "kind": "paperless",
        "connected_account_id": src_id,
        "connected_account_name": "Home Paperless",
        "title": "Clinic Bill",
        "correspondent": "City Clinic",
        "document_type": "Invoice",
        "tags": ["medical"],
        "external_key": "paperless:99",
        "external_uri": "paperless:doc/99",
        "default_save_pdf": false,
        "import_status": "new",
        "content": "OCR text",
        "content_total_chars": 8,
        "content_truncated": false
    }))?;
    assert!(matches!(pl_prev, ItemPreviewView::Paperless(scan) if scan.title == "Clinic Bill"));

    let imp: ImportEmailOutcomeView = serde_json::from_value(serde_json::json!({
        "outcome": "created",
        "document_id": doc_id,
        "space": "alice",
        "title": "Quarterly receipt",
        "external_key": "email:abc",
        "attachments_saved": 1,
        "link_added": true,
        "messages_imported": 3
    }))?;
    assert_eq!(imp.outcome, ImportEmailStatusWire::Created);
    assert_eq!(imp.messages_imported, Some(3));

    let hidden: ItemsStatusResponse =
        serde_json::from_value(serde_json::json!({ "import_statuses": ["dismissed"] }))?;
    assert_eq!(hidden.import_statuses, [EmailImportStatusWire::Dismissed]);
    Ok(())
}

#[test]
fn enum_string_and_serde_representations_stay_in_lockstep() -> Result<(), Box<dyn std::error::Error>>
{
    use std::fmt::{Debug, Display};
    use std::str::FromStr;

    use serde::Serialize;
    use serde::de::DeserializeOwned;

    use crate::connected_accounts::{ConnectorKindWire, ImportEmailStatusWire};

    fn assert_lockstep_variants<T>(variants: &[T]) -> Result<(), Box<dyn std::error::Error>>
    where
        T: Copy
            + Eq
            + Debug
            + Display
            + AsRef<str>
            + Into<&'static str>
            + FromStr
            + Serialize
            + DeserializeOwned,
        <T as FromStr>::Err: std::error::Error + 'static,
    {
        variants.iter().try_for_each(|&variant| {
            let as_ref_str = variant.as_ref();
            let into_static: &'static str = variant.into();
            assert_eq!(as_ref_str, into_static);
            assert_eq!(variant.to_string(), as_ref_str);
            assert_eq!(as_ref_str.parse::<T>()?, variant);
            let serialized = serde_json::to_value(variant)?;
            assert_eq!(
                serialized,
                serde_json::Value::String(as_ref_str.to_string())
            );
            let roundtripped: T = serde_json::from_value(serialized)?;
            assert_eq!(roundtripped, variant);
            Ok(())
        })
    }

    assert_lockstep_variants(ConnectorKindWire::VARIANTS)?;
    assert_lockstep_variants(ImapTlsModeWire::VARIANTS)?;
    assert_lockstep_variants(SyncModeWire::VARIANTS)?;
    assert_lockstep_variants(EmailImportStatusWire::VARIANTS)?;
    assert_lockstep_variants(ImportEmailStatusWire::VARIANTS)?;
    assert_lockstep_variants(AclRole::VARIANTS)?;
    assert_lockstep_variants(CircleAccess::VARIANTS)?;
    assert_lockstep_variants(myctx_types::MultipartUploadStatus::VARIANTS)?;
    assert_lockstep_variants(myctx_types::ProviderRegistrationMode::VARIANTS)?;
    assert_lockstep_variants(myctx_types::StoreKind::VARIANTS)?;
    assert_lockstep_variants(myctx_types::OriginFilter::VARIANTS)?;
    assert_lockstep_variants(myctx_types::FileKind::VARIANTS)?;
    assert_lockstep_variants(myctx_types::PreviewKind::VARIANTS)?;
    assert_lockstep_variants(myctx_types::DocumentSortOrder::VARIANTS)?;
    assert_lockstep_variants(myctx_types::DocumentLinkDirection::VARIANTS)?;
    assert_lockstep_variants(myctx_types::RelatedDocumentKind::VARIANTS)?;
    assert_lockstep_variants(myctx_types::ConnectedAccountStatusFilter::VARIANTS)?;
    assert_lockstep_variants(ApprovalTime::VARIANTS)?;
    assert_lockstep_variants(RecordLevel::VARIANTS)?;
    assert_lockstep_variants(myctx_types::RecordKind::VARIANTS)?;
    assert_lockstep_variants(myctx_types::ArchivedFilter::VARIANTS)?;
    assert_eq!(ApprovalTime::TenMinutes.as_str(), "ten_minutes");
    Ok(())
}

#[test]
fn an_import_key_marks_an_email() -> TestResult {
    use crate::search::ContentDocumentSummary;

    let doc: ContentDocumentSummary = serde_json::from_value(serde_json::json!({
        "id": RecordUuid::now_v7(),
        "kind": "file",
        "space": "alice",
        "prefix": "Home/Insurance",
        "title": "policy.pdf",
        "snippet": "Policy overview",
        "snippet_segments": null,
        "tags": ["insurance"],
        "external_key": "email:42",
        "starts_on": null,
        "ends_on": null,
        "days_left": null,
        "revision": 1,
        "updated_at": "2026-12-20T00:00:00Z",
        "archived_at": null,
        "file_count": 0,
        "sensitive": false,
        "my_access": "owner",
        "score": 0.92,
        "match_type": "semantic"
    }))?;

    assert!(doc.is_email_document());
    Ok(())
}

#[test]
fn closed_wire_enums_reject_unknown_values_and_roundtrip_strictly() -> TestResult {
    use crate::access::{DocumentCircleView, DocumentMemberView};
    use crate::auth::{AuthProviderView, ProviderRegistrationMode};
    use crate::connected_accounts::{ConnectedAccountView, ConnectorKindWire};
    use crate::transfers::{MultipartStatusResponse, MultipartUploadStatus};

    let member: DocumentMemberView = serde_json::from_value(serde_json::json!({
        "member": "alice",
        "role": "owner",
        "added_at": "2026-12-20T00:00:00Z"
    }))?;
    assert_eq!(member.role, AclRole::Owner);
    assert!(
        serde_json::from_value::<DocumentMemberView>(serde_json::json!({
            "member": "alice",
            "role": "admin",
            "added_at": "2026-12-20T00:00:00Z"
        }))
        .is_err()
    );

    let circle: DocumentCircleView = serde_json::from_value(serde_json::json!({
        "circle": "family",
        "access": "write",
        "added_at": "2026-12-20T00:00:00Z"
    }))?;
    assert_eq!(circle.access, CircleAccess::Write);
    assert!(
        serde_json::from_value::<DocumentCircleView>(serde_json::json!({
            "circle": "family",
            "access": "owner",
            "added_at": "2026-12-20T00:00:00Z"
        }))
        .is_err()
    );

    let provider: AuthProviderView = serde_json::from_value(serde_json::json!({
        "id": "dex",
        "display_name": "Demo",
        "registration": "invite_only"
    }))?;
    assert_eq!(provider.registration, ProviderRegistrationMode::InviteOnly);
    assert!(
        serde_json::from_value::<AuthProviderView>(serde_json::json!({
            "id": "dex",
            "display_name": "Demo",
            "registration": "open"
        }))
        .is_err()
    );

    let id = Uuid::now_v7();
    let status: MultipartStatusResponse = serde_json::from_value(serde_json::json!({
        "upload_id": id,
        "version_id": id,
        "document_id": id,
        "store_name": "r2",
        "filename": "scan.pdf",
        "status": "object_committed",
        "total_size_bytes": 100,
        "part_size_bytes": 100,
        "total_parts": 1,
        "next_part_number": 2,
        "uploaded_bytes": 100,
        "in_flight_part": null,
        "complete_ready": false,
        "created_at": "2026-12-20T00:00:00Z",
        "updated_at": "2026-12-20T00:00:00Z",
        "expires_at": "2026-12-21T00:00:00Z"
    }))?;
    assert_eq!(status.status, MultipartUploadStatus::ObjectCommitted);
    assert!(
        serde_json::from_value::<MultipartStatusResponse>(serde_json::json!({
            "upload_id": id,
            "version_id": id,
            "document_id": id,
            "store_name": "r2",
            "filename": "scan.pdf",
            "status": "cancelled",
            "total_size_bytes": 100,
            "part_size_bytes": 100,
            "total_parts": 1,
            "next_part_number": 1,
            "uploaded_bytes": 0,
            "in_flight_part": null,
            "complete_ready": false,
            "created_at": "2026-12-20T00:00:00Z",
            "updated_at": "2026-12-20T00:00:00Z",
            "expires_at": "2026-12-21T00:00:00Z"
        }))
        .is_err()
    );

    let view = |system: &str| {
        serde_json::from_value::<ConnectedAccountView>(serde_json::json!({
            "id": id,
            "name": "Archive",
            "username": "",
            "settings": { system: { "base_url": "https://paperless.example.com" } },
            "enabled": true,
            "last_sync_count": 0,
            "consecutive_errors": 0,
            "assistant_access": "ask",
            "changes_explained": true,
            "assistants": [{ "id": "0123456789abcdef".repeat(4), "name": "Bot", "access": null, "selected": false }]
        }))
    };
    let src = view("paperless")?;
    assert_eq!(src.kind(), ConnectorKindWire::Paperless);
    assert!(src.folders().is_empty());
    assert_eq!(view("bitwarden")?.kind(), ConnectorKindWire::Bitwarden);
    assert!(view("dropbox").is_err());
    Ok(())
}

#[test]
fn multipart_responses_validate_store_name_and_computed_sha256() -> TestResult {
    use crate::transfers::{MultipartInitResponse, MultipartStatusResponse};

    let id = Uuid::now_v7();
    let digest = "a".repeat(64);
    let init: MultipartInitResponse = serde_json::from_value(serde_json::json!({
        "upload_id": id,
        "version_id": id,
        "document_id": id,
        "store_name": "primary_r2",
        "filename": "scan.pdf",
        "total_size_bytes": 100,
        "part_size_bytes": 100,
        "total_parts": 1,
        "chunks_per_part": 1,
        "next_part_number": 1,
        "expires_at": "2026-12-21T00:00:00Z"
    }))?;
    assert_eq!(init.store_name.as_str(), "primary_r2");

    assert!(
        serde_json::from_value::<MultipartInitResponse>(serde_json::json!({
            "upload_id": id,
            "version_id": id,
            "document_id": id,
            "store_name": "bad-hyphen",
            "filename": "scan.pdf",
            "total_size_bytes": 100,
            "part_size_bytes": 100,
            "total_parts": 1,
            "chunks_per_part": 1,
            "next_part_number": 1,
            "expires_at": "2026-12-21T00:00:00Z"
        }))
        .is_err()
    );

    let status: MultipartStatusResponse = serde_json::from_value(serde_json::json!({
        "upload_id": id,
        "version_id": id,
        "document_id": id,
        "store_name": "primary_r2",
        "filename": "scan.pdf",
        "status": "open",
        "total_size_bytes": 100,
        "part_size_bytes": 100,
        "total_parts": 1,
        "next_part_number": 2,
        "uploaded_bytes": 100,
        "in_flight_part": null,
        "complete_ready": true,
        "computed_sha256": digest,
        "created_at": "2026-12-20T00:00:00Z",
        "updated_at": "2026-12-20T00:00:00Z",
        "expires_at": "2026-12-21T00:00:00Z"
    }))?;
    assert_eq!(
        status
            .computed_sha256
            .as_ref()
            .map(myctx_types::Sha256Hex::as_str),
        Some(digest.as_str())
    );

    assert!(
        serde_json::from_value::<MultipartStatusResponse>(serde_json::json!({
            "upload_id": id,
            "version_id": id,
            "document_id": id,
            "store_name": "primary_r2",
            "filename": "scan.pdf",
            "status": "open",
            "total_size_bytes": 100,
            "part_size_bytes": 100,
            "total_parts": 1,
            "next_part_number": 2,
            "uploaded_bytes": 100,
            "in_flight_part": null,
            "complete_ready": true,
            "computed_sha256": "not-valid-sha256",
            "created_at": "2026-12-20T00:00:00Z",
            "updated_at": "2026-12-20T00:00:00Z",
            "expires_at": "2026-12-21T00:00:00Z"
        }))
        .is_err()
    );
    Ok(())
}

#[test]
fn wire_timestamps_roundtrip_and_reject_invalid_values() -> TestResult {
    // Invalid RFC 3339 timestamps are rejected on wire views.
    let read = |read_at: &str| {
        serde_json::from_value::<RecordReadView>(serde_json::json!({
            "read_at": read_at,
            "person": "alice",
            "version": 2,
            "reader": { "agent": "Bot" }
        }))
    };
    assert!(read("not-a-timestamp").is_err());
    let view = read("2026-12-20T12:34:56Z")?;
    let encoded = serde_json::to_value(&view)?;
    assert_eq!(encoded["read_at"], "2026-12-20T12:34:56Z");
    assert_eq!(serde_json::from_value::<RecordReadView>(encoded)?, view);
    Ok(())
}

#[test]
fn auth_wire_views_validate_typed_oidc_and_display_fields() -> TestResult {
    let session_id = Uuid::now_v7();
    let user_id = UserId::from_non_nil(Uuid::now_v7())?;

    let info: crate::auth::AuthInfoResponse = serde_json::from_value(serde_json::json!({
        "user": "alice",
        "user_id": user_id,
        "target_space": "alice",
        "mcp_url": "https://ctx.example.com/mcp",
        "external_as_issuer": "https://auth.example.com/",
        "current_session_id": session_id,
        "authenticated_at": "2026-12-20T10:00:00Z",
        "fresh_auth_until": "2026-12-20T10:15:00Z",
        "sessions": [{
            "id": session_id,
            "provider_id": "dex",
            "issuer": "https://auth.example.com",
            "user_agent": "Chrome",
            "created_at": "2026-12-20T10:00:00Z",
            "last_seen_at": "2026-12-20T10:05:00Z",
            "idle_expires_at": "2026-12-21T10:00:00Z",
            "absolute_expires_at": "2026-12-27T10:00:00Z",
            "is_current": true
        }],
        "identities": [{
            "id": "id-1",
            "provider_id": "Dex",
            "issuer": "https://auth.example.com",
            "subject": "sub-alice",
            "email": "alice@example.com",
            "email_verified": true,
            "created_at": "2026-12-01T00:00:00Z",
            "last_login_at": null
        }],
        "audit_log": []
    }))?;
    // OidcIssuer trims trailing slash, OidcProviderId normalizes lowercase.
    assert_eq!(info.external_as_issuer.as_str(), "https://auth.example.com");
    assert_eq!(info.sessions[0].issuer.as_str(), "https://auth.example.com");
    assert_eq!(
        info.identities[0]
            .provider_id
            .as_ref()
            .map(myctx_types::OidcProviderId::as_str),
        Some("dex")
    );
    assert_eq!(info.identities[0].subject.as_str(), "sub-alice");

    // Non-URL external_as_issuer is rejected.
    assert!(
        serde_json::from_value::<crate::auth::AuthInfoResponse>(serde_json::json!({
            "user": "alice",
            "user_id": user_id,
            "target_space": "alice",
            "mcp_url": "https://ctx.example.com/mcp",
            "external_as_issuer": "not-a-url",
            "current_session_id": session_id,
            "authenticated_at": "2026-12-20T10:00:00Z",
            "fresh_auth_until": "2026-12-20T10:15:00Z",
            "sessions": [],
            "identities": [],
            "audit_log": []
        }))
        .is_err()
    );

    // Invalid OidcProviderId or empty subject is rejected.
    assert!(
        serde_json::from_value::<crate::auth::UserIdentityView>(serde_json::json!({
            "id": "id-1",
            "provider_id": "bad provider!",
            "issuer": "https://auth.example.com",
            "subject": "sub-alice",
            "email": "alice@example.com",
            "email_verified": true,
            "created_at": "2026-12-01T00:00:00Z",
            "last_login_at": null
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<crate::auth::UserIdentityView>(serde_json::json!({
            "id": "id-1",
            "provider_id": "dex",
            "issuer": "https://auth.example.com",
            "subject": "   ",
            "email": "alice@example.com",
            "email_verified": true,
            "created_at": "2026-12-01T00:00:00Z",
            "last_login_at": null
        }))
        .is_err()
    );

    // Control characters in MeResponse::SignedIn.display_name prevent SignedIn deserialization.
    let mut me = serde_json::json!({
        "authenticated": true,
        "connectors_enabled": false,
        "user_id": user_id,
        "user": "alice",
        "display_name": "Alice",
        "target_space": "alice",
        "csrf_token": "tok",
        "oidc_display_name": "Dex",
        "uploads": {
            "multipart_enabled": false,
            "single_shot_enabled": false,
            "upload_cutoff_bytes": 0,
            "max_blob_bytes": 0
        },
        "defaults": null,
        "connected_accounts": [],
        "trash_days": 30
    });
    let read = |me: &serde_json::Value| serde_json::from_value::<MeResponse>(me.clone());
    assert!(matches!(read(&me), Ok(MeResponse::SignedIn { .. })));
    me["display_name"] = "Alice\nInjected".into();
    assert!(!matches!(read(&me), Ok(MeResponse::SignedIn { .. })));
    Ok(())
}

#[test]
fn entity_uuid_wire_fields_reject_nil_and_invalid_uuids() -> TestResult {
    use crate::auth::WebSessionView;
    use crate::connected_accounts::ItemSearchPayload;
    use crate::records::ChangeRecordsRequest;
    use crate::transfers::MultipartInitResponse;

    let nil = Uuid::nil();
    let valid = Uuid::now_v7();

    // RecordUuid in a list of records
    assert!(
        serde_json::from_value::<ChangeRecordsRequest>(serde_json::json!({
            "ids": [nil]
        }))
        .is_err()
    );

    // UploadUuid / VersionUuid / RecordUuid in MultipartInitResponse
    [
        serde_json::json!({
            "upload_id": nil, "version_id": valid, "document_id": valid,
            "store_name": "primary_r2", "filename": "a.pdf",
            "total_size_bytes": 100, "part_size_bytes": 100, "total_parts": 1,
            "chunks_per_part": 1, "next_part_number": 1,
            "expires_at": "2026-12-21T00:00:00Z"
        }),
        serde_json::json!({
            "upload_id": valid, "version_id": nil, "document_id": valid,
            "store_name": "primary_r2", "filename": "a.pdf",
            "total_size_bytes": 100, "part_size_bytes": 100, "total_parts": 1,
            "chunks_per_part": 1, "next_part_number": 1,
            "expires_at": "2026-12-21T00:00:00Z"
        }),
        serde_json::json!({
            "upload_id": valid, "version_id": valid, "document_id": nil,
            "store_name": "primary_r2", "filename": "a.pdf",
            "total_size_bytes": 100, "part_size_bytes": 100, "total_parts": 1,
            "chunks_per_part": 1, "next_part_number": 1,
            "expires_at": "2026-12-21T00:00:00Z"
        }),
    ]
    .into_iter()
    .for_each(|bad| {
        assert!(serde_json::from_value::<MultipartInitResponse>(bad).is_err());
    });

    // SessionUuid in WebSessionView
    assert!(
        serde_json::from_value::<WebSessionView>(serde_json::json!({
            "id": nil,
            "provider_id": "dex",
            "issuer": "https://idp.example.com",
            "user_agent": "Chrome",
            "created_at": "2026-12-20T00:00:00Z",
            "last_seen_at": "2026-12-20T00:00:00Z",
            "idle_expires_at": "2026-12-27T00:00:00Z",
            "absolute_expires_at": "2027-01-20T00:00:00Z",
            "is_current": true
        }))
        .is_err()
    );

    // ConnectedAccountUuid in ItemSearchPayload
    assert!(
        serde_json::from_value::<ItemSearchPayload>(
            serde_json::json!({ "connected_account_id": nil })
        )
        .is_err()
    );

    // Links to a question
    assert!(QuestionUuid::try_from(nil).is_err());

    Ok(())
}

#[test]
fn typed_handles_connected_account_ids_and_poll_interval_roundtrip() -> TestResult {
    use crate::access::{CircleView, CirclesListResponse};
    use crate::access::{DocumentCircleView, DocumentMemberView};
    use crate::connected_accounts::{
        ConnectedAccountDefaultsView, EmailFeedHitView, ItemImportPayload, SyncOutcomeView,
    };
    use crate::records::ContentDocumentLinkMutationResponse;
    use crate::search::{CircleSummary, ContentDocumentLinkView, SpaceSummary};

    // Identity handles on circle and ACL views.
    let member: DocumentMemberView = serde_json::from_value(serde_json::json!({
        "member": "alice",
        "role": "write",
        "added_at": "2026-12-20T00:00:00Z"
    }))?;
    assert_eq!(member.member, "alice");
    assert!(
        serde_json::from_value::<DocumentMemberView>(serde_json::json!({
            "member": "Alice",
            "role": "write",
            "added_at": "2026-12-20T00:00:00Z"
        }))
        .is_err()
    );

    let doc_circle: DocumentCircleView = serde_json::from_value(serde_json::json!({
        "circle": " Family-Home ",
        "access": "read",
        "added_at": "2026-12-20T00:00:00Z"
    }))?;
    assert_eq!(doc_circle.circle, "family-home");

    let list: CirclesListResponse = serde_json::from_value(serde_json::json!({
        "circles": [{
            "name": "family",
            "description": "Home",
            "joint_ownership": false,
            "my_role": "owner",
            "document_count": 2,
            "file_count": 1,
            "members": [{
                "member": "alice",
                "role": "owner",
                "joined_at": "2026-12-20T00:00:00Z"
            }],
            "created_at": "2026-12-20T00:00:00Z",
            "archived_at": null
        }],
        "known_users": ["alice", "bob"]
    }))?;
    assert_eq!(list.circles[0].name, "family");
    assert_eq!(list.known_users.len(), 2);
    assert!(
        serde_json::from_value::<CircleView>(serde_json::json!({
            "name": "1bad",
            "description": "",
            "joint_ownership": false,
            "my_role": "owner",
            "document_count": 0,
            "file_count": 0,
            "members": [],
            "created_at": "2026-12-20T00:00:00Z",
            "archived_at": null
        }))
        .is_err()
    );

    let circle_summary: CircleSummary = serde_json::from_value(serde_json::json!({
        "circle": "family",
        "role": "read",
        "joint_ownership": false,
        "description": "",
        "member_count": 2,
        "document_count": 3,
        "file_count": 0
    }))?;
    assert_eq!(circle_summary.circle, "family");

    let space_summary: SpaceSummary = serde_json::from_value(serde_json::json!({
        "space": "alice",
        "document_count": 4,
        "file_count": 0,
        "latest_updated_at": null
    }))?;
    assert_eq!(space_summary.space, "alice");

    // LinkRelation on link views and mutation responses.
    let link_mut: ContentDocumentLinkMutationResponse =
        serde_json::from_value(serde_json::json!({
            "from_id": Uuid::now_v7(),
            "to_id": Uuid::now_v7(),
            "relation": " Evidence_For ",
            "note": "Exhibit",
            "created_by": "alice",
            "created_at": "2026-12-20T00:00:00Z"
        }))?;
    assert_eq!(link_mut.relation, "evidence_for");

    let link_view: ContentDocumentLinkView = serde_json::from_value(serde_json::json!({
        "direction": "outgoing",
        "relation": "related_to",
        "note": "",
        "created_by": "alice",
        "created_at": "2026-12-20T00:00:00Z",
        "document": {
            "id": Uuid::now_v7(),
            "kind": "document",
            "space": "family",
            "title": "Policy",
            "external_key": null,
            "revision": 1,
            "updated_at": "2026-12-20T00:00:00Z",
            "archived_at": null
        }
    }))?;
    assert_eq!(link_view.relation, LinkRelation::try_new("related_to")?);
    assert_eq!(link_view.document.space, "family");

    // Blank optional handles/titles deserialize as None while invalid non-blank inputs fail.
    let blank_import: ItemImportPayload = serde_json::from_value(serde_json::json!({
        "items": ["WyJhIl0"],
        "space": "   ",
        "title": "   ",
        "link_relation": "  "
    }))?;
    assert_eq!(blank_import.space, None);
    assert_eq!(blank_import.title, None);
    assert_eq!(blank_import.link_relation, None);

    let typed_import: ItemImportPayload = serde_json::from_value(serde_json::json!({
        "items": ["WyJhIl0"],
        "space": " Family ",
        "title": "  Tax Form  ",
        "link_relation": " Evidence_For "
    }))?;
    assert_eq!(typed_import.space, Some(SpaceName::try_new("family")?));
    assert_eq!(
        typed_import.title,
        Some(DocumentTitle::try_new("Tax Form")?)
    );
    assert_eq!(
        typed_import.link_relation,
        Some(LinkRelation::try_new("evidence_for")?)
    );
    assert!(
        serde_json::from_value::<ItemImportPayload>(serde_json::json!({
            "items": ["WyJhIl0"],
            "space": "INVALID SPACE"
        }))
        .is_err()
    );

    let src_id = Uuid::now_v7();
    let paperless_hit: EmailFeedHitView = serde_json::from_value(serde_json::json!({
        "connected_account_id": src_id,
        "connected_account_name": "Home Paperless",
        "kind": "paperless",
        "item": "WyJhIl0",
        "subject": "Clinic Bill",
        "external_key": "paperless:abc:99",
        "import_status": "new"
    }))?;
    assert_eq!(
        paperless_hit.external_key,
        Some(ExternalKey::try_new("paperless:abc:99")?)
    );
    assert_eq!(
        serde_json::from_value::<EmailFeedHitView>(serde_json::to_value(&paperless_hit)?)?,
        paperless_hit
    );

    // Duration serialized as integer seconds under `poll_interval_secs`.
    let defaults: ConnectedAccountDefaultsView = serde_json::from_value(serde_json::json!({
        "max_initial_messages": 50,
        "poll_interval_secs": 300
    }))?;
    assert_eq!(defaults.poll_interval, Duration::from_secs(300));
    assert_eq!(serde_json::to_value(&defaults)?["poll_interval_secs"], 300);

    // Sha256Hex on UploadedFileView rejects non-hex checksums.
    assert!(
        serde_json::from_value::<UploadedFileView>(serde_json::json!({
            "file_id": Uuid::now_v7(),
            "version_id": Uuid::now_v7(),
            "version": 1,
            "revision": 1,
            "document_id": null,
            "space": "alice",
            "prefix": "",
            "filename": "scan.pdf",
            "mime_type": "application/pdf",
            "size_bytes": 1024,
            "checksum": "not-sha256",
            "storage": "blob",
            "created_by": "alice",
            "created_at": "2026-12-20T00:00:00Z"
        }))
        .is_err()
    );
    let valid_sha = "a".repeat(64);
    let uploaded: UploadedFileView = serde_json::from_value(serde_json::json!({
        "file_id": Uuid::now_v7(),
        "version_id": Uuid::now_v7(),
        "version": 1,
        "revision": 1,
        "document_id": null,
        "space": "alice",
        "prefix": "",
        "filename": "scan.pdf",
        "mime_type": "application/pdf",
        "size_bytes": 1024,
        "checksum": valid_sha,
        "storage": "blob",
        "created_by": "alice",
        "created_at": "2026-12-20T00:00:00Z"
    }))?;
    assert_eq!(uploaded.checksum, Sha256Hex::try_new(&valid_sha)?);

    // SyncOutcomeView.owner_role and AgentView.issuer validation.
    let sync_outcome: SyncOutcomeView = serde_json::from_value(serde_json::json!({
        "connected_account_name": "Inbox",
        "owner_role": "alice",
        "fetched_messages": 1,
        "imported_documents": 1,
        "attached_files": 0,
        "skipped_filtered": 0,
        "skipped_oversized": 0
    }))?;
    assert_eq!(sync_outcome.owner_role, "alice");
    assert!(
        serde_json::from_value::<AgentView>(serde_json::json!({
            "id": "0123456789abcdef".repeat(4),
            "name": "Bot",
            "client": "dyn$1",
            "issuer": "   ",
            "seen": "2026-12-20T00:00:00Z",
            "revision": 1,
            "selected": false,
            "level": "edit",
            "records": [],
            "circles": [],
            "tokens": []
        }))
        .is_err()
    );

    Ok(())
}

#[test]
fn tightened_wire_payloads_views_and_query_structs_roundtrip() -> TestResult {
    use myctx_types::{
        ArchivedFilter, AuditReason, AuthScope, ConnectedAccountName, ConnectedAccountPrefix,
        DocumentSortOrder, FileKind, ImapFolder, OidcProviderId, OriginFilter, SyncPart,
    };

    use crate::access::AgentTokenView;
    use crate::access::{CirclesListQuery, OptionalReasonRequest};
    use crate::auth::WebSessionView;
    use crate::connected_accounts::{
        EmailFeedConnectedAccountStatusView, ItemImportPayload, ItemSearchPayload,
    };
    use crate::records::DocumentDetailQuery;
    use crate::search::{OverviewQuery, RecordsQuery};
    use crate::transfers::FileDownloadQuery;

    // Only a mailbox has a folder.
    let src_id = Uuid::now_v7();
    let imap_status: EmailFeedConnectedAccountStatusView =
        serde_json::from_value(serde_json::json!({
            "connected_account_id": src_id,
            "connected_account_name": "Inbox",
            "kind": "imap",
            "folder": "INBOX",
            "ok": true
        }))?;
    assert_eq!(imap_status.folder, Some(SyncPart::try_new("INBOX")?));
    assert_eq!(serde_json::to_value(&imap_status)?["folder"], "INBOX");

    let zero_status: EmailFeedConnectedAccountStatusView =
        serde_json::from_value(serde_json::json!({
            "connected_account_id": src_id,
            "connected_account_name": "Paperless",
            "kind": "paperless",
            "folder": "",
            "ok": true
        }))?;
    assert_eq!(zero_status.folder, None);
    let sent = serde_json::to_value(&zero_status)?;
    assert_eq!(sent.get("folder"), None);
    assert_eq!(
        serde_json::from_value::<EmailFeedConnectedAccountStatusView>(sent)?,
        zero_status
    );

    // ConnectedAccountPayload checks the name and the folders. An open page of an older version still sends one flat list.
    let sent = |name: &str, folder: &str| {
        Ok::<_, serde_json::Error>(
            serde_json::json!({ "name": name, "enabled": true, "system": { "imap": {
                "settings": mail_settings(folder)?,
                "login": { "username": "alice@example.com", "password": "" },
            } } }),
        )
    };
    let read = serde_json::from_value::<ConnectedAccountPayload>;
    let payload = read(sent("  Family Inbox  ", "inbox")?)?;
    assert_eq!(payload.name, ConnectedAccountName::try_new("Family Inbox")?);
    let crate::connected_accounts::ConnectedAccountForm::Imap { settings, .. } = payload.system
    else {
        return Err("expected a mailbox".into());
    };
    assert_eq!(settings.folders, [ImapFolder::try_new("INBOX")?]);
    assert!(read(sent("   ", "INBOX")?).is_err());
    assert!(read(sent("Inbox", "bad\nfolder")?).is_err());
    let mut old = sent("Inbox", "INBOX")?;
    old["host"] = serde_json::json!("imap.example.com");
    assert!(read(old).is_err());
    // Without the sync mode, a mailbox would import everything by itself.
    ["sync_mode", "max_initial_messages", "poll_interval_secs"]
        .into_iter()
        .try_for_each(|missing| {
            let mut short = sent("Inbox", "INBOX")?;
            let settings = short["system"]["imap"]["settings"].as_object_mut();
            assert!(settings.is_some_and(|settings| settings.remove(missing).is_some()));
            assert!(read(short).is_err(), "{missing}");
            Ok::<_, serde_json::Error>(())
        })?;
    let mut unknown = sent("Inbox", "INBOX")?;
    unknown["system"]["imap"]["settings"]["save_pdf"] = serde_json::json!(true);
    assert!(read(unknown).is_err());
    let mut misplaced = sent("Inbox", "INBOX")?;
    misplaced["system"]["imap"]["sync_mode"] = serde_json::json!("manual");
    assert!(read(misplaced).is_err());

    // Folder, link_note and AuditReason of connected accounts.
    let folder = |folder: &str| {
        serde_json::from_value::<ItemSearchPayload>(serde_json::json!({ "folder": folder }))
            .map(|search| search.folder)
    };
    assert_eq!(folder("   ")?, None);
    assert_eq!(folder("inbox")?, Some(ImapFolder::try_new("INBOX")?));
    let import = |note: &str, reason: &str| {
        serde_json::from_value::<ItemImportPayload>(serde_json::json!({
            "items": ["WyJhIl0"], "link_note": note, "reason": reason
        }))
    };
    let typed = import("  Receipt PDF  ", "  Imported from feed  ")?;
    assert_eq!(
        typed.link_note,
        Some(ShortDescription::try_new("Receipt PDF")?)
    );
    assert_eq!(
        typed.reason,
        Some(AuditReason::try_new("Imported from feed")?)
    );
    let blank = import("   ", "  ")?;
    assert_eq!((blank.link_note, blank.reason), (None, None));
    assert!(import("", &"r".repeat(AuditReason::MAX_CHARS + 1)).is_err());

    // UpdateContentDocumentRequest.title & AuditReason (<= 500 chars) + blank reason as None.
    let patch: UpdateContentDocumentRequest = serde_json::from_value(serde_json::json!({
        "expected_revision": 2,
        "title": "  New Title  ",
        "prefix": " Home / Lease ",
        "ends_on": null,
        "reason": "   "
    }))?;
    assert_eq!(patch.title, Some(RecordTitle::try_new("New Title")?));
    assert_eq!(patch.prefix, Some(RecordPrefix::try_new("Home/Lease")?));
    assert_eq!((patch.starts_on, patch.ends_on), (None, Some(None)));
    assert_eq!(patch.reason, None);
    assert!(
        serde_json::from_value::<UpdateContentDocumentRequest>(serde_json::json!({
            "expected_revision": 2,
            "title": "   "
        }))
        .is_err()
    );
    let reason_req: OptionalReasonRequest =
        serde_json::from_value(serde_json::json!({ "reason": "  Cleanup  " }))?;
    assert_eq!(reason_req.reason, Some(AuditReason::try_new("Cleanup")?));
    assert!(
        serde_json::from_value::<OptionalReasonRequest>(serde_json::json!({
            "reason": "r".repeat(501)
        }))
        .is_err()
    );

    // WebSessionView.provider_id accepts Some(OidcProviderId), null, and legacy empty string.
    let session_typed: WebSessionView = serde_json::from_value(serde_json::json!({
        "id": Uuid::now_v7(),
        "provider_id": "dex",
        "issuer": "https://idp.example.com",
        "user_agent": "Chrome",
        "created_at": "2026-12-20T00:00:00Z",
        "last_seen_at": "2026-12-20T01:00:00Z",
        "idle_expires_at": "2026-12-21T01:00:00Z",
        "absolute_expires_at": "2026-12-27T00:00:00Z",
        "is_current": true
    }))?;
    assert_eq!(
        session_typed.provider_id,
        Some(OidcProviderId::try_new("dex")?)
    );
    let session_legacy_blank: WebSessionView = serde_json::from_value(serde_json::json!({
        "id": Uuid::now_v7(),
        "provider_id": "",
        "issuer": "https://idp.example.com",
        "user_agent": "Chrome",
        "created_at": "2026-12-20T00:00:00Z",
        "last_seen_at": "2026-12-20T01:00:00Z",
        "idle_expires_at": "2026-12-21T01:00:00Z",
        "absolute_expires_at": "2026-12-27T00:00:00Z",
        "is_current": false
    }))?;
    assert_eq!(session_legacy_blank.provider_id, None);

    // AgentTokenView.scopes strictly parses known AuthScope values.
    let token: AgentTokenView = serde_json::from_value(serde_json::json!({
        "until": "2026-12-21T00:00:00Z",
        "scopes": ["context:read", "vault:write"]
    }))?;
    assert_eq!(
        token.scopes,
        vec![AuthScope::ContextRead, AuthScope::VaultWrite]
    );
    assert!(
        serde_json::from_value::<AgentTokenView>(serde_json::json!({
            "until": "2026-12-21T00:00:00Z",
            "scopes": ["unknown:scope"]
        }))
        .is_err()
    );

    // Query structs roundtrip both typed JSON and stringified query values.
    let docs_q: RecordsQuery = serde_json::from_value(serde_json::json!({
        "space": " Family ",
        "origin": " EMAIL ",
        "connected_account_prefix": "019A2B3C4D5E",
        "expiring_within_days": "30",
        "archived": " Only ",
        "file_type": " PDF ",
        "attached": "0",
        "sort": " TITLE ",
        "limit": "25",
        "cursor": "abc,10"
    }))?;
    assert_eq!(docs_q.space, Some(SpaceName::try_new("family")?));
    assert_eq!(docs_q.origin, Some(OriginFilter::Email));
    assert_eq!(
        docs_q.connected_account_prefix,
        Some(ConnectedAccountPrefix::try_new("019a2b3c4d5e")?)
    );
    assert_eq!(docs_q.expiring_within_days, Some(30));
    assert_eq!(docs_q.archived, Some(ArchivedFilter::Only));
    assert_eq!(docs_q.file_type, Some(FileKind::Pdf));
    assert_eq!(docs_q.attached, Some(false));
    assert_eq!(docs_q.sort, Some(DocumentSortOrder::Title));
    assert_eq!(docs_q.limit, Some(25));
    assert_eq!(docs_q.cursor.as_deref(), Some("abc,10"));
    let docs_q_roundtrip: RecordsQuery = serde_json::from_value(serde_json::to_value(&docs_q)?)?;
    assert_eq!(docs_q_roundtrip, docs_q);

    let docs_blank: RecordsQuery = serde_json::from_value(serde_json::json!({
        "space": "",
        "origin": " ",
        "connected_account_prefix": "",
        "expiring_within_days": "",
        "archived": "",
        "file_type": "",
        "sort": "  ",
        "limit": "",
        "cursor": ""
    }))?;
    assert_eq!(docs_blank, RecordsQuery::default());
    // A blank name would give all records.
    let nobody = serde_json::json!({ "shared_with": "" });
    assert!(serde_json::from_value::<RecordsQuery>(nobody).is_err());

    let overview_q: OverviewQuery = serde_json::from_value(serde_json::json!({
        "space": ""
    }))?;
    assert_eq!(overview_q.space, None);

    let detail_q: DocumentDetailQuery = serde_json::from_value(serde_json::json!({
        "version": "3",
        "text_of": "description",
        "text_offset": "-5",
        "max_text_chars": ""
    }))?;
    assert_eq!(detail_q.version, Some(3));
    assert_eq!(detail_q.text_of, Some(myctx_types::TextOf::Description));
    assert_eq!(detail_q.text_offset, Some(-5));
    assert_eq!(detail_q.max_text_chars, None);

    let dl_q: FileDownloadQuery = serde_json::from_value(serde_json::json!({
        "version": "3",
        "inline": "0"
    }))?;
    assert_eq!(dl_q.version, Some(3));
    assert_eq!(dl_q.inline, Some(false));

    let circles_q: CirclesListQuery =
        serde_json::from_value(serde_json::json!({ "include_archived": "TrUe" }))?;
    assert_eq!(circles_q.include_archived, Some(true));
    assert!(
        serde_json::from_value::<CirclesListQuery>(serde_json::json!({
            "include_archived": "maybe"
        }))
        .is_err()
    );

    Ok(())
}

#[test]
fn console_flash_error_codes_roundtrip_and_reject_unknown_text() -> TestResult {
    let mut seen = std::collections::HashSet::new();
    ConsoleFlashError::VARIANTS
        .iter()
        .copied()
        .try_for_each(|code| -> TestResult {
            let token = code.as_str();
            assert!(!token.is_empty());
            assert_eq!(code.as_ref(), token);
            assert!(
                token
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "unexpected non-snake-case code: {token}"
            );
            assert!(seen.insert(token), "duplicate flash code: {token}");
            assert_eq!(code.to_string(), token);
            assert_eq!(ConsoleFlashError::from_code(token), Some(code));
            assert_eq!(token.parse::<ConsoleFlashError>(), Ok(code));
            let json = serde_json::to_string(&code)?;
            assert_eq!(json, format!("\"{token}\""));
            assert_eq!(serde_json::from_str::<ConsoleFlashError>(&json)?, code);
            Ok(())
        })?;

    [
        "",
        "   ",
        "Your account is locked. Call 555-0100",
        "Session expired",
        "Denied",
        "SIGN_IN_CANCELED",
        "sign_in_canceled\n",
        "unknown_code",
    ]
    .into_iter()
    .for_each(|bad| {
        assert_eq!(ConsoleFlashError::from_code(bad), None, "accepted {bad:?}");
        assert!(bad.parse::<ConsoleFlashError>().is_err());
    });
    Ok(())
}

#[test]
fn addresses_encode_the_values_in_the_path_and_query() -> TestResult {
    let record = RecordUuid::try_new("019a2b3c-4d5e-7000-8000-000000000001")?;
    assert_eq!(
        endpoints::RESTORE_VERSION.url(&(record, 3), &()),
        format!("/api/content/records/{record}/versions/3/restore")
    );
    assert_eq!(
        endpoints::SET_CIRCLE_MEMBER_ROLE.url(
            &(CircleName::try_new("family")?, Username::try_new("bob")?),
            &()
        ),
        "/api/circles/family/members/bob"
    );
    // A value never adds another part, a query or a fragment, and never fills the name after it.
    assert_eq!(
        endpoints::UNLINK_IDENTITY.url(&"a/b c?d#e%2F+{id}é-._~".to_string(), &()),
        "/api/auth/identities/a%2Fb%20c%3Fd%23e%252F%2B%7Bid%7D%C3%A9-._~"
    );

    let query = RecordsQuery {
        query: Some("a&b=c d+é".to_string()),
        prefix: Some(RecordPrefix::try_new("house/boiler")?),
        tags: Some(String::new()),
        attached: Some(false),
        ..RecordsQuery::default()
    };
    assert_eq!(
        endpoints::LIST_RECORDS.url(&(), &query),
        "/api/content/records?query=a%26b%3Dc+d%2B%C3%A9&prefix=house%2Fboiler&attached=0"
    );
    assert_eq!(
        endpoints::LIST_RECORDS.url(&(), &RecordsQuery::default()),
        "/api/content/records"
    );
    Ok(())
}

#[test]
fn some_queries_also_send_empty_values() -> TestResult {
    let upload = UploadFileQuery {
        space: Some(SpaceName::try_new("family")?),
        prefix: Some(RecordPrefix::default()),
        ..UploadFileQuery::default()
    };
    assert_eq!(
        endpoints::UPLOAD_FILE.url(&(), &upload),
        "/api/content/files?space=family&prefix="
    );

    let agent = AgentId::try_new("0123456789abcdef".repeat(4))?;
    assert_eq!(
        endpoints::LIST_AGENT_RECORDS.url(&agent, &AgentRecordsQuery::default()),
        format!("/api/agents/{agent}?q=&offset=0&edit=false")
    );
    Ok(())
}

#[test]
fn no_endpoint_is_in_the_list_twice() {
    let mut seen = HashSet::new();
    endpoints::ALL.iter().for_each(|address| {
        assert!(seen.insert(address), "{address:?} is there twice");
    });
}
