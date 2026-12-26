use myctx_store::secrets::SecretTarget;
use myctx_types::{
    DocumentUuid, ExternalKey, FileUuid, ImapFolder, LinkRelation, McpAuditReason, SourceUuid,
    SpaceName, Tag, UploadFilename,
};
use rstest::rstest;
use schemars::schema_for;
use uuid::Uuid;

use super::documents::{
    MAX_BODY_CHARS, ManageDocumentAction, ManageDocumentInput, normalize_search_aliases,
    validate_body_offset,
};
use super::files::{SearchFilesInput, UploadFileInput, decode_upload_content};
use super::secrets::GetSecretInput;
use super::sharing::{
    CircleLinkAccess, ManageCircleAction, ManageCircleInput, ManageDocumentAccessAction,
    ManageDocumentAccessInput, ManageDocumentLinksAction, ManageDocumentLinksInput,
};
use super::sources::{
    EmailSearchThreadMember, GetSourceDocumentInput, ImportSourceDocumentInput, ManageSourceAction,
    ManageSourceInput, SearchSourcesInput, SourceSearchHit, parse_imap_date_filter,
    validate_imap_search_term,
};
use super::*;

#[rstest]
#[case::date_only("2026-05-01", "starts_on", Some("2026-05-01T00:00:00Z"))]
#[case::rfc3339_offset("2026-05-01T14:30:00-04:00", "ends_on", Some("2026-05-01T18:30:00Z"))]
#[case::rfc3339_utc("2026-12-13T00:00:00Z", "starts_on", Some("2026-12-13T00:00:00Z"))]
#[case::rejects_us_slash_date("05/01/2026", "starts_on", None)]
#[case::rejects_never("9999-12-31", "ends_on", None)]
#[case::rejects_never_with_time("9999-12-31T00:00:00Z", "ends_on", None)]
#[case::rejects_garbage("not-a-date", "ends_on", None)]
#[case::rejects_empty("", "starts_on", None)]
fn parse_iso_timestamp_cases(
    #[case] input: &str,
    #[case] field: &str,
    #[case] expected_rfc3339: Option<&str>,
) {
    let parsed = parse_iso_timestamp(input, field)
        .ok()
        .map(|d| d.to_string());
    assert_eq!(parsed.as_deref(), expected_rfc3339);
}

#[rstest]
#[case::trims_and_lowercases("  Family ", Some("family"))]
#[case::allows_underscore_and_dash("kid_1-notes", Some("kid_1-notes"))]
#[case::rejects_leading_digit("1bad", None)]
#[case::rejects_whitespace("bad space", None)]
#[case::rejects_empty("", None)]
#[case::rejects_leading_dash("-bad", None)]
fn normalize_space_cases(#[case] raw: &str, #[case] expected: Option<&str>) {
    assert_eq!(
        SpaceName::try_new(raw)
            .ok()
            .as_ref()
            .map(|value| value.as_str()),
        expected
    );
}

#[test]
fn search_aliases_are_bounded_multilingual_phrases() -> anyhow::Result<()> {
    assert_eq!(
        normalize_search_aliases(&[" Брекеты ".into(), "Dental care".into(), "брекеты".into()])?,
        ["dental care", "брекеты"]
    );
    assert!(normalize_search_aliases(&[])?.is_empty());
    ["", "?!", "a\0b", &"x".repeat(41), &"x ".repeat(33)]
        .into_iter()
        .for_each(|bad| {
            assert!(normalize_search_aliases(&[bad.into()]).is_err());
        });
    assert!(normalize_search_aliases(&vec!["test".into(); 33]).is_err());
    Ok(())
}

#[test]
fn normalize_tags_deduplicates_lowercases_and_sorts() -> anyhow::Result<()> {
    let tags = Tag::normalize_document_tags(&[
        "Travel".into(),
        " italy ".into(),
        "travel".into(),
        "  ".into(),
    ])?;
    assert_eq!(tags, vec!["italy", "travel"]);
    Ok(())
}

#[test]
fn reason_and_external_key_validation() -> anyhow::Result<()> {
    assert_eq!(
        McpAuditReason::try_new("  updated hotel  ")?.as_str(),
        "updated hotel"
    );
    assert!(McpAuditReason::try_new("   ").is_err());
    assert!(McpAuditReason::try_new("x".repeat(201)).is_err());

    assert_eq!(
        ExternalKey::try_new(" google_doc:123 ")?.as_str(),
        "google_doc:123"
    );
    assert!(ExternalKey::try_new(" ").is_err());
    Ok(())
}

#[rstest]
#[case::zero(0, Ok(0))]
#[case::max_allowed(MAX_BODY_CHARS as u32, Ok(MAX_BODY_CHARS as i32))]
#[case::one_past_max(MAX_BODY_CHARS as u32 + 1, Err(ErrorCode::InvalidInput))]
#[case::i32_overflow(i32::MAX as u32 + 1, Err(ErrorCode::InvalidInput))]
#[case::u32_max(u32::MAX, Err(ErrorCode::InvalidInput))]
fn validate_body_offset_cases(
    #[case] offset: u32,
    #[case] expected: Result<i32, ErrorCode>,
) -> anyhow::Result<()> {
    match expected {
        Ok(v) => assert_eq!(validate_body_offset(offset)?, v),
        Err(code) => {
            let Err(err) = validate_body_offset(offset) else {
                anyhow::bail!("expected error for offset {offset}");
            };
            assert_eq!(err.mcp_error_payload().error.code, code);
        }
    }
    Ok(())
}

#[test]
fn registered_tool_inputs_are_flat_objects_that_reject_unknown_fields() {
    // Inspect the full router before configuration filters out optional tools.
    let tools = crate::MyctxMcpServer::tool_router().list_all();
    assert!(!tools.is_empty());
    tools.into_iter().for_each(|tool| {
        let name = tool.name;
        let schema = tool.input_schema;
        assert_eq!(
            schema.get("type").and_then(|v| v.as_str()),
            Some("object"),
            "{name} must accept an object"
        );
        ["oneOf", "anyOf", "allOf"].into_iter().for_each(|keyword| {
            assert!(
                !schema.contains_key(keyword),
                "{name} has top-level {keyword}"
            );
        });
        assert_eq!(
            schema.get("additionalProperties").and_then(|v| v.as_bool()),
            Some(false),
            "{name} must reject unknown fields"
        );
    });
}

#[test]
fn search_files_rejects_misspelled_filters() -> anyhow::Result<()> {
    let valid: SearchFilesInput = serde_json::from_value(serde_json::json!({"space": "family"}))?;
    assert_eq!(valid.space.as_deref(), Some("family"));
    assert!(
        serde_json::from_value::<SearchFilesInput>(serde_json::json!({"spcae": "family"})).is_err()
    );
    Ok(())
}

#[rstest]
#[case::valid_user("  Alice ", Some("alice"))]
#[case::valid_underscore("kid_1", Some("kid_1"))]
#[case::rejects_system_postgres("postgres", None)]
#[case::rejects_system_context("context", None)]
#[case::rejects_proxy_role("myctx_mcp", None)]
#[case::rejects_space_role("space_family", None)]
#[case::rejects_empty(" ", None)]
fn normalize_member_role_cases(#[case] raw: &str, #[case] expected: Option<&str>) {
    assert_eq!(
        normalize_member_role(raw, "member").ok().as_deref(),
        expected
    );
}

#[test]
fn manage_circle_and_document_access_inputs_reject_unknown_fields() -> anyhow::Result<()> {
    let valid_circle: ManageCircleInput = serde_json::from_value(serde_json::json!({
        "action": "create",
        "circle": "trips",
        "description": "Trip planning",
        "auto_co_own": false,
        "reason": "create trips circle"
    }))?;
    assert_eq!(valid_circle.action, ManageCircleAction::Create);
    assert_eq!(valid_circle.circle.as_deref(), Some("trips"));

    let list_circles: ManageCircleInput = serde_json::from_value(serde_json::json!({
        "action": "list",
        "include_archived": false
    }))?;
    assert_eq!(list_circles.action, ManageCircleAction::List);
    assert!(list_circles.circle.is_none());
    assert!(list_circles.reason.is_none());
    assert_eq!(list_circles.include_archived, Some(false));

    assert!(
        serde_json::from_value::<ManageCircleInput>(serde_json::json!({
            "action": "create",
            "circle": "trips",
            "reason": "test",
            "unexpected": true
        }))
        .is_err()
    );

    let valid_acl: ManageDocumentAccessInput = serde_json::from_value(serde_json::json!({
        "id": "00000000-0000-0000-0000-000000000001",
        "action": "link_circle",
        "circle": "family",
        "access": "read",
        "confirm_share_secret": true,
        "reason": "share itinerary"
    }))?;
    assert_eq!(valid_acl.action, ManageDocumentAccessAction::LinkCircle);
    assert_eq!(valid_acl.access, Some(CircleLinkAccess::Read));

    assert!(
        serde_json::from_value::<ManageDocumentAccessInput>(serde_json::json!({
            "id": "00000000-0000-0000-0000-000000000001",
            "action": "leave",
            "reason": "test",
            "extra_field": 1
        }))
        .is_err()
    );
    Ok(())
}

#[test]
fn upload_file_input_rejects_unknown_fields_and_redacts_debug() -> anyhow::Result<()> {
    let valid: UploadFileInput = serde_json::from_value(serde_json::json!({
        "document_id": "00000000-0000-0000-0000-000000000001",
        "filename": "notes.txt",
        "content_text": "super-secret-body",
        "mime_type": "text/plain",
        "description": "Trip notes",
        "reason": "attach notes"
    }))?;
    let dbg = format!("{valid:?}");
    assert!(!dbg.contains("super-secret-body"));
    assert!(dbg.contains("content_text_bytes: Some(17)"));

    assert!(
        serde_json::from_value::<UploadFileInput>(serde_json::json!({
            "document_id": "00000000-0000-0000-0000-000000000001",
            "filename": "notes.txt",
            "content_text": "hi",
            "reason": "test",
            "unknown": true
        }))
        .is_err()
    );
    Ok(())
}

#[test]
fn decode_upload_content_validates_exclusivity_base64_variants_and_bounds() -> anyhow::Result<()> {
    // Text
    let (bytes, is_text) = decode_upload_content(Some("hello"), None, 16)?;
    assert_eq!(bytes, b"hello");
    assert!(is_text);

    // Standard base64 with whitespace
    let (bytes, is_text) = decode_upload_content(None, Some("aGVs\nbG8="), 16)?;
    assert_eq!(bytes, b"hello");
    assert!(!is_text);

    // URL-safe base64 without padding (`[0xfb, 0xff, 0xfe]` -> `-__-`)
    let (bytes, is_text) = decode_upload_content(None, Some("-__-"), 16)?;
    assert_eq!(bytes, vec![0xfb, 0xff, 0xfe]);
    assert!(!is_text);

    // Mutually exclusive / empty / malformed / oversized rejections
    assert!(decode_upload_content(Some("a"), Some("YQ=="), 16).is_err());
    assert!(decode_upload_content(None, None, 16).is_err());
    assert!(decode_upload_content(Some(""), None, 16).is_err());
    assert!(decode_upload_content(None, Some("   "), 16).is_err());
    assert!(decode_upload_content(None, Some("not!base64!"), 16).is_err());
    assert!(decode_upload_content(Some("12345"), None, 4).is_err());
    assert!(decode_upload_content(None, Some("MTIzNDU="), 4).is_err());
    Ok(())
}

#[test]
fn validate_upload_filename_rejects_empty_and_overlong() -> anyhow::Result<()> {
    assert_eq!(UploadFilename::try_new("  scan.pdf ")?.as_str(), "scan.pdf");
    assert!(UploadFilename::try_new("   ").is_err());
    assert!(UploadFilename::try_new("a".repeat(200)).is_ok());
    assert!(UploadFilename::try_new("a".repeat(201)).is_err());
    Ok(())
}

#[rstest]
#[case::canonical("  Evidence_For ", Some("evidence_for"))]
#[case::digits_and_underscore("part_of_2026", Some("part_of_2026"))]
#[case::rejects_hyphen("part-of", None)]
#[case::rejects_leading_digit("1part", None)]
#[case::rejects_space("part of", None)]
#[case::rejects_empty("  ", None)]
fn normalize_link_relation_cases(#[case] raw: &str, #[case] expected: Option<&str>) {
    assert_eq!(
        LinkRelation::try_new(raw)
            .ok()
            .as_ref()
            .map(|value| value.as_str()),
        expected
    );
}

#[test]
fn normalize_link_relation_rejects_overlong() {
    assert!(LinkRelation::try_new("a".repeat(32)).is_ok());
    assert!(LinkRelation::try_new("a".repeat(33)).is_err());
}

#[test]
fn manage_document_links_input_rejects_unknown_fields() -> anyhow::Result<()> {
    let valid: ManageDocumentLinksInput = serde_json::from_value(serde_json::json!({
        "action": "link",
        "from_id": "00000000-0000-0000-0000-000000000001",
        "to_id": "00000000-0000-0000-0000-000000000002",
        "relation": "evidence_for",
        "note": "Lease exhibit A",
        "reason": "link lease to dossier"
    }))?;
    assert_eq!(valid.action, ManageDocumentLinksAction::Link);
    assert_eq!(valid.relation, "evidence_for");

    assert!(
        serde_json::from_value::<ManageDocumentLinksInput>(serde_json::json!({
            "action": "unlink",
            "from_id": "00000000-0000-0000-0000-000000000001",
            "to_id": "00000000-0000-0000-0000-000000000002",
            "relation": "evidence_for",
            "reason": "unlink",
            "extra": 1
        }))
        .is_err()
    );
    Ok(())
}

#[rstest]
#[case::valid("2026-12-13", true)]
#[case::trims_spaces(" 2025-01-05 ", true)]
#[case::rejects_rfc3339("2026-12-13T00:00:00Z", false)]
#[case::rejects_slash("12/13/2026", false)]
#[case::rejects_invalid_month("2026-13-01", false)]
#[case::rejects_empty("", false)]
fn parse_imap_date_filter_cases(#[case] raw: &str, #[case] ok: bool) {
    assert_eq!(
        parse_imap_date_filter(raw, "since").is_ok(),
        ok,
        "raw={raw:?}"
    );
}

#[rstest]
#[case::valid_inbox("INBOX", true)]
#[case::valid_nested("[Gmail]/All Mail", true)]
#[case::rejects_empty("  ", false)]
#[case::rejects_crlf("INBOX\r\nLOGOUT", false)]
#[case::rejects_nul("INBOX\0", false)]
fn validate_imap_folder_cases(#[case] raw: &str, #[case] ok: bool) {
    assert_eq!(ImapFolder::try_new(raw).is_ok(), ok, "raw={raw:?}");
}

#[test]
fn unified_source_tool_inputs_reject_unknown_fields_and_control_chars() -> anyhow::Result<()> {
    let search: SearchSourcesInput = serde_json::from_value(serde_json::json!({
        "source_id": "00000000-0000-0000-0000-000000000001",
        "kind": "imap",
        "folder": "INBOX",
        "query": "invoice",
        "from": "billing@example.com",
        "since": "2026-01-01",
        "before": "2026-12-31",
        "status": "new",
        "limit": 10
    }))?;
    assert_eq!(search.limit, Some(10));
    assert_eq!(
        search.status,
        Some(myctx_core::types::SourceStatusFilter::New)
    );
    assert_eq!(search.kind, Some(myctx_core::types::SourceKind::Imap));

    // Unified cross-source search omits `source_id`
    let unified_search: SearchSourcesInput = serde_json::from_value(serde_json::json!({
        "kind": "paperless",
        "query": "passport",
        "status": "new",
        "limit": 15
    }))?;
    assert!(unified_search.source_id.is_none());
    assert_eq!(
        unified_search.kind,
        Some(myctx_core::types::SourceKind::Paperless)
    );

    assert_eq!(
        serde_json::from_value::<myctx_core::types::SourceStatusFilter>(serde_json::json!("all"))?
            .into_status(),
        None
    );
    assert_eq!(
        serde_json::from_value::<myctx_core::types::SourceStatusFilter>(serde_json::json!("new"))?
            .into_status(),
        Some(myctx_sources::EmailImportStatus::New)
    );
    assert_eq!(
        serde_json::from_value::<myctx_core::types::SourceStatusFilter>(serde_json::json!(
            "imported"
        ))?
        .into_status(),
        Some(myctx_sources::EmailImportStatus::Imported)
    );
    assert_eq!(
        serde_json::from_value::<myctx_core::types::SourceStatusFilter>(serde_json::json!(
            "archived"
        ))?
        .into_status(),
        Some(myctx_sources::EmailImportStatus::Archived)
    );
    assert_eq!(
        serde_json::from_value::<myctx_core::types::SourceStatusFilter>(serde_json::json!(
            "dismissed"
        ))?
        .into_status(),
        Some(myctx_sources::EmailImportStatus::Dismissed)
    );
    assert!(
        serde_json::from_value::<SearchSourcesInput>(serde_json::json!({
            "status": "bogus"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<SearchSourcesInput>(serde_json::json!({
            "kind": "dropbox"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<SearchSourcesInput>(serde_json::json!({
            "source_id": "00000000-0000-0000-0000-000000000001",
            "extra": true
        }))
        .is_err()
    );

    let get_imap: GetSourceDocumentInput = serde_json::from_value(serde_json::json!({
        "source_id": "00000000-0000-0000-0000-000000000001",
        "folder": "INBOX",
        "uid": 42,
        "uidvalidity": 1001,
        "max_body_chars": 8000
    }))?;
    assert_eq!(get_imap.uid, Some(42));
    let get_pl: GetSourceDocumentInput = serde_json::from_value(serde_json::json!({
        "source_id": "00000000-0000-0000-0000-000000000001",
        "paperless_document_id": 77
    }))?;
    assert_eq!(get_pl.paperless_document_id, Some(77));
    assert!(
        serde_json::from_value::<GetSourceDocumentInput>(serde_json::json!({
            "source_id": "00000000-0000-0000-0000-000000000001",
            "paperless_document_id": 77,
            "unknown": 1
        }))
        .is_err()
    );

    let imp_thread: ImportSourceDocumentInput = serde_json::from_value(serde_json::json!({
        "source_id": "00000000-0000-0000-0000-000000000001",
        "thread_messages": [
            { "folder": "INBOX", "uid": 10, "uidvalidity": 1001 },
            { "folder": "INBOX", "uid": 11, "uidvalidity": 1001 }
        ],
        "space": "home",
        "tags": ["tax", "2026"],
        "save_attachments": true,
        "link_to_id": "00000000-0000-0000-0000-000000000002",
        "link_relation": "evidence_for",
        "link_note": "Exhibit B",
        "reason": "import tax receipt thread"
    }))?;
    assert_eq!(imp_thread.thread_messages.as_ref().map(Vec::len), Some(2));
    let invalid_thread = serde_json::json!({
        "source_id": SourceUuid::now_v7(),
        "thread_messages": [{"folder":"INBOX", "uid":1, "uidvalidity":1, "extra":true}],
        "reason": "import"
    });
    assert!(serde_json::from_value::<ImportSourceDocumentInput>(invalid_thread).is_err());
    assert_eq!(imp_thread.link_relation.as_deref(), Some("evidence_for"));
    assert!(
        serde_json::from_value::<ImportSourceDocumentInput>(serde_json::json!({
            "source_id": "00000000-0000-0000-0000-000000000001",
            "paperless_document_id": 42,
            "reason": "test",
            "bogus": "nope"
        }))
        .is_err()
    );

    let ms_setup: ManageSourceInput = serde_json::from_value(serde_json::json!({
        "action": "setup_link",
        "kind": "paperless",
        "name": "Home Paperless",
        "host_or_url": "https://paperless.example.com"
    }))?;
    assert_eq!(ms_setup.action, ManageSourceAction::SetupLink);
    let ms_dismiss: ManageSourceInput = serde_json::from_value(serde_json::json!({
        "action": "dismiss",
        "source_id": "00000000-0000-0000-0000-000000000001",
        "external_key": "paperless:00000000000000000000000000000001:42"
    }))?;
    assert_eq!(ms_dismiss.action, ManageSourceAction::Dismiss);
    assert!(
        serde_json::from_value::<ManageSourceInput>(serde_json::json!({
            "action": "sync",
            "source_id": "00000000-0000-0000-0000-000000000001",
            "password": "never"
        }))
        .is_err()
    );

    assert!(validate_imap_search_term(Some("ok query"), "query", 100)?.is_some());
    assert!(validate_imap_search_term(Some("  "), "query", 100)?.is_none());
    assert!(validate_imap_search_term(Some("bad\r\nINJECT"), "query", 100).is_err());
    assert!(validate_imap_search_term(Some(&"x".repeat(101)), "query", 100).is_err());
    Ok(())
}

#[test]
fn manage_document_input_accepts_all_actions_and_rejects_unknown_fields() -> anyhow::Result<()> {
    let bulk: ManageDocumentInput = serde_json::from_value(serde_json::json!({
        "action": "archive",
        "ids": [
            "00000000-0000-0000-0000-000000000001",
            "00000000-0000-0000-0000-000000000002"
        ],
        "reason": "clean up duplicates"
    }))?;
    assert_eq!(bulk.action, ManageDocumentAction::Archive);
    assert_eq!(bulk.ids.as_ref().map(Vec::len), Some(2));
    assert!(bulk.id.is_none());

    let restore_document: ManageDocumentInput = serde_json::from_value(serde_json::json!({
        "action": "restore",
        "id": "00000000-0000-0000-0000-000000000001",
        "expected_version": 3,
        "reason": "restore mistakenly archived note"
    }))?;
    assert_eq!(restore_document.action, ManageDocumentAction::Restore);
    assert_eq!(restore_document.expected_version, Some(3));

    let move_space: ManageDocumentInput = serde_json::from_value(serde_json::json!({
        "action": "move_space",
        "id": "00000000-0000-0000-0000-000000000001",
        "expected_version": 2,
        "target_space": "family",
        "confirm_share_secret": true,
        "reason": "promote to family"
    }))?;
    assert_eq!(move_space.action, ManageDocumentAction::MoveSpace);
    assert_eq!(move_space.target_space.as_deref(), Some("family"));

    assert!(
        serde_json::from_value::<ManageDocumentInput>(serde_json::json!({
            "action": "restore",
            "id": "00000000-0000-0000-0000-000000000001",
            "expected_version": 1,
            "reason": "test",
            "extra": true
        }))
        .is_err()
    );
    Ok(())
}

#[test]
fn source_search_hit_serializes_imap_threaded_and_paperless_variants() -> anyhow::Result<()> {
    use myctx_types::{ExternalKey, ImapFolder, ImapUid, ImapUidValidity, SourceName};

    let src_id = myctx_types::SourceUuid::now_v7();
    let inbox = ImapFolder::try_new("INBOX")?;
    let uv9001 = ImapUidValidity::try_new(9001)?;
    let standalone = SourceSearchHit {
        source_id: src_id,
        source_name: SourceName::try_new("Gmail")?,
        kind: myctx_core::types::SourceKind::Imap,
        external_key: Some(ExternalKey::try_new(format!(
            "email:{}:000000000000000000000001",
            src_id.as_uuid().simple()
        ))?),
        import_status: myctx_sources::EmailImportStatus::New,
        existing_document_id: None,
        existing_space: None,
        date: Some("2026-12-12T10:00:00Z".parse()?),
        folder: Some(inbox.clone()),
        uidvalidity: Some(uv9001),
        uid: Some(ImapUid::try_new(10)?),
        from: Some("Alice <alice@example.com>".to_string()),
        subject: Some("Standalone".to_string()),
        message_id: Some("m1@example.com".to_string()),
        size_bytes: Some(512),
        unseen: Some(true),
        has_attachments: Some(false),
        thread_id: None,
        thread_count: Some(1),
        thread_participants: Vec::new(),
        thread_messages: Vec::new(),
        paperless_document_id: None,
        title: None,
        correspondent: None,
        document_type: None,
        paperless_tags: None,
        original_file_name: None,
        external_uri: None,
        archive_serial_number: None,
    };
    let standalone_json = serde_json::to_value(&standalone)?;
    assert_eq!(standalone_json["kind"], "imap");
    assert_eq!(standalone_json["thread_count"], 1);
    assert!(standalone_json.get("thread_id").is_none());
    assert!(standalone_json.get("paperless_document_id").is_none());

    let chain = SourceSearchHit {
        thread_id: Some(format!(
            "thread:{}:0123456789abcdef01234567",
            src_id.as_uuid().simple()
        )),
        thread_count: Some(2),
        thread_participants: vec!["Dr. Elena Rossi".to_string(), "Lee".to_string()],
        thread_messages: vec![
            EmailSearchThreadMember {
                uid: ImapUid::try_new(9)?,
                uidvalidity: uv9001,
                folder: inbox.clone(),
                from: "Dr. Elena Rossi <elena@clinic.example>".to_string(),
                subject: "Well-Visit".to_string(),
                date: Some("2026-12-10T09:00:00Z".parse()?),
                has_attachments: true,
                external_key: Some(ExternalKey::try_new(format!(
                    "email:{}:000000000000000000000001",
                    src_id.as_uuid().simple()
                ))?),
                import_status: myctx_sources::EmailImportStatus::Imported,
                existing_document_id: Some(myctx_types::DocumentUuid::now_v7()),
                existing_space: Some("family".to_string()),
                matched: false,
            },
            EmailSearchThreadMember {
                uid: ImapUid::try_new(10)?,
                uidvalidity: uv9001,
                folder: inbox,
                from: "Lee <lee@example.com>".to_string(),
                subject: "Re: Well-Visit".to_string(),
                date: Some("2026-12-12T10:00:00Z".parse()?),
                has_attachments: false,
                external_key: Some(ExternalKey::try_new(format!(
                    "email:{}:000000000000000000000002",
                    src_id.as_uuid().simple()
                ))?),
                import_status: myctx_sources::EmailImportStatus::New,
                existing_document_id: None,
                existing_space: None,
                matched: true,
            },
        ],
        ..standalone
    };
    let chain_json = serde_json::to_value(&chain)?;
    assert_eq!(chain_json["thread_count"], 2);
    assert_eq!(
        chain_json["thread_messages"].as_array().map(Vec::len),
        Some(2)
    );
    assert_eq!(chain_json["thread_messages"][0]["matched"], false);
    assert_eq!(chain_json["thread_messages"][1]["matched"], true);
    Ok(())
}

#[test]
fn validated_newtype_schemas_delegate_to_flat_primitives() -> anyhow::Result<()> {
    use myctx_types::{
        ApprovalUuid, AuditReason, AuthTxUuid, CircleName, DisplayName, DocumentUuid, ExternalKey,
        FileUuid, ImapFolder, InviteTtlHours, LinkRelation, McpAuditReason, OidcIssuer,
        OidcSubject, SecretRequestUuid, SessionUuid, Sha256Hex, ShortDescription, SourceName,
        SourceUuid, SpaceName, StoredOidcIssuer, Tag, UploadFilename, UploadUuid, Username,
    };

    let string_schemas = [
        serde_json::to_value(schema_for!(Username))?,
        serde_json::to_value(schema_for!(DisplayName))?,
        serde_json::to_value(schema_for!(OidcIssuer))?,
        serde_json::to_value(schema_for!(StoredOidcIssuer))?,
        serde_json::to_value(schema_for!(OidcSubject))?,
        serde_json::to_value(schema_for!(CircleName))?,
        serde_json::to_value(schema_for!(SpaceName))?,
        serde_json::to_value(schema_for!(Tag))?,
        serde_json::to_value(schema_for!(ExternalKey))?,
        serde_json::to_value(schema_for!(AuditReason))?,
        serde_json::to_value(schema_for!(McpAuditReason))?,
        serde_json::to_value(schema_for!(LinkRelation))?,
        serde_json::to_value(schema_for!(ImapFolder))?,
        serde_json::to_value(schema_for!(SourceName))?,
        serde_json::to_value(schema_for!(UploadFilename))?,
        serde_json::to_value(schema_for!(ShortDescription))?,
        serde_json::to_value(schema_for!(Sha256Hex))?,
        serde_json::to_value(schema_for!(DocumentUuid))?,
        serde_json::to_value(schema_for!(FileUuid))?,
        serde_json::to_value(schema_for!(UploadUuid))?,
        serde_json::to_value(schema_for!(SourceUuid))?,
        serde_json::to_value(schema_for!(SessionUuid))?,
        serde_json::to_value(schema_for!(ApprovalUuid))?,
        serde_json::to_value(schema_for!(SecretRequestUuid))?,
        serde_json::to_value(schema_for!(AuthTxUuid))?,
    ];
    let expected_string = serde_json::to_value(schema_for!(String))?;
    string_schemas.iter().for_each(|schema| {
        assert_eq!(schema, &expected_string);
        assert!(schema.get("$defs").is_none());
        assert!(schema.get("oneOf").is_none());
        assert!(schema.get("anyOf").is_none());
    });

    let expected_u32 = serde_json::to_value(schema_for!(u32))?;
    assert_eq!(
        serde_json::to_value(schema_for!(InviteTtlHours))?,
        expected_u32
    );
    Ok(())
}

#[test]
fn get_secret_supports_files_and_rejects_legacy_fields() -> anyhow::Result<()> {
    let mut input = serde_json::json!({"id":DocumentUuid::now_v7()});
    let file_id = FileUuid::now_v7().to_string();
    let file: GetSecretInput =
        serde_json::from_value(serde_json::json!({"id":input["id"],"file_id":file_id}))?;
    assert!(file.target().is_ok());
    let field: GetSecretInput =
        serde_json::from_value(serde_json::json!({"id":input["id"],"key":" pin "}))?;
    assert!(matches!(field.target()?, SecretTarget::Field(key) if key.as_str() == " pin "));
    [
        input.clone(),
        serde_json::json!({"id":input["id"],"file_id":file_id,"key":"pin"}),
        serde_json::json!({"id":input["id"],"file_id":"invalid"}),
        serde_json::json!({"id":input["id"],"file_id":Uuid::nil().to_string()}),
        serde_json::json!({"id":input["id"],"key":" "}),
    ]
    .into_iter()
    .try_for_each(|invalid| {
        assert!(
            serde_json::from_value::<GetSecretInput>(invalid)?
                .target()
                .is_err()
        );
        anyhow::Ok(())
    })?;
    assert_eq!(file.file_id, Some(file_id));
    assert!(file.key.is_none());
    input["key"] = "door_code".into();
    let parsed: GetSecretInput = serde_json::from_value(input.clone())?;
    assert_eq!(parsed.key.as_deref(), Some("door_code"));
    ["version", "external_key", "client_id", "trusted", "secret"]
        .into_iter()
        .for_each(|name| {
            let mut invalid = input.clone();
            invalid[name] = "fake".into();
            assert!(serde_json::from_value::<GetSecretInput>(invalid).is_err());
        });
    Ok(())
}
