use myctx_database::access::sharing::{FileLeftOut, RecordName};
use myctx_database::records::documents::save::normalize_search_aliases;
use myctx_types::{
    AclRole, AuditReason, ExternalKey, ImapFolder, LinkRelation, RecordLevel, RecordUuid,
    SpaceName, Tag, UploadFilename,
};
use rstest::rstest;
use schemars::schema_for;

use super::access::approvals::CreateApprovalLinkInput;
use super::access::assistants::ManageAssistantInput;
use super::access::sharing::{
    ChangeOutput, ManageCircleAction, ManageCircleInput, ManageRecordAccessAction,
    ManageRecordAccessInput,
};
use super::connected_accounts::{
    ConnectedAccountSearchHit, EmailSearchThreadMember, GetConnectedItemInput, HitDetails,
    ImportConnectedItemsInput, MailHit, ManageConnectedAccountAction, ManageConnectedAccountInput,
    ScanHit, parse_imap_date_filter, validate_imap_search_term,
};
use super::records::links::{ManageRecordLinksAction, ManageRecordLinksInput};
use super::records::manage::{ManageRecordAction, ManageRecordInput};
use super::records::read::validate_text_offset;
use super::records::save::SaveRecordInput;
use super::search::{SearchInput, SearchPlace};
use super::transfers::{UploadFileInput, decode_upload_content};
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
        AuditReason::try_new("  updated hotel  ")?.as_str(),
        "updated hotel"
    );
    assert!(AuditReason::try_new("   ").is_err());
    assert!(AuditReason::try_new("x".repeat(AuditReason::MAX_CHARS + 1)).is_err());

    assert_eq!(
        ExternalKey::try_new(" google_doc:123 ")?.as_str(),
        "google_doc:123"
    );
    assert!(ExternalKey::try_new(" ").is_err());
    Ok(())
}

#[rstest]
#[case::zero(0, Ok(0))]
#[case::max_allowed(i32::MAX as u32 - 1, Ok(i32::MAX - 1))]
#[case::one_past_max(i32::MAX as u32, Err(ErrorCode::InvalidInput))]
#[case::i32_overflow(i32::MAX as u32 + 1, Err(ErrorCode::InvalidInput))]
#[case::u32_max(u32::MAX, Err(ErrorCode::InvalidInput))]
fn validate_text_offset_cases(
    #[case] offset: u32,
    #[case] expected: Result<i32, ErrorCode>,
) -> anyhow::Result<()> {
    match expected {
        Ok(v) => assert_eq!(validate_text_offset(offset)?, v),
        Err(code) => {
            let Err(err) = validate_text_offset(offset) else {
                anyhow::bail!("expected error for offset {offset}");
            };
            assert_eq!(err.code(), code);
        }
    }
    Ok(())
}

#[test]
fn registered_tool_inputs_are_flat_objects_that_reject_unknown_fields() {
    // Inspect the full router before configuration filters out optional tools.
    let tools = crate::MyctxMcpServer::tools().list_all();
    assert!(!tools.is_empty());
    tools.into_iter().for_each(|tool| {
        let name = tool.name;
        let schema = tool.input_schema;
        assert!(!schema.contains_key("$schema"), "{name}");
        // What is not in `required` can be left out, so the types do not say it again.
        let text = serde_json::to_string(&schema).unwrap_or_default();
        assert!(!text.contains("null"), "{name}: {text}");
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
fn save_record_takes_a_whole_text_or_edits() -> anyhow::Result<()> {
    let schema = serde_json::to_value(schema_for!(SaveRecordInput))?;
    assert_eq!(schema["required"], serde_json::json!(["reason"]));
    let edit = &schema["properties"]["edits"]["items"];
    assert_eq!(
        edit["required"],
        serde_json::json!(["old_text", "new_text"])
    );
    let parse = |field: &str, value: serde_json::Value| {
        serde_json::from_value::<SaveRecordInput>(
            serde_json::json!({ field: value, "reason": "test" }),
        )
    };
    assert!(parse("text", "All".into())?.edits.is_none());
    let edits = serde_json::json!([{ "old_text": "a", "new_text": "" }]);
    assert_eq!(
        parse("edits", edits)?.edits.map(|edits| edits.len()),
        Some(1)
    );
    // Without the new text, it is not clear if the piece should go away.
    assert!(parse("edits", serde_json::json!([{ "old_text": "a" }])).is_err());
    Ok(())
}

#[test]
fn search_rejects_misspelled_filters() -> anyhow::Result<()> {
    let valid: SearchInput = serde_json::from_value(serde_json::json!({"space": "family"}))?;
    assert_eq!(valid.space.as_deref(), Some("family"));
    assert!(serde_json::from_value::<SearchInput>(serde_json::json!({"spcae": "family"})).is_err());
    Ok(())
}

#[rstest]
#[case::valid_user("  Alice ", Some("alice"))]
#[case::valid_underscore("kid_1", Some("kid_1"))]
#[case::like_a_database_role("postgres", Some("postgres"))]
#[case::rejects_hyphen("kid-1", None)]
#[case::rejects_empty(" ", None)]
fn normalize_member_role_cases(#[case] raw: &str, #[case] expected: Option<&str>) {
    assert_eq!(
        normalize_member_role(raw, "member")
            .ok()
            .as_ref()
            .map(myctx_types::Username::as_str),
        expected
    );
}

#[test]
fn manage_circle_and_document_access_inputs_reject_unknown_fields() -> anyhow::Result<()> {
    let valid_circle: ManageCircleInput = serde_json::from_value(serde_json::json!({
        "action": "create",
        "circle": "trips",
        "description": "Trip planning",
        "joint_ownership": false,
        "reason": "create trips circle"
    }))?;
    assert_eq!(valid_circle.action, ManageCircleAction::Create);
    assert_eq!(valid_circle.circle, "trips");

    assert!(
        serde_json::from_value::<ManageCircleInput>(serde_json::json!({
            "action": "create",
            "circle": "trips",
            "reason": "test",
            "unexpected": true
        }))
        .is_err()
    );

    let valid_acl: ManageRecordAccessInput = serde_json::from_value(serde_json::json!({
        "ids": ["00000000-0000-0000-0000-000000000001"],
        "action": "share",
        "circle": "family",
        "role": "read",
        "reason": "share itinerary"
    }))?;
    assert_eq!(valid_acl.action, ManageRecordAccessAction::Share);
    assert_eq!(valid_acl.role, Some(AclRole::Read));

    assert!(
        serde_json::from_value::<ManageRecordAccessInput>(serde_json::json!({
            "ids": ["00000000-0000-0000-0000-000000000001"],
            "action": "leave",
            "reason": "test",
            "extra_field": 1
        }))
        .is_err()
    );
    Ok(())
}

#[test]
fn an_assistant_has_one_level() -> anyhow::Result<()> {
    let limits = serde_json::json!({ "level": "read", "reason": "test" });
    let parse = serde_json::from_value::<ManageAssistantInput>;
    assert_eq!(parse(limits.clone())?.level, Some(RecordLevel::Read));
    // An old name is refused, so that nobody takes it for done.
    [
        ("document_level", "read"),
        ("file_level", "read"),
        ("action", "set_access"),
        ("assistant", "Pi"),
        ("record_id", "1"),
    ]
    .into_iter()
    .for_each(|(name, value)| {
        let mut old = limits.clone();
        old[name] = value.into();
        assert!(parse(old).is_err(), "{name}");
    });
    Ok(())
}

#[test]
fn upload_file_input_rejects_unknown_fields_and_redacts_debug() -> anyhow::Result<()> {
    let valid: UploadFileInput = serde_json::from_value(serde_json::json!({
        "document_id": "00000000-0000-0000-0000-000000000001",
        "filename": "notes.txt",
        "content_text": "super-secret-body",
        "mime_type": "text/plain",
        "text": "Trip notes",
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
    assert!(UploadFilename::try_new("a".repeat(1024)).is_ok());
    assert!(UploadFilename::try_new("a".repeat(1025)).is_err());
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
fn manage_record_links_input_rejects_unknown_fields() -> anyhow::Result<()> {
    let valid: ManageRecordLinksInput = serde_json::from_value(serde_json::json!({
        "action": "link",
        "from_id": "00000000-0000-0000-0000-000000000001",
        "to_id": "00000000-0000-0000-0000-000000000002",
        "relation": "evidence_for",
        "note": "Lease exhibit A",
        "reason": "link lease to dossier"
    }))?;
    assert_eq!(valid.action, ManageRecordLinksAction::Link);
    assert_eq!(valid.relation, "evidence_for");

    assert!(
        serde_json::from_value::<ManageRecordLinksInput>(serde_json::json!({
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
fn unified_connected_account_tool_inputs_reject_unknown_fields_and_control_chars()
-> anyhow::Result<()> {
    let search: SearchInput = serde_json::from_value(serde_json::json!({
        "account_id": "00000000-0000-0000-0000-000000000001",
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
        Some(myctx_types::ConnectedAccountStatusFilter::New)
    );

    // Unified cross-connected-account search omits `account_id`
    let unified_search: SearchInput = serde_json::from_value(serde_json::json!({
        "in": ["connected_files"],
        "query": "passport",
        "status": "new",
        "limit": 15
    }))?;
    assert!(unified_search.account_id.is_none());
    assert_eq!(
        unified_search.places,
        Some(vec![SearchPlace::ConnectedFiles])
    );

    assert_eq!(
        serde_json::from_value::<myctx_types::ConnectedAccountStatusFilter>(serde_json::json!(
            "all"
        ))?
        .into_status(),
        None
    );
    assert_eq!(
        serde_json::from_value::<myctx_types::ConnectedAccountStatusFilter>(serde_json::json!(
            "new"
        ))?
        .into_status(),
        Some(myctx_connector_host::EmailImportStatus::New)
    );
    assert_eq!(
        serde_json::from_value::<myctx_types::ConnectedAccountStatusFilter>(serde_json::json!(
            "imported"
        ))?
        .into_status(),
        Some(myctx_connector_host::EmailImportStatus::Imported)
    );
    assert_eq!(
        serde_json::from_value::<myctx_types::ConnectedAccountStatusFilter>(serde_json::json!(
            "archived"
        ))?
        .into_status(),
        Some(myctx_connector_host::EmailImportStatus::Archived)
    );
    assert_eq!(
        serde_json::from_value::<myctx_types::ConnectedAccountStatusFilter>(serde_json::json!(
            "dismissed"
        ))?
        .into_status(),
        Some(myctx_connector_host::EmailImportStatus::Dismissed)
    );
    assert!(
        serde_json::from_value::<SearchInput>(serde_json::json!({
            "status": "bogus"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<SearchInput>(serde_json::json!({
            "kind": "dropbox"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<SearchInput>(serde_json::json!({
            "account_id": "00000000-0000-0000-0000-000000000001",
            "extra": true
        }))
        .is_err()
    );

    let get: GetConnectedItemInput = serde_json::from_value(serde_json::json!({
        "item": "WyJhIl0",
        "max_text_chars": 8000
    }))?;
    assert_eq!(get.item, "WyJhIl0");
    assert!(
        serde_json::from_value::<GetConnectedItemInput>(serde_json::json!({
            "item": "WyJhIl0",
            "uid": 1
        }))
        .is_err()
    );

    let thread: ImportConnectedItemsInput = serde_json::from_value(serde_json::json!({
        "items": ["WyJhIl0", "WyJiIl0"],
        "space": "home",
        "tags": ["tax", "2026"],
        "save_files": true,
        "link_to_id": "00000000-0000-0000-0000-000000000002",
        "link_relation": "evidence_for",
        "link_note": "Exhibit B",
        "reason": "import tax receipt thread"
    }))?;
    assert_eq!(thread.items.len(), 2);
    assert_eq!(thread.link_relation.as_deref(), Some("evidence_for"));
    assert!(
        serde_json::from_value::<ImportConnectedItemsInput>(serde_json::json!({
            "items": ["WyJhIl0"],
            "reason": "test",
            "bogus": "nope"
        }))
        .is_err()
    );

    let ms_setup: ManageConnectedAccountInput = serde_json::from_value(serde_json::json!({
        "action": "setup_link",
        "kind": "paperless",
        "name": "Home Paperless",
        "host_or_url": "https://paperless.example.com"
    }))?;
    assert_eq!(ms_setup.action, ManageConnectedAccountAction::SetupLink);
    let ms_dismiss: ManageConnectedAccountInput = serde_json::from_value(serde_json::json!({
        "action": "dismiss",
        "items": ["WyJhIl0"]
    }))?;
    assert_eq!(ms_dismiss.action, ManageConnectedAccountAction::Dismiss);
    // Only the console changes a connected account.
    assert!(
        serde_json::from_value::<ManageConnectedAccountInput>(serde_json::json!({
            "action": "update",
            "account_id": "00000000-0000-0000-0000-000000000001",
            "name": "Renamed"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<ManageConnectedAccountInput>(serde_json::json!({
            "action": "sync",
            "account_id": "00000000-0000-0000-0000-000000000001",
            "password": "never"
        }))
        .is_err()
    );

    assert!(validate_imap_search_term(Some("ok query"), "query", 100)?.is_some());
    assert!(validate_imap_search_term(Some("  "), "query", 100)?.is_none());
    assert!(validate_imap_search_term(Some("bad\r\nINJECT"), "query", 100).is_err());
    let too_long = validate_imap_search_term(Some(&"x".repeat(101)), "query", 100).err();
    let says = too_long.map(|err| err.to_string()).unwrap_or_default();
    assert_eq!(says, "`query` can have up to 100 characters, not 101.");
    Ok(())
}

#[test]
fn manage_record_input_accepts_all_actions_and_rejects_unknown_fields() -> anyhow::Result<()> {
    let bulk: ManageRecordInput = serde_json::from_value(serde_json::json!({
        "action": "archive",
        "ids": [
            "00000000-0000-0000-0000-000000000001",
            "00000000-0000-0000-0000-000000000002"
        ],
        "reason": "clean up duplicates"
    }))?;
    assert_eq!(bulk.action, ManageRecordAction::Archive);
    assert_eq!(bulk.ids.as_ref().map(Vec::len), Some(2));
    assert!(bulk.id.is_none());

    let go_back: ManageRecordInput = serde_json::from_value(serde_json::json!({
        "action": "restore_version",
        "id": "00000000-0000-0000-0000-000000000001",
        "expected_revision": 3,
        "version": 1,
        "reason": "go back to the first text"
    }))?;
    assert_eq!(go_back.action, ManageRecordAction::RestoreVersion);
    assert_eq!(
        (go_back.expected_revision, go_back.version),
        (Some(3), Some(1))
    );

    assert!(
        serde_json::from_value::<ManageRecordInput>(serde_json::json!({
            "action": "restore",
            "ids": ["00000000-0000-0000-0000-000000000001"],
            "file_ids": ["00000000-0000-0000-0000-000000000002"],
            "reason": "test"
        }))
        .is_err()
    );
    Ok(())
}

#[test]
fn connected_account_search_hit_serializes_imap_threaded_and_paperless_variants()
-> anyhow::Result<()> {
    use myctx_types::ConnectedAccountItem;

    let src_id = myctx_types::ConnectedAccountUuid::now_v7();
    let standalone = ConnectedAccountSearchHit {
        item: ConnectedAccountItem::try_new("WyJhIl0")?,
        import_status: myctx_connector_host::EmailImportStatus::New,
        existing_document_id: None,
        existing_space: None,
        date: Some("2026-12-12T10:00:00Z".parse()?),
        details: HitDetails::Mail(MailHit {
            from: "Alice <alice@example.com>".to_string(),
            subject: "Standalone".to_string(),
            message_id: Some("m1@example.com".to_string()),
            size_bytes: 512,
            unseen: true,
            has_attachments: false,
            thread_id: None,
            thread_count: 1,
            thread_participants: Vec::new(),
            thread_messages: Vec::new(),
        }),
    };
    let standalone_json = serde_json::to_value(&standalone)?;
    assert_eq!(standalone_json["thread_count"], 1);
    assert!(standalone_json.get("thread_id").is_none());

    let HitDetails::Mail(mail) = standalone.details else {
        anyhow::bail!("not a mail");
    };
    let chain = ConnectedAccountSearchHit {
        details: HitDetails::Mail(MailHit {
            thread_id: Some(format!(
                "thread:{}:0123456789abcdef01234567",
                src_id.as_uuid().simple()
            )),
            thread_count: 2,
            thread_participants: vec!["Dr. Elena Rossi".to_string(), "Lee".to_string()],
            thread_messages: vec![
                EmailSearchThreadMember {
                    item: ConnectedAccountItem::try_new("WyJhIl0")?,
                    from: "Dr. Elena Rossi <elena@clinic.example>".to_string(),
                    subject: "Well-Visit".to_string(),
                    date: Some("2026-12-10T09:00:00Z".parse()?),
                    has_attachments: true,
                    import_status: myctx_connector_host::EmailImportStatus::Imported,
                    existing_document_id: Some(myctx_types::RecordUuid::now_v7()),
                    existing_space: Some("family".to_string()),
                    matched: false,
                },
                EmailSearchThreadMember {
                    item: ConnectedAccountItem::try_new("WyJiIl0")?,
                    from: "Lee <lee@example.com>".to_string(),
                    subject: "Re: Well-Visit".to_string(),
                    date: Some("2026-12-12T10:00:00Z".parse()?),
                    has_attachments: false,
                    import_status: myctx_connector_host::EmailImportStatus::New,
                    existing_document_id: None,
                    existing_space: None,
                    matched: true,
                },
            ],
            ..mail
        }),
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

    let scan = ConnectedAccountSearchHit {
        details: HitDetails::Scan(ScanHit {
            title: "Lease".to_string(),
            correspondent: None,
            document_type: None,
            paperless_tags: vec!["home".to_string()],
            original_file_name: None,
            external_uri: "paperless:doc/418".to_string(),
            archive_serial_number: Some(7),
        }),
        ..chain
    };
    let scan_json = serde_json::to_value(&scan)?;
    assert_eq!(scan_json["external_uri"], "paperless:doc/418");
    assert_eq!(scan_json["title"], "Lease");
    assert_eq!(scan_json["paperless_tags"], serde_json::json!(["home"]));
    assert!(scan_json.get("from").is_none() && scan_json.get("details").is_none());
    Ok(())
}

#[test]
fn validated_newtype_schemas_delegate_to_flat_primitives() -> anyhow::Result<()> {
    use myctx_types::{
        AuditReason, AuthTxUuid, CircleName, ConnectedAccountName, ConnectedAccountUuid,
        DisplayName, ExternalKey, ImapFolder, InviteTtlHours, LinkRelation, OidcIssuer,
        OidcSubject, QuestionUuid, RecordOrVersionUuid, RecordPrefix, RecordUuid, SessionUuid,
        Sha256Hex, ShortDescription, SpaceName, StoredOidcIssuer, Tag, UploadFilename, UploadUuid,
        Username, VersionUuid,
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
        serde_json::to_value(schema_for!(RecordPrefix))?,
        serde_json::to_value(schema_for!(ExternalKey))?,
        serde_json::to_value(schema_for!(AuditReason))?,
        serde_json::to_value(schema_for!(LinkRelation))?,
        serde_json::to_value(schema_for!(ImapFolder))?,
        serde_json::to_value(schema_for!(ConnectedAccountName))?,
        serde_json::to_value(schema_for!(UploadFilename))?,
        serde_json::to_value(schema_for!(ShortDescription))?,
        serde_json::to_value(schema_for!(Sha256Hex))?,
        serde_json::to_value(schema_for!(RecordUuid))?,
        serde_json::to_value(schema_for!(VersionUuid))?,
        serde_json::to_value(schema_for!(UploadUuid))?,
        serde_json::to_value(schema_for!(ConnectedAccountUuid))?,
        serde_json::to_value(schema_for!(SessionUuid))?,
        serde_json::to_value(schema_for!(QuestionUuid))?,
        serde_json::to_value(schema_for!(RecordOrVersionUuid))?,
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
fn create_approval_link_takes_two_lists_and_nothing_else() -> anyhow::Result<()> {
    let input = serde_json::json!({
        "read_ids": ["00000000-0000-0000-0000-000000000001"],
        "edit_ids": ["00000000-0000-0000-0000-000000000002"],
        "reason": "prepare the tax return"
    });
    let parsed: CreateApprovalLinkInput = serde_json::from_value(input.clone())?;
    assert_eq!(parsed.read_ids.as_ref().map(Vec::len), Some(1));
    assert_eq!(parsed.edit_ids.as_ref().map(Vec::len), Some(1));
    ["level", "agent_id", "client_id", "until", "trusted"]
        .into_iter()
        .for_each(|name| {
            let mut invalid = input.clone();
            invalid[name] = "fake".into();
            assert!(serde_json::from_value::<CreateApprovalLinkInput>(invalid).is_err());
        });
    assert!(serde_json::from_value::<CreateApprovalLinkInput>(serde_json::json!({})).is_err());
    Ok(())
}

/// A document can have thousands of files.
#[rstest]
#[case(100, 100, None)]
#[case(101, 100, Some(1))]
fn an_answer_lists_the_first_files_and_counts_the_others(
    #[case] files: usize,
    #[case] listed: usize,
    #[case] more: Option<u64>,
) -> anyhow::Result<()> {
    let one = || FileLeftOut {
        file: RecordName {
            id: RecordUuid::now_v7(),
            title: "scan.pdf".into(),
            sensitive: false,
        },
        archived_at: None,
        cannot_change: false,
    };
    let left = std::iter::repeat_with(one).take(files);
    let answer = serde_json::to_value(ChangeOutput::new(Vec::new(), left.collect()))?;
    assert_eq!(
        answer["files_left_out"].as_array().map(Vec::len),
        Some(listed)
    );
    assert_eq!(answer["more_files_left_out"].as_u64(), more);
    Ok(())
}
