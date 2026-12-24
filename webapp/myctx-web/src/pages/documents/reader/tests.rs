use myctx_text::markdown::HeadingEntry;
use myctx_types::SourcePrefix;

use super::*;

#[test]
fn extracts_hex_source_prefix_from_email_external_key() {
    assert_eq!(
        source_prefix_from_external_key("email:0194F0A01111:42")
            .as_ref()
            .map(SourcePrefix::as_str),
        Some("0194f0a01111")
    );
    assert_eq!(source_prefix_from_external_key("email:short:42"), None);
    assert_eq!(source_prefix_from_external_key("paperless:123"), None);
}

#[test]
fn formats_version_conflict_and_archived_conflict_messages() {
    let mut conflict = ApiClientError::version_conflict("stale");
    conflict.details = Some(Box::new(serde_json::json!({
        "current_version": 7,
        "updated_by": "alice"
    })));
    let msg = format_save_conflict_message(&conflict);
    assert!(msg.contains("updated to v7 by alice"));

    let archived = ApiClientError {
        status: 409,
        code: Some("item_archived".to_string()),
        message: "Archived".to_string(),
        reauth_url: None,
        details: None,
        retry_after: None,
        aborted: false,
        timed_out: false,
        ambiguous: false,
    };
    assert!(format_save_conflict_message(&archived).contains("was archived"));
}

#[test]
fn builds_heading_ancestors_for_nested_h3_headings() {
    let headings = vec![
        HeadingEntry {
            id: "sec-a".to_string(),
            level: 2,
            text: "Section A".to_string(),
        },
        HeadingEntry {
            id: "sub-a1".to_string(),
            level: 3,
            text: "Sub A1".to_string(),
        },
        HeadingEntry {
            id: "sec-b".to_string(),
            level: 2,
            text: "Section B".to_string(),
        },
    ];
    let map = build_heading_ancestors(&headings);
    assert_eq!(
        map.get("sub-a1").map(Vec::as_slice),
        Some(&["sec-a".to_string(), "sub-a1".to_string()][..])
    );
    assert_eq!(
        map.get("sec-b").map(Vec::as_slice),
        Some(&["sec-b".to_string()][..])
    );
}
