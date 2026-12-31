use myctx_markdown::{BlockNode, HeadingLevel, InlineNode};
use myctx_types::{ConnectedAccountPrefix, RecordKind, RecordUuid, UserId};
use uuid::Uuid;

use super::*;

#[test]
fn extracts_hex_connected_account_prefix_from_email_external_key() {
    assert_eq!(
        connected_account_prefix_from_external_key("email:0194F0A01111:42")
            .as_ref()
            .map(ConnectedAccountPrefix::as_str),
        Some("0194f0a01111")
    );
    assert_eq!(
        connected_account_prefix_from_external_key("email:short:42"),
        None
    );
    assert_eq!(
        connected_account_prefix_from_external_key("paperless:123"),
        None
    );
}

#[test]
fn formats_version_conflict_and_archived_conflict_messages() {
    let mut conflict = ApiClientError::version_conflict("stale");
    conflict.details = Some(Box::new(serde_json::json!({
        "current_revision": 7,
        "updated_by": "alice"
    })));
    let msg = format_save_conflict_message(RecordKind::Document, &conflict);
    assert!(msg.contains("was changed by alice"));

    let archived = ApiClientError {
        status: 409,
        code: Some("record_archived".to_string()),
        message: "Archived".to_string(),
        reauth_url: None,
        details: None,
        retry_after: None,
        aborted: false,
        timed_out: false,
        ambiguous: false,
    };
    assert!(format_save_conflict_message(RecordKind::Document, &archived).contains("was archived"));
}

#[test]
fn the_table_of_contents_has_three_levels_and_no_headings_from_quotes() -> anyhow::Result<()> {
    let heading = |id: Option<&str>, level| BlockNode::Heading {
        id: id.map(str::to_string),
        level,
        inlines: vec![InlineNode::Strong(vec![InlineNode::Text(
            "Part".to_string(),
        )])],
    };
    let toc = table_of_contents(vec![
        heading(Some("part"), HeadingLevel::H3),
        heading(Some("part-2"), HeadingLevel::H4),
        BlockNode::Blockquote(vec![heading(None, HeadingLevel::H1)]),
    ]);
    assert_eq!(
        toc,
        [HeadingEntry {
            id: "part".to_string(),
            level: HeadingLevel::H3,
            text: "Part".to_string(),
        }]
    );
    Ok(())
}

#[test]
fn builds_heading_ancestors_for_nested_h3_headings() {
    let headings = vec![
        HeadingEntry {
            id: "sec-a".to_string(),
            level: HeadingLevel::H2,
            text: "Section A".to_string(),
        },
        HeadingEntry {
            id: "sub-a1".to_string(),
            level: HeadingLevel::H3,
            text: "Sub A1".to_string(),
        },
        HeadingEntry {
            id: "sec-b".to_string(),
            level: HeadingLevel::H2,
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

#[test]
fn scopes_local_draft_storage_keys_by_user_id() -> anyhow::Result<()> {
    let doc_id = RecordUuid::from_non_nil(Uuid::from_u128(42))?;
    let alice_id = UserId::from_non_nil(Uuid::from_u128(101))?;
    let bob_id = UserId::from_non_nil(Uuid::from_u128(102))?;
    let alice_key = draft_storage_key(alice_id, doc_id);
    let bob_key = draft_storage_key(bob_id, doc_id);
    assert!(alice_key.starts_with(LOCAL_DRAFT_PREFIX));
    assert!(bob_key.starts_with(LOCAL_DRAFT_PREFIX));
    assert_ne!(alice_key, bob_key);
    assert_eq!(
        alice_key,
        format!("{LOCAL_DRAFT_PREFIX}{alice_id}:{doc_id}")
    );
    Ok(())
}

#[test]
fn doc_panel_view_query_parses_aliases_unknowns_and_roundtrips() {
    assert_eq!(
        DocPanel::from_view_query(None, RecordKind::Document),
        DocPanel::Reader
    );
    assert_eq!(
        DocPanel::from_view_query(Some(""), RecordKind::Document),
        DocPanel::Reader
    );
    assert_eq!(
        DocPanel::from_view_query(Some("unknown"), RecordKind::Document),
        DocPanel::Reader
    );
    assert_eq!(
        DocPanel::from_view_query(Some("History"), RecordKind::Document),
        DocPanel::History
    );

    assert_eq!(
        DocPanel::from_view_query(Some("history"), RecordKind::Document),
        DocPanel::History
    );
    assert_eq!(
        DocPanel::from_view_query(Some("links"), RecordKind::Document),
        DocPanel::Relations
    );
    assert_eq!(
        DocPanel::from_view_query(Some("relations"), RecordKind::Document),
        DocPanel::Relations
    );
    assert_eq!(
        DocPanel::from_view_query(Some("files"), RecordKind::Document),
        DocPanel::Files
    );
    assert_eq!(
        DocPanel::from_view_query(Some("access"), RecordKind::Document),
        DocPanel::Access
    );
    // Old links to the secret fields of a document lead to its text, which has them now.
    assert_eq!(
        DocPanel::from_view_query(Some("secret"), RecordKind::Document),
        DocPanel::Reader
    );

    let cases = [
        (DocPanel::Reader, None),
        (DocPanel::History, Some("history")),
        (DocPanel::Relations, Some("links")),
        (DocPanel::Files, Some("files")),
        (DocPanel::Access, Some("access")),
    ];
    cases.into_iter().for_each(|(panel, expected_query)| {
        assert_eq!(panel.as_view_query(RecordKind::Document), expected_query);
        RecordKind::VARIANTS
            .iter()
            .filter(|kind| (**kind, panel) != (RecordKind::File, DocPanel::Relations))
            .for_each(|kind| {
                assert_eq!(
                    DocPanel::from_view_query(panel.as_view_query(*kind), *kind),
                    panel
                );
            });
    });
}
