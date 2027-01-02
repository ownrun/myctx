use myctx_console_api::records::{
    ChangeRecordsRequest, CreateDocumentLinkRequest, DeleteDocumentLinkRequest,
    DocumentLinkDirection,
};
use rstest::rstest;

use super::*;

#[test]
fn content_mutation_validation() -> anyhow::Result<()> {
    // Between 1 and 100 records, each once, with the revisions of the page.
    let (a, b) = (RecordUuid::now_v7(), RecordUuid::now_v7());
    let some = |ids: &[RecordUuid], shown: &[(RecordUuid, i32)], all| {
        records_to_change(ids, shown.iter().copied().collect(), all).ok()
    };
    let both = RecordsToChange::from([(a, Some(3)), (b, None)]);
    assert_eq!(some(&[a, b, a, b], &[(a, 3)], false), Some(both));
    assert!(some(&[a, a], &[(a, 3)], true).is_some());
    assert_eq!(some(&[a, b], &[(a, 3)], true), None);
    assert!(some(&[a, b], &[(a, 3), (b, 1)], true).is_some());
    assert_eq!(some(&[a], &[(b, 1)], false), None);
    assert_eq!(some(&[], &[], false), None);
    let many: Vec<_> = (0..101).map(|_| RecordUuid::now_v7()).collect();
    assert_eq!(some(&many, &[], false), None);
    assert_eq!(some(&many[1..], &[], false).map(|all| all.len()), Some(100));

    let request = serde_json::json!({ "ids": [a], "expected_revisions": { a.to_string(): 3 } });
    let parsed: ChangeRecordsRequest = serde_json::from_value(request.clone())?;
    assert_eq!(parsed.expected_revisions, BTreeMap::from([(a, 3)]));
    assert!(parsed.reason.is_none());
    assert_eq!(
        serde_json::to_value(&parsed)?["expected_revisions"],
        request["expected_revisions"]
    );
    assert!(
        serde_json::from_value::<ChangeRecordsRequest>(
            serde_json::json!({ "ids": [a], "extra": 1 })
        )
        .is_err()
    );
    Ok(())
}

#[rstest]
#[case::part_of("part_of", Some("part_of"))]
#[case::evidence_for("  Evidence_For  ", Some("evidence_for"))]
#[case::supersedes("supersedes", Some("supersedes"))]
#[case::related_to("related_to", Some("related_to"))]
#[case::custom_slug("exhibit_2a", Some("exhibit_2a"))]
#[case::empty("", None)]
#[case::whitespace("   ", None)]
#[case::leading_digit("1part_of", None)]
#[case::leading_underscore("_part_of", None)]
#[case::dash("part-of", None)]
#[case::space_inside("part of", None)]
#[case::non_ascii("связь", None)]
fn document_link_relation_validation_cases(#[case] raw: &str, #[case] expected: Option<&str>) {
    let target = RecordUuid::now_v7();
    let parsed = serde_json::from_value::<CreateDocumentLinkRequest>(serde_json::json!({
        "to_id": target,
        "relation": raw
    }));
    assert_eq!(
        parsed.ok().map(|r| r.relation.into_inner()).as_deref(),
        expected
    );
}

#[test]
fn document_link_requests() -> anyhow::Result<()> {
    use myctx_types::ShortDescription;

    let b = RecordUuid::now_v7();

    // Relation max length boundary via production JSON deserialization: 32 accepted, 33 rejected.
    assert!(
        serde_json::from_value::<CreateDocumentLinkRequest>(serde_json::json!({
            "to_id": b,
            "relation": "a".repeat(32)
        }))
        .is_ok()
    );
    assert!(
        serde_json::from_value::<CreateDocumentLinkRequest>(serde_json::json!({
            "to_id": b,
            "relation": "a".repeat(33)
        }))
        .is_err()
    );

    // Note validation via production JSON deserialization: omitted, null, blank, trimmed,
    // 500-char limit, and control-character rejection.
    let omitted: CreateDocumentLinkRequest = serde_json::from_value(serde_json::json!({
        "to_id": b,
        "relation": "related_to"
    }))?;
    assert_eq!(omitted.note.unwrap_or_default().as_str(), "");
    let null_note: CreateDocumentLinkRequest = serde_json::from_value(serde_json::json!({
        "to_id": b,
        "relation": "related_to",
        "note": null
    }))?;
    assert_eq!(null_note.note.unwrap_or_default().as_str(), "");
    let blank_note: CreateDocumentLinkRequest = serde_json::from_value(serde_json::json!({
        "to_id": b,
        "relation": "related_to",
        "note": "   "
    }))?;
    assert_eq!(blank_note.note.unwrap_or_default().as_str(), "");
    let trimmed_note: CreateDocumentLinkRequest = serde_json::from_value(serde_json::json!({
        "to_id": b,
        "relation": "related_to",
        "note": "  Joint lease exhibit A  "
    }))?;
    assert_eq!(
        trimmed_note.note.unwrap_or_default().as_str(),
        "Joint lease exhibit A"
    );
    assert!(
        serde_json::from_value::<CreateDocumentLinkRequest>(serde_json::json!({
            "to_id": b,
            "relation": "related_to",
            "note": "n".repeat(ShortDescription::MAX_CHARS)
        }))
        .is_ok()
    );
    [
        "n".repeat(ShortDescription::MAX_CHARS + 1),
        "bad\nnewline".to_string(),
        "bad\0nul".to_string(),
        "bad\ttab".to_string(),
    ]
    .into_iter()
    .for_each(|bad_note| {
        assert!(
            serde_json::from_value::<CreateDocumentLinkRequest>(serde_json::json!({
                "to_id": b,
                "relation": "related_to",
                "note": bad_note
            }))
            .is_err()
        );
    });

    // Direction parsing: None defaults to Outgoing, trimmed & case-insensitive, rejects unknown values.
    assert_eq!(
        serde_json::from_value::<DeleteDocumentLinkRequest>(serde_json::json!({
            "to_id": b,
            "relation": "part_of"
        }))?
        .direction
        .unwrap_or_default(),
        DocumentLinkDirection::Outgoing
    );
    assert_eq!(
        serde_json::from_value::<DocumentLinkDirection>(serde_json::json!(" outgoing "))?,
        DocumentLinkDirection::Outgoing
    );
    assert_eq!(
        serde_json::from_value::<DocumentLinkDirection>(serde_json::json!("INCOMING"))?,
        DocumentLinkDirection::Incoming
    );
    assert!(serde_json::from_value::<DocumentLinkDirection>(serde_json::json!("")).is_err());
    assert!(serde_json::from_value::<DocumentLinkDirection>(serde_json::json!("both")).is_err());

    // Unknown fields are refused.
    assert!(
        serde_json::from_str::<CreateDocumentLinkRequest>(&format!(
            r#"{{"to_id":"{b}","relation":"part_of","extra":1}}"#
        ))
        .is_err()
    );

    assert!(
        serde_json::from_str::<DeleteDocumentLinkRequest>(&format!(
            r#"{{"to_id":"{b}","relation":"part_of","extra":true}}"#
        ))
        .is_err()
    );

    Ok(())
}
