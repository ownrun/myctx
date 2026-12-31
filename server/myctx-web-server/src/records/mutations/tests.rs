use myctx_console_api::records::{
    ChangeRecordsRequest, CreateDocumentLinkRequest, DeleteDocumentLinkRequest,
    DocumentLinkDirection,
};
use myctx_database::access::access_role;
use myctx_types::AclRole;
use rstest::rstest;

use super::*;

#[test]
fn content_mutation_validation_and_access_level_mapping() -> anyhow::Result<()> {
    use crate::http::validate_reason;

    assert_eq!(access_role(3), AclRole::Owner);
    assert_eq!(access_role(2), AclRole::Write);
    assert_eq!(access_role(1), AclRole::Read);
    assert_eq!(access_role(0), AclRole::Read);

    // Reason defaults, trims, enforces 500-char limit and blocks control chars
    assert_eq!(
        validate_reason(None, "Archived from web console")?,
        "Archived from web console"
    );
    assert_eq!(
        validate_reason(Some("   "), "Restored from web console")?,
        "Restored from web console"
    );
    assert_eq!(
        validate_reason(Some("  Superseded by 2026 scan  "), "default")?,
        "Superseded by 2026 scan"
    );
    assert!(validate_reason(Some(&"a".repeat(500)), "d").is_ok());
    assert!(validate_reason(Some(&"a".repeat(501)), "d").is_err());
    assert!(validate_reason(Some("bad\nnewline"), "d").is_err());
    assert!(validate_reason(Some("bad\0nul"), "d").is_err());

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
fn document_link_create_and_delete_validation() -> anyhow::Result<()> {
    use myctx_types::{LinkRelation, ShortDescription};

    let a = RecordUuid::now_v7();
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
    assert_eq!(validate_create_document_link(a, &omitted)?.note, "");
    let null_note: CreateDocumentLinkRequest = serde_json::from_value(serde_json::json!({
        "to_id": b,
        "relation": "related_to",
        "note": null
    }))?;
    assert_eq!(validate_create_document_link(a, &null_note)?.note, "");
    let blank_note: CreateDocumentLinkRequest = serde_json::from_value(serde_json::json!({
        "to_id": b,
        "relation": "related_to",
        "note": "   "
    }))?;
    assert_eq!(validate_create_document_link(a, &blank_note)?.note, "");
    let trimmed_note: CreateDocumentLinkRequest = serde_json::from_value(serde_json::json!({
        "to_id": b,
        "relation": "related_to",
        "note": "  Joint lease exhibit A  "
    }))?;
    assert_eq!(
        validate_create_document_link(a, &trimmed_note)?.note,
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

    // Create validation: valid + self-link rejection + unknown fields rejection.
    let created = validate_create_document_link(
        a,
        &CreateDocumentLinkRequest {
            to_id: b,
            relation: LinkRelation::try_new(" Evidence_For ")?,
            note: Some(ShortDescription::try_new("  Exhibit A ")?),
            reason: None,
        },
    )?;
    assert_eq!(created.from_id, a);
    assert_eq!(created.to_id, b);
    assert_eq!(created.relation, "evidence_for");
    assert_eq!(created.note, "Exhibit A");
    assert_eq!(created.reason, "Linked document in web console");

    assert!(
        validate_create_document_link(
            a,
            &CreateDocumentLinkRequest {
                to_id: a,
                relation: LinkRelation::try_new("related_to")?,
                note: None,
                reason: None,
            },
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<CreateDocumentLinkRequest>(&format!(
            r#"{{"to_id":"{b}","relation":"part_of","extra":1}}"#
        ))
        .is_err()
    );

    // Delete validation: outgoing vs incoming endpoint mapping, self-link & unknown field rejection.
    let del_out = validate_delete_document_link(
        a,
        &DeleteDocumentLinkRequest {
            to_id: b,
            relation: LinkRelation::try_new("Part_Of")?,
            direction: None,
            reason: None,
        },
    )?;
    assert_eq!(del_out.from_id, a);
    assert_eq!(del_out.to_id, b);
    assert_eq!(del_out.direction, DocumentLinkDirection::Outgoing);
    assert_eq!(del_out.relation, "part_of");
    assert_eq!(del_out.reason, "Removed document link in web console");

    let del_in = validate_delete_document_link(
        a,
        &DeleteDocumentLinkRequest {
            to_id: b,
            relation: LinkRelation::try_new("evidence_for")?,
            direction: Some(DocumentLinkDirection::Incoming),
            reason: Some(AuditReason::try_new("  Cleanup duplicate link ")?),
        },
    )?;
    assert_eq!(del_in.from_id, b);
    assert_eq!(del_in.to_id, a);
    assert_eq!(del_in.direction, DocumentLinkDirection::Incoming);
    assert_eq!(del_in.relation, "evidence_for");
    assert_eq!(del_in.reason, "Cleanup duplicate link");

    assert!(
        validate_delete_document_link(
            a,
            &DeleteDocumentLinkRequest {
                to_id: a,
                relation: LinkRelation::try_new("part_of")?,
                direction: None,
                reason: None,
            },
        )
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
