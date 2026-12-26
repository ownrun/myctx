use axum::body::Bytes;
use myctx_core::types::AclRole;
use myctx_store::access_role;
use myctx_store::secrets::{MAX_SECRET_DATA_BYTES, MAX_SECRET_KEYS};
use rstest::rstest;

use super::*;
use crate::content::dto::*;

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

    // Bulk archive IDs validation: 1..=100, deduplicates preserving order
    assert!(validate_bulk_archive_ids(&[]).is_err());
    let a = DocumentUuid::now_v7();
    let b = DocumentUuid::now_v7();
    let c = DocumentUuid::now_v7();
    assert_eq!(validate_bulk_archive_ids(&[a, b, a, c, b])?, vec![a, b, c]);
    let over_limit: Vec<DocumentUuid> = (0..101).map(|_| DocumentUuid::now_v7()).collect();
    assert!(validate_bulk_archive_ids(&over_limit).is_err());
    let at_limit: Vec<DocumentUuid> = (0..100).map(|_| DocumentUuid::now_v7()).collect();
    assert_eq!(validate_bulk_archive_ids(&at_limit)?.len(), 100);

    // Request payloads reject unknown fields
    let ok_mut: ContentDocumentMutationRequest =
        serde_json::from_str(r#"{"expected_version": 3}"#)?;
    assert_eq!(ok_mut.expected_version, 3);
    assert!(ok_mut.reason.is_none());
    assert!(
        serde_json::from_str::<ContentDocumentMutationRequest>(
            r#"{"expected_version": 3, "extra": true}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<ContentBulkArchiveRequest>(r#"{"ids": [], "unknown": 1}"#).is_err()
    );
    Ok(())
}

#[test]
fn secret_reveal_validation_and_debug_redaction() -> Result<(), Box<dyn std::error::Error>> {
    let (ver, reason) = parse_secret_reveal_body(&Bytes::new())?;
    assert_eq!(ver, None);
    assert_eq!(reason, "Revealed secret in web console");

    let (ver2, reason2) = parse_secret_reveal_body(&Bytes::from_static(b"{}"))?;
    assert_eq!(ver2, None);
    assert_eq!(reason2, "Revealed secret in web console");

    let (ver3, reason3) = parse_secret_reveal_body(&Bytes::from_static(
        br#"{"version": 2, "reason": "Check passport number"}"#,
    ))?;
    assert_eq!(ver3, Some(2));
    assert_eq!(reason3, "Check passport number");

    assert!(parse_secret_reveal_body(&Bytes::from_static(br#"{"version": 0}"#)).is_err());
    assert!(parse_secret_reveal_body(&Bytes::from_static(br#"{"version": -1}"#)).is_err());
    assert!(parse_secret_reveal_body(&Bytes::from_static(br#"{"extra": true}"#)).is_err());
    assert!(parse_secret_reveal_body(&Bytes::from_static(br#"{"reason": "bad\nline"}"#)).is_err());

    let sample = SecretRevealResponse {
        document_id: DocumentUuid::now_v7(),
        space: myctx_types::SpaceName::try_new("alice")?,
        version: 1,
        latest_version: 1,
        is_historical: false,
        updated_by: "alice".to_string(),
        updated_at: "2026-12-14T00:00:00Z".parse()?,
        data: serde_json::json!({"ssn": "123-45-6789"}),
    };
    let dbg = format!("{sample:?}");
    assert!(!dbg.contains("123-45-6789"));
    assert!(!dbg.contains("ssn"));
    assert!(dbg.contains("[REDACTED]"));
    Ok(())
}

#[test]
fn put_secret_request_validation_and_debug_redaction() -> anyhow::Result<()> {
    let req = PutSecretRequest {
        data: serde_json::json!({
            "  passport_number  ": "AB1234567",
            "pin": 9876,
            "active": true,
            "note": null,
        }),
        expected_version: Some(0),
        reason: None,
    };

    // Custom Debug must NEVER leak secret keys or values.
    let dbg = format!("{req:?}");
    assert!(!dbg.contains("AB1234567"));
    assert!(!dbg.contains("passport_number"));
    assert!(!dbg.contains("9876"));
    assert!(dbg.contains("[REDACTED]"));
    assert!(dbg.contains("expected_version: Some(0)"));

    // Valid normalization & default reason.
    let (normalized, exp_ver, reason) = validate_put_secret_payload(&req)?;
    assert_eq!(exp_ver, Some(0));
    assert_eq!(reason, "Updated secret in web console");
    assert_eq!(normalized["passport_number"], "AB1234567");
    assert_eq!(normalized["pin"], 9876);
    assert_eq!(normalized["active"], true);
    assert!(normalized["note"].is_null());

    // Reject unknown fields via deny_unknown_fields.
    assert!(
        serde_json::from_str::<PutSecretRequest>(
            r#"{"data":{"a":"b"},"expected_version":1,"extra":true}"#
        )
        .is_err()
    );

    // Reject non-object data and empty object.
    [
        serde_json::json!([]),
        serde_json::json!("secret"),
        serde_json::json!(123),
        serde_json::json!(null),
        serde_json::json!({}),
    ]
    .into_iter()
    .for_each(|bad_data| {
        let bad = PutSecretRequest {
            data: bad_data,
            expected_version: None,
            reason: None,
        };
        assert!(validate_put_secret_payload(&bad).is_err());
    });

    // Key count boundary: 64 accepted, 65 rejected.
    let mut map_64 = serde_json::Map::new();
    (0..MAX_SECRET_KEYS).for_each(|i| {
        map_64.insert(format!("k{i}"), serde_json::json!("v"));
    });
    assert!(
        validate_put_secret_payload(&PutSecretRequest {
            data: serde_json::Value::Object(map_64.clone()),
            expected_version: None,
            reason: None,
        })
        .is_ok()
    );
    map_64.insert("k_extra".to_string(), serde_json::json!("v"));
    assert!(
        validate_put_secret_payload(&PutSecretRequest {
            data: serde_json::Value::Object(map_64),
            expected_version: None,
            reason: None,
        })
        .is_err()
    );

    // Key length & char checks: 128 accepted, 129 rejected, blank/control/duplicate rejected.
    let ok_key = "a".repeat(128);
    let mut m_ok = serde_json::Map::new();
    m_ok.insert(ok_key, serde_json::json!("ok"));
    assert!(
        validate_put_secret_payload(&PutSecretRequest {
            data: serde_json::Value::Object(m_ok),
            expected_version: None,
            reason: None,
        })
        .is_ok()
    );

    [
        "   ".to_string(),
        "a".repeat(129),
        "bad\nkey".to_string(),
        "bad\0key".to_string(),
        "bad\tkey".to_string(),
    ]
    .into_iter()
    .for_each(|bad_key| {
        let mut m = serde_json::Map::new();
        m.insert(bad_key, serde_json::json!("val"));
        assert!(
            validate_put_secret_payload(&PutSecretRequest {
                data: serde_json::Value::Object(m),
                expected_version: None,
                reason: None,
            })
            .is_err()
        );
    });

    // Duplicate key after trimming rejected.
    assert!(
        validate_put_secret_payload(&PutSecretRequest {
            data: serde_json::json!({"ssn": "1", " ssn ": "2"}),
            expected_version: None,
            reason: None,
        })
        .is_err()
    );

    // NUL byte inside value rejected.
    assert!(
        validate_put_secret_payload(&PutSecretRequest {
            data: serde_json::json!({"ssn": "123\x00456"}),
            expected_version: None,
            reason: None,
        })
        .is_err()
    );

    // Serialized payload size boundary: <= 65_536 bytes ok, > 65_536 rejected.
    let overhead = r#"{"k":""}"#.len();
    let at_limit = "x".repeat(MAX_SECRET_DATA_BYTES - overhead);
    assert!(
        validate_put_secret_payload(&PutSecretRequest {
            data: serde_json::json!({"k": at_limit}),
            expected_version: None,
            reason: None,
        })
        .is_ok()
    );
    let over_limit = "x".repeat(MAX_SECRET_DATA_BYTES - overhead + 1);
    assert!(
        validate_put_secret_payload(&PutSecretRequest {
            data: serde_json::json!({"k": over_limit}),
            expected_version: None,
            reason: None,
        })
        .is_err()
    );

    // Negative expected_version and control-char reason rejected.
    assert!(
        validate_put_secret_payload(&PutSecretRequest {
            data: serde_json::json!({"k": "v"}),
            expected_version: Some(-1),
            reason: None,
        })
        .is_err()
    );
    assert!(
        serde_json::from_value::<PutSecretRequest>(serde_json::json!({
            "data": {"k": "v"},
            "expected_version": 1,
            "reason": "bad\nreason"
        }))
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
    let target = DocumentUuid::now_v7();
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

    let a = DocumentUuid::now_v7();
    let b = DocumentUuid::now_v7();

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

#[tokio::test]
async fn raw_approval_decision_rejects_enum_object_and_preserves_unknown_action_error()
-> anyhow::Result<()> {
    // Reject Serde's externally tagged enum object form at JSON extraction.
    assert!(
        serde_json::from_str::<RawApprovalDecisionInput>(r#"{"action":{"always":null}}"#).is_err()
    );
    assert!(
        serde_json::from_str::<RawApprovalDecisionInput>(r#"{"action":"once","extra":1}"#).is_err()
    );

    [
        ("once", ApprovalAction::Once),
        ("always", ApprovalAction::Always),
        ("deny", ApprovalAction::Deny),
        ("revoke", ApprovalAction::Revoke),
        ("revoke_agent", ApprovalAction::RevokeAgent),
        ("revoke_connection", ApprovalAction::RevokeConnection),
        ("revoke_field", ApprovalAction::RevokeField),
    ]
    .into_iter()
    .try_for_each(|(raw_str, expected)| {
        let raw: RawApprovalDecisionInput =
            serde_json::from_str(&format!(r#"{{"action":"{raw_str}"}}"#))?;
        let parsed = parse_approval_decision(raw)
            .map_err(|_invalid| anyhow::anyhow!("expected `{raw_str}` to parse"))?;
        assert_eq!(parsed.action, expected);
        anyhow::Ok(())
    })?;

    let raw: RawApprovalDecisionInput = serde_json::from_str(r#"{"action":"allow"}"#)?;
    let Err(err) = parse_approval_decision(raw) else {
        anyhow::bail!("unknown action must be rejected");
    };
    let resp = axum::response::IntoResponse::into_response(err);
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(resp.into_body(), 4096).await?;
    let json: serde_json::Value = serde_json::from_slice(&body)?;
    assert_eq!(
        json["error"]["message"],
        "This request is unavailable or the decision is not allowed."
    );
    Ok(())
}

#[test]
fn typed_store_agent_and_approval_entries_match_wire_contracts() -> anyhow::Result<()> {
    use myctx_store::agents::{
        AgentDirectoryEntry, AgentDocumentEntry, AgentDocumentsPage as StoreAgentDocumentsPage,
        AgentTokenEntry,
    };
    use myctx_store::secrets::{InactiveAgent, SecretApprovalDecision, SecretApprovalEntry};
    use myctx_types::{
        AgentId, ApprovalUuid, AuthScope, CircleName, ConnectionId, DocumentUuid, SecretFieldId,
        SpaceName, StoredOidcIssuer,
    };
    use myctx_wire::agents::{
        AgentDocumentsPage as WireAgentDocumentsPage, AgentView, ApprovalDecision,
        InactiveAgentView, SecretApprovalView,
    };

    let hex_a = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let hex_b = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    assert_eq!(
        parse_agent_id(hex_a.to_string()).ok(),
        Some(AgentId::try_new(hex_a)?)
    );
    assert!(parse_agent_id("not-an-agent-id".to_string()).is_err());

    let doc_id = DocumentUuid::now_v7();
    let ts: jiff::Timestamp = "2026-12-20T12:00:00Z".parse()?;

    let dir_entry = AgentDirectoryEntry {
        id: AgentId::try_new(hex_a)?,
        name: "Research Bot".to_string(),
        client: "dyn$bot".to_string(),
        issuer: StoredOidcIssuer::try_new("https://idp.example.com")?,
        seen: ts,
        revision: 3,
        selected: true,
        files: false,
        documents: vec![doc_id],
        circles: vec![CircleName::try_new("family")?],
        tokens: vec![AgentTokenEntry {
            until: ts,
            scopes: vec![AuthScope::ContextRead],
        }],
    };
    let wire_agent: AgentView = serde_json::from_value(serde_json::to_value(&dir_entry)?)?;
    assert_eq!(wire_agent.id, dir_entry.id);
    assert_eq!(wire_agent.circles, dir_entry.circles);

    let store_page = StoreAgentDocumentsPage {
        revision: 3,
        circles: vec![CircleName::try_new("family")?],
        documents: vec![AgentDocumentEntry {
            id: doc_id,
            title: "Home Policy".to_string(),
            space: SpaceName::try_new("family")?,
            role: AclRole::Owner,
            archived: false,
            has_secret: true,
            files: vec!["policy.pdf".to_string()],
            circles: vec![CircleName::try_new("family")?],
        }],
    };
    let wire_page: WireAgentDocumentsPage =
        serde_json::from_value(serde_json::to_value(&store_page)?)?;
    assert_eq!(wire_page.documents[0].role, AclRole::Owner);

    let inactive = InactiveAgent {
        agent_id: AgentId::try_new(hex_a)?,
        name: "Old Bot".to_string(),
    };
    let wire_inactive: InactiveAgentView =
        serde_json::from_value(serde_json::to_value(&inactive)?)?;
    assert_eq!(wire_inactive.agent_id, inactive.agent_id);

    let approval = SecretApprovalEntry {
        id: ApprovalUuid::now_v7(),
        document_id: doc_id,
        title: Some("Home Vault".to_string()),
        space: Some(SpaceName::try_new("family")?),
        key: "wifi_password".to_string(),
        file_id: None,
        issuer: StoredOidcIssuer::try_new("https://idp.example.com")?,
        client_id: "dyn$bot".to_string(),
        connection_id: ConnectionId::try_new(hex_b)?,
        agent_id: AgentId::try_new(hex_a)?,
        access_agent_id: Some(AgentId::try_new(hex_a)?),
        default_name: Some("Assistant".to_string()),
        custom_name: None,
        reported_name: Some("Claude Desktop".to_string()),
        field_id: SecretFieldId::try_new(hex_b)?,
        can_remember: true,
        decision: SecretApprovalDecision::Always,
        requested_at: ts,
        granted_at: Some(ts),
        expires_at: None,
        available: true,
        nested: Some(false),
        earlier_title: None,
    };
    let wire_approval: SecretApprovalView =
        serde_json::from_value(serde_json::to_value(&approval)?)?;
    assert_eq!(wire_approval.decision, ApprovalDecision::Always);
    assert_eq!(wire_approval.agent_id, approval.agent_id);
    Ok(())
}
