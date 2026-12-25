use myctx_types::{AgentId, ApprovalUuid, ConnectionId, DocumentUuid, FileUuid, SecretFieldId};
use myctx_wire::agents::{ApprovalDecision, SecretApprovalView};
use serde_json::json;
use uuid::Uuid;

use super::model::{
    MAX_KEY_CHARS, MAX_SECRET_FIELDS, SecretFieldRow, SecretFieldsError, extract_secret_entries,
    format_secret_val, granted_agents_by_field, secret_data_to_rows, validate_secret_rows,
};

const AGENT_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const CONN_A: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const FIELD_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn sample_approval(
    id: u128,
    key: &str,
    decision: ApprovalDecision,
) -> anyhow::Result<SecretApprovalView> {
    Ok(SecretApprovalView {
        id: ApprovalUuid::from_non_nil(Uuid::from_u128(id))?,
        document_id: DocumentUuid::from_non_nil(Uuid::from_u128(10))?,
        title: Some("Home Vault".to_string()),
        space: Some(myctx_types::SpaceName::try_new("personal")?),
        key: key.to_string(),
        file_id: None,
        issuer: myctx_types::StoredOidcIssuer::try_new("https://idp.example.com")?,
        client_id: "client-fallback".to_string(),
        connection_id: ConnectionId::try_new(CONN_A)?,
        agent_id: AgentId::try_new(AGENT_A)?,
        access_agent_id: None,
        default_name: None,
        custom_name: None,
        reported_name: None,
        field_id: SecretFieldId::try_new(FIELD_A)?,
        can_remember: true,
        decision,
        requested_at: "2026-12-20T00:00:00Z".parse()?,
        granted_at: None,
        expires_at: None,
        available: true,
        nested: None,
        earlier_title: None,
    })
}

#[test]
fn duplicate_secret_keys_report_the_trimmed_name_without_the_value() {
    let rows = [" label ", "label"].map(|key| SecretFieldRow {
        id: 0,
        key: key.to_owned(),
        value: "private contents".to_owned(),
    });
    let result = validate_secret_rows(&rows);
    assert!(matches!(&result, Err(SecretFieldsError::DuplicateKey(key)) if key == "label"));
    assert!(result.is_err_and(|err| !err.to_string().contains("private contents")));
}

#[test]
fn formats_secret_values_across_json_types() {
    assert_eq!(format_secret_val(&serde_json::Value::Null), "");
    assert_eq!(
        format_secret_val(&json!("  raw secret  ")),
        "  raw secret  "
    );
    assert_eq!(format_secret_val(&json!(true)), "true");
    assert_eq!(format_secret_val(&json!(42)), "42");
    assert_eq!(format_secret_val(&json!([1, 2])), "[1,2]");
    assert_eq!(format_secret_val(&json!({"a": 1})), r#"{"a":1}"#);
}

#[test]
fn extracts_secret_entries_for_objects_null_and_scalars() {
    let obj = json!({
        "pin": 1234,
        "note": "  padded  ",
        "empty": null,
    });
    let entries = extract_secret_entries(&obj);
    assert_eq!(
        entries,
        vec![
            ("empty".to_string(), String::new()),
            ("note".to_string(), "  padded  ".to_string()),
            ("pin".to_string(), "1234".to_string()),
        ]
    );

    assert!(extract_secret_entries(&serde_json::Value::Null).is_empty());
    assert!(extract_secret_entries(&json!({})).is_empty());
    assert_eq!(
        extract_secret_entries(&json!("single-secret")),
        vec![("value".to_string(), "single-secret".to_string())]
    );
    assert_eq!(
        extract_secret_entries(&json!(9001)),
        vec![("value".to_string(), "9001".to_string())]
    );
}

#[test]
fn secret_data_to_rows_assigns_monotonic_ids_and_seeds_blank_row_when_empty() {
    let mut next_id = 10;
    let rows = secret_data_to_rows(&json!({"b": "two", "a": "one"}), &mut next_id);
    assert_eq!(next_id, 12);
    assert_eq!(
        rows,
        vec![
            SecretFieldRow {
                id: 11,
                key: "a".to_string(),
                value: "one".to_string(),
            },
            SecretFieldRow {
                id: 12,
                key: "b".to_string(),
                value: "two".to_string(),
            },
        ]
    );

    let empty_rows = secret_data_to_rows(&serde_json::Value::Null, &mut next_id);
    assert_eq!(next_id, 13);
    assert_eq!(
        empty_rows,
        vec![SecretFieldRow {
            id: 13,
            key: String::new(),
            value: String::new(),
        }]
    );

    let empty_obj_rows = secret_data_to_rows(&json!({}), &mut next_id);
    assert_eq!(next_id, 14);
    assert_eq!(empty_obj_rows.len(), 1);
    assert_eq!(empty_obj_rows[0].id, 14);
    assert!(empty_obj_rows[0].key.is_empty());
}

#[test]
fn validate_secret_rows_skips_blank_keys_and_preserves_value_whitespace() {
    let rows = [
        SecretFieldRow {
            id: 1,
            key: "   ".to_string(),
            value: "ignored value".to_string(),
        },
        SecretFieldRow {
            id: 2,
            key: "  wifi_pass  ".to_string(),
            value: "  leading and trailing \n ".to_string(),
        },
        SecretFieldRow {
            id: 3,
            key: String::new(),
            value: String::new(),
        },
    ];
    let parsed = validate_secret_rows(&rows);
    assert!(parsed.is_ok());
    assert_eq!(
        parsed.ok(),
        Some(json!({ "wifi_pass": "  leading and trailing \n " }))
    );
}

#[test]
fn validate_secret_rows_enforces_empty_key_length_and_field_count_limits() {
    assert!(matches!(
        validate_secret_rows(&[]),
        Err(SecretFieldsError::Empty)
    ));
    let only_blank = [SecretFieldRow {
        id: 1,
        key: " \t ".to_string(),
        value: "orphan".to_string(),
    }];
    assert!(matches!(
        validate_secret_rows(&only_blank),
        Err(SecretFieldsError::Empty)
    ));

    let exact_max_key = [SecretFieldRow {
        id: 1,
        key: format!(" {} ", "k".repeat(MAX_KEY_CHARS)),
        value: "ok".to_string(),
    }];
    assert!(validate_secret_rows(&exact_max_key).is_ok());

    let too_long_key = [SecretFieldRow {
        id: 1,
        key: "k".repeat(MAX_KEY_CHARS + 1),
        value: "nope".to_string(),
    }];
    assert!(matches!(
        validate_secret_rows(&too_long_key),
        Err(SecretFieldsError::KeyTooLong)
    ));

    let exact_max_fields: Vec<SecretFieldRow> = (0..MAX_SECRET_FIELDS)
        .map(|i| SecretFieldRow {
            id: i as u64,
            key: format!("field_{i}"),
            value: "v".to_string(),
        })
        .collect();
    assert!(validate_secret_rows(&exact_max_fields).is_ok());

    let too_many_fields: Vec<SecretFieldRow> = (0..=MAX_SECRET_FIELDS)
        .map(|i| SecretFieldRow {
            id: i as u64,
            key: format!("field_{i}"),
            value: "v".to_string(),
        })
        .collect();
    assert!(matches!(
        validate_secret_rows(&too_many_fields),
        Err(SecretFieldsError::TooManyFields)
    ));
}

#[test]
fn granted_agents_by_field_filters_fallbacks_and_deduplicates() -> anyhow::Result<()> {
    // Ignored: file approval (file_id is Some).
    let mut file_approval = sample_approval(1, "pin", ApprovalDecision::Always)?;
    file_approval.file_id = Some(FileUuid::from_non_nil(Uuid::from_u128(999))?);
    file_approval.custom_name = Some("File Agent".to_string());

    // Ignored: Pending decision.
    let mut pending = sample_approval(2, "pin", ApprovalDecision::Pending)?;
    pending.custom_name = Some("Pending Agent".to_string());

    // Fallback 1: custom_name wins over default_name and reported_name.
    let mut custom = sample_approval(3, "pin", ApprovalDecision::Always)?;
    custom.custom_name = Some("Lee Assistant".to_string());
    custom.default_name = Some("Default Name".to_string());
    custom.reported_name = Some("Reported Name".to_string());

    // Duplicate name on same field with Once decision should be deduplicated.
    let mut duplicate = sample_approval(4, "pin", ApprovalDecision::Once)?;
    duplicate.custom_name = Some("Lee Assistant".to_string());

    // Fallback 2: whitespace custom_name falls back to default_name.
    let mut default_only = sample_approval(5, "pin", ApprovalDecision::Once)?;
    default_only.custom_name = Some("   ".to_string());
    default_only.default_name = Some("Family Helper".to_string());
    default_only.reported_name = Some("Reported Name".to_string());

    // Fallback 3: blank custom & default fall back to reported_name.
    let mut reported_only = sample_approval(6, "ssn", ApprovalDecision::Always)?;
    reported_only.custom_name = Some(String::new());
    reported_only.default_name = Some(" ".to_string());
    reported_only.reported_name = Some("Desktop MCP".to_string());

    // Fallback 4: all optional names missing/blank fall back to client_id.
    let mut client_only = sample_approval(7, "ssn", ApprovalDecision::Once)?;
    client_only.reported_name = Some("   ".to_string());
    client_only.client_id = "dyn$client-42".to_string();

    let grouped = granted_agents_by_field(&[
        file_approval,
        pending,
        custom,
        duplicate,
        default_only,
        reported_only,
        client_only,
    ]);

    assert_eq!(grouped.len(), 2);
    assert_eq!(
        grouped.get("pin"),
        Some(&vec![
            "Lee Assistant".to_string(),
            "Family Helper".to_string(),
        ])
    );
    assert_eq!(
        grouped.get("ssn"),
        Some(&vec![
            "Desktop MCP".to_string(),
            "dyn$client-42".to_string(),
        ])
    );
    Ok(())
}
