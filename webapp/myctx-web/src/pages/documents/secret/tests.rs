use myctx_types::{AgentId, ApprovalUuid, ConnectionId, DocumentUuid, FileUuid, SecretFieldId};
use myctx_wire::agents::{ApprovalDecision, SecretApprovalView};
use myctx_wire::content::SecretUpsertOutcome;
use serde_json::json;
use uuid::Uuid;

use super::model::{
    MAX_KEY_CHARS, MAX_SECRET_FIELDS, SecretFieldRow, SecretFieldsError, extract_secret_entries,
    format_secret_val, granted_agents_by_field, restored_message, saved_message,
    secret_data_to_rows, validate_secret_rows,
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

fn text_row(id: u64, key: impl Into<String>, value: impl Into<String>) -> SecretFieldRow {
    SecretFieldRow {
        id,
        key: key.into(),
        value: value.into(),
        original: None,
    }
}

#[test]
fn duplicate_secret_keys_report_the_trimmed_name_without_the_value() {
    let rows = [" label ", "label"].map(|key| text_row(0, key, "private contents"));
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
            SecretFieldRow::from_value(11, "a".to_string(), json!("one")),
            SecretFieldRow::from_value(12, "b".to_string(), json!("two")),
        ]
    );

    let empty_rows = secret_data_to_rows(&serde_json::Value::Null, &mut next_id);
    assert_eq!(next_id, 13);
    assert_eq!(empty_rows, vec![SecretFieldRow::blank(13)]);

    let empty_obj_rows = secret_data_to_rows(&json!({}), &mut next_id);
    assert_eq!(next_id, 14);
    assert_eq!(empty_obj_rows.len(), 1);
    assert_eq!(empty_obj_rows[0], SecretFieldRow::blank(14));
}

#[test]
fn secret_rows_round_trip_preserves_non_string_types_when_editing_another_field() {
    let mut next_id = 0;
    let initial = json!({
        "port": 5432,
        "ratio": 1.5,
        "tls": true,
        "verify_peer": false,
        "empty": null,
        "tags": ["prod", "db"],
        "nested": {"host": "db.example", "retries": 3},
        "password": "old",
    });

    let mut rows = secret_data_to_rows(&initial, &mut next_id);
    if let Some(password_row) = rows.iter_mut().find(|r| r.key == "password") {
        password_row.value = "new".to_string();
    }

    let saved = validate_secret_rows(&rows);
    assert_eq!(
        saved.ok(),
        Some(json!({
            "port": 5432,
            "ratio": 1.5,
            "tls": true,
            "verify_peer": false,
            "empty": null,
            "tags": ["prod", "db"],
            "nested": {"host": "db.example", "retries": 3},
            "password": "new",
        }))
    );
}

#[test]
fn secret_rows_preserve_types_on_key_rename_and_stringify_edited_or_added_rows() {
    let mut next_id = 0;
    let initial = json!({
        "port": 5432,
        "reverted": 8080,
        "timeout": 30,
        "tls": true,
        "still_null": null,
        "edited_null": null,
        "nested": {"host": "db.example"},
        "items": [1, 2],
    });

    let mut rows = secret_data_to_rows(&initial, &mut next_id);
    rows.iter_mut().for_each(|row| match row.key.as_str() {
        "port" => row.key = "  db_port  ".to_string(),
        "reverted" => {
            row.value = "8081".to_string();
            row.value = "8080".to_string();
        }
        "timeout" => row.value = "60".to_string(),
        "tls" => row.value = "false".to_string(),
        "edited_null" => row.value = "foo".to_string(),
        "nested" => row.value = r#"{"host":"alt.example"}"#.to_string(),
        "items" => row.value = "[1,2,3]".to_string(),
        _ => {}
    });

    // Newly added rows have no original typed value and always serialize as strings.
    let mut added_number = SecretFieldRow::blank(100);
    added_number.key = "new_port".to_string();
    added_number.value = "5432".to_string();
    rows.push(added_number);

    let mut added_bool = SecretFieldRow::blank(101);
    added_bool.key = "new_flag".to_string();
    added_bool.value = "true".to_string();
    rows.push(added_bool);

    let mut added_empty = SecretFieldRow::blank(102);
    added_empty.key = "new_empty".to_string();
    rows.push(added_empty);

    let saved = validate_secret_rows(&rows);
    assert_eq!(
        saved.ok(),
        Some(json!({
            "db_port": 5432,
            "reverted": 8080,
            "timeout": "60",
            "tls": "false",
            "still_null": null,
            "edited_null": "foo",
            "nested": r#"{"host":"alt.example"}"#,
            "items": "[1,2,3]",
            "new_port": "5432",
            "new_flag": "true",
            "new_empty": "",
        }))
    );
}

#[test]
fn secret_data_to_rows_preserves_scalar_root_type() {
    let mut next_id = 0;
    let rows = secret_data_to_rows(&json!(9001), &mut next_id);
    assert_eq!(
        validate_secret_rows(&rows).ok(),
        Some(json!({"value": 9001}))
    );
}

#[test]
fn validate_secret_rows_skips_blank_keys_and_preserves_value_whitespace() {
    let rows = [
        text_row(1, "   ", "ignored value"),
        text_row(2, "  wifi_pass  ", "  leading and trailing \n "),
        SecretFieldRow::blank(3),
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
    let only_blank = [text_row(1, " \t ", "orphan")];
    assert!(matches!(
        validate_secret_rows(&only_blank),
        Err(SecretFieldsError::Empty)
    ));

    let exact_max_key = [text_row(
        1,
        format!(" {} ", "k".repeat(MAX_KEY_CHARS)),
        "ok",
    )];
    assert!(validate_secret_rows(&exact_max_key).is_ok());

    let too_long_key = [text_row(1, "k".repeat(MAX_KEY_CHARS + 1), "nope")];
    assert!(matches!(
        validate_secret_rows(&too_long_key),
        Err(SecretFieldsError::KeyTooLong)
    ));

    let exact_max_fields: Vec<SecretFieldRow> = (0..MAX_SECRET_FIELDS)
        .map(|i| text_row(i as u64, format!("field_{i}"), "v"))
        .collect();
    assert!(validate_secret_rows(&exact_max_fields).is_ok());

    let too_many_fields: Vec<SecretFieldRow> = (0..=MAX_SECRET_FIELDS)
        .map(|i| text_row(i as u64, format!("field_{i}"), "v"))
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

#[test]
fn messages_say_whether_a_save_made_a_new_version() {
    use SecretUpsertOutcome::{Created, Unchanged, Updated};

    assert_eq!(saved_message(Created, 1), "Added vault secret (v1).");
    assert_eq!(saved_message(Updated, 2), "Saved vault secret (v2).");
    assert_eq!(
        saved_message(Unchanged, 2),
        "Nothing changed. The vault secret is still v2."
    );
    assert_eq!(
        restored_message(Updated, 1, 3),
        "Restored vault secret from v1 as v3."
    );
    assert_eq!(
        restored_message(Unchanged, 1, 2),
        "Nothing changed. v2 already has the values of v1."
    );
}
