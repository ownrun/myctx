use myctx_types::{
    AgentId, ApprovalUuid, ConnectionId, DocumentUuid, FieldVersionUuid, FileUuid, SecretFieldId,
};
use myctx_wire::agents::{ApprovalDecision, SecretApprovalView};
use myctx_wire::content::{RevealedFieldView, SecretUpsertOutcome};
use serde_json::{Value, json};
use uuid::Uuid;

use super::model::{
    MAX_KEY_CHARS, SecretFieldRow, SecretFieldsError, extract_secret_entries, format_secret_val,
    granted_agents_by_field, restored_message, saved_message, secret_changes,
    secret_fields_to_rows,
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
    let result = secret_changes(&rows, &[]);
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

/// Fields with the ids 1, 2 and so on.
fn fields<const N: usize>(values: [(&str, Value); N]) -> anyhow::Result<Vec<RevealedFieldView>> {
    values
        .into_iter()
        .zip(1..)
        .map(|((name, value), id)| {
            Ok(RevealedFieldView {
                id: entry(id)?,
                name: name.to_string(),
                value,
                created_by: "alice".to_string(),
                created_at: "2026-12-20T00:00:00Z".parse()?,
            })
        })
        .collect()
}

fn entry(id: u128) -> anyhow::Result<FieldVersionUuid> {
    Ok(FieldVersionUuid::from_non_nil(Uuid::from_u128(id))?)
}

#[test]
fn rows_get_new_ids_and_an_empty_secret_gets_a_blank_row() -> anyhow::Result<()> {
    let shown = fields([("note", json!("  padded  ")), ("pin", json!(1234))])?;
    assert_eq!(
        extract_secret_entries(&shown),
        [
            ("note".to_string(), "  padded  ".to_string()),
            ("pin".to_string(), "1234".to_string()),
        ]
    );
    let mut next_id = 10;
    let rows = secret_fields_to_rows(&shown, &mut next_id);
    assert_eq!(
        rows.iter().map(|row| row.id).collect::<Vec<_>>(),
        [11_u64, 12]
    );
    assert_eq!(
        secret_fields_to_rows(&[], &mut next_id),
        [SecretFieldRow::blank(13)]
    );
    Ok(())
}

#[test]
fn a_save_sends_only_what_changed() -> anyhow::Result<()> {
    let shown = fields([
        ("changed", json!("old")),
        ("deleted", json!("x")),
        ("reverted", json!(8080)),
        ("same", json!({"host": "db.example"})),
        ("port", json!(5432)),
        (" spaced ", json!("old")),
    ])?;
    let ids: Vec<FieldVersionUuid> = shown.iter().map(|field| field.id).collect();
    let mut next_id = 0;
    let mut rows = secret_fields_to_rows(&shown, &mut next_id);
    assert!(matches!(
        secret_changes(&rows, &ids),
        Err(SecretFieldsError::NoChange)
    ));

    rows.retain(|row| row.key != "deleted");
    rows.iter_mut().for_each(|row| match row.key.as_str() {
        "changed" | " spaced " => row.value = "  new \n ".to_string(),
        "reverted" => {
            row.value = "8081".to_string();
            row.value = "8080".to_string();
        }
        "port" => row.key = "  db_port  ".to_string(),
        _ => {}
    });
    rows.push(text_row(100, "added", "5432"));
    rows.push(text_row(101, "   ", "ignored value"));

    let changes = secret_changes(&rows, &ids)?;
    let sent: Vec<_> = changes
        .fields
        .iter()
        .map(|field| (field.name.as_str(), &field.value, field.replaces))
        .collect();
    assert_eq!(
        sent,
        [
            ("changed", &json!("  new \n "), Some(entry(1)?)),
            // A new name is a new field. Its value keeps the type.
            ("db_port", &json!(5432), None),
            (" spaced ", &json!("  new \n "), Some(entry(6)?)),
            ("added", &json!("5432"), None),
        ]
    );
    assert_eq!(changes.remove, [entry(2)?, entry(5)?]);
    Ok(())
}

#[test]
fn the_last_field_can_be_removed() -> anyhow::Result<()> {
    let changes = secret_changes(&[SecretFieldRow::blank(1)], &[entry(1)?])?;
    assert!(changes.fields.is_empty());
    assert_eq!(changes.remove, [entry(1)?]);
    assert!(matches!(
        secret_changes(&[SecretFieldRow::blank(1)], &[]),
        Err(SecretFieldsError::NoChange)
    ));
    Ok(())
}

#[test]
fn names_are_limited() {
    let named = |length| [text_row(1, format!(" {} ", "k".repeat(length)), "ok")];
    assert!(secret_changes(&named(MAX_KEY_CHARS), &[]).is_ok());
    assert!(matches!(
        secret_changes(&named(MAX_KEY_CHARS + 1), &[]),
        Err(SecretFieldsError::Name(_))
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
fn messages_say_whether_a_save_changed_anything() {
    use SecretUpsertOutcome::{Created, Unchanged, Updated};

    assert_eq!(saved_message(Created), "Added vault secret.");
    assert_eq!(saved_message(Updated), "Saved vault secret.");
    assert_eq!(saved_message(Unchanged), "Nothing changed.");
    assert_eq!(
        restored_message(Updated, "pin"),
        "Restored an earlier value of \"pin\"."
    );
    assert_eq!(
        restored_message(Unchanged, "pin"),
        "Nothing changed. \"pin\" already has this value."
    );
}
