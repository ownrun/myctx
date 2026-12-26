use std::collections::BTreeMap;
use std::time::Duration;

use myctx_wire::agents::{ApprovalDecision, SecretApprovalView};
use myctx_wire::content::SecretUpsertOutcome;

pub(super) const MAX_SECRET_FIELDS: usize = 64;
pub(super) const MAX_KEY_CHARS: usize = 128;
pub(super) const SECRET_AUTOHIDE: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq)]
pub(super) struct OriginalSecretValue {
    pub(super) formatted: String,
    pub(super) raw: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct SecretFieldRow {
    pub(super) id: u64,
    pub(super) key: String,
    pub(super) value: String,
    pub(super) original: Option<OriginalSecretValue>,
}

impl SecretFieldRow {
    pub(super) fn blank(id: u64) -> Self {
        Self {
            id,
            key: String::new(),
            value: String::new(),
            original: None,
        }
    }

    pub(super) fn from_value(id: u64, key: String, raw: serde_json::Value) -> Self {
        let formatted = format_secret_val(&raw);
        Self {
            id,
            key,
            value: formatted.clone(),
            original: Some(OriginalSecretValue { formatted, raw }),
        }
    }

    pub(super) fn to_json_value(&self) -> serde_json::Value {
        match &self.original {
            Some(orig) if orig.formatted == self.value => orig.raw.clone(),
            _ => serde_json::Value::String(self.value.clone()),
        }
    }
}

pub(super) fn format_secret_val(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::Null => String::new(),
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

pub(in crate::pages::documents) fn extract_secret_entries(
    data: &serde_json::Value,
) -> Vec<(String, String)> {
    match data {
        serde_json::Value::Object(map) => map
            .iter()
            .map(|(k, v)| (k.clone(), format_secret_val(v)))
            .collect(),
        serde_json::Value::Null => Vec::new(),
        other => vec![("value".to_string(), format_secret_val(other))],
    }
}

pub(super) fn secret_data_to_rows(
    data: &serde_json::Value,
    next_id: &mut u64,
) -> Vec<SecretFieldRow> {
    let mut rows: Vec<SecretFieldRow> = match data {
        serde_json::Value::Object(map) => map
            .iter()
            .map(|(key, value)| {
                *next_id += 1;
                SecretFieldRow::from_value(*next_id, key.clone(), value.clone())
            })
            .collect(),
        serde_json::Value::Null => Vec::new(),
        other => {
            *next_id += 1;
            vec![SecretFieldRow::from_value(
                *next_id,
                "value".to_string(),
                other.clone(),
            )]
        }
    };
    if rows.is_empty() {
        *next_id += 1;
        rows.push(SecretFieldRow::blank(*next_id));
    }
    rows
}

#[derive(Debug, thiserror::Error)]
pub(super) enum SecretFieldsError {
    #[error("Field key exceeds {MAX_KEY_CHARS} characters.")]
    KeyTooLong,
    #[error("Duplicate field key \"{0}\".")]
    DuplicateKey(String),
    #[error("Add at least one named field before saving.")]
    Empty,
    #[error("A vault secret can contain at most {MAX_SECRET_FIELDS} fields.")]
    TooManyFields,
}

pub(super) fn validate_secret_rows(
    rows: &[SecretFieldRow],
) -> Result<serde_json::Value, SecretFieldsError> {
    let mut map = serde_json::Map::new();
    rows.iter().try_for_each(|row| {
        let k = row.key.trim();
        if k.is_empty() {
            return Ok(());
        }
        if k.chars().count() > MAX_KEY_CHARS {
            return Err(SecretFieldsError::KeyTooLong);
        }
        if map.contains_key(k) {
            return Err(SecretFieldsError::DuplicateKey(k.to_owned()));
        }
        map.insert(k.to_string(), row.to_json_value());
        Ok(())
    })?;
    if map.is_empty() {
        return Err(SecretFieldsError::Empty);
    }
    if map.len() > MAX_SECRET_FIELDS {
        return Err(SecretFieldsError::TooManyFields);
    }
    Ok(serde_json::Value::Object(map))
}

pub(super) fn granted_agents_by_field(
    approvals: &[SecretApprovalView],
) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    approvals.iter().for_each(|row| {
        if row.file_id.is_some() {
            return;
        }
        if !matches!(
            row.decision,
            ApprovalDecision::Always | ApprovalDecision::Once
        ) {
            return;
        }
        let field_key = row.key.clone();
        let name = row
            .custom_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| row.default_name.as_deref().filter(|s| !s.trim().is_empty()))
            .or_else(|| {
                row.reported_name
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or(&row.client_id)
            .to_string();
        let list = map.entry(field_key).or_default();
        if !list.contains(&name) {
            list.push(name);
        }
    });
    map
}

/// What to tell a person after they save the secret.
pub(super) fn saved_message(outcome: SecretUpsertOutcome, version: i32) -> String {
    match outcome {
        SecretUpsertOutcome::Created => format!("Added vault secret (v{version})."),
        SecretUpsertOutcome::Updated => format!("Saved vault secret (v{version})."),
        SecretUpsertOutcome::Unchanged => {
            format!("Nothing changed. The vault secret is still v{version}.")
        }
    }
}

/// What to tell a person after they restore version `from`.
pub(super) fn restored_message(outcome: SecretUpsertOutcome, from: i32, version: i32) -> String {
    match outcome {
        SecretUpsertOutcome::Created | SecretUpsertOutcome::Updated => {
            format!("Restored vault secret from v{from} as v{version}.")
        }
        SecretUpsertOutcome::Unchanged => {
            format!("Nothing changed. v{version} already has the values of v{from}.")
        }
    }
}
