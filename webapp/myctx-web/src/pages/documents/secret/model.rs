use std::collections::{BTreeMap, BTreeSet};

use myctx_types::{FieldVersionUuid, SecretFieldKey, SecretFieldKeyError};
use myctx_wire::agents::{ApprovalDecision, SecretApprovalView};
use myctx_wire::content::{RevealedFieldView, SecretFieldInput, SecretUpsertOutcome};

pub(super) const MAX_KEY_CHARS: usize = 128;

#[derive(Debug, Clone, PartialEq)]
pub(super) struct OriginalSecretValue {
    pub(super) id: FieldVersionUuid,
    pub(super) name: String,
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

    pub(super) fn from_field(id: u64, field: &RevealedFieldView) -> Self {
        let formatted = format_secret_val(&field.value);
        Self {
            id,
            key: field.name.clone(),
            value: formatted.clone(),
            original: Some(OriginalSecretValue {
                id: field.id,
                name: field.name.clone(),
                formatted,
                raw: field.value.clone(),
            }),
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
    fields: &[RevealedFieldView],
) -> Vec<(String, String)> {
    fields
        .iter()
        .map(|field| (field.name.clone(), format_secret_val(&field.value)))
        .collect()
}

pub(super) fn secret_fields_to_rows(
    fields: &[RevealedFieldView],
    next_id: &mut u64,
) -> Vec<SecretFieldRow> {
    let mut rows: Vec<SecretFieldRow> = fields
        .iter()
        .map(|field| {
            *next_id += 1;
            SecretFieldRow::from_field(*next_id, field)
        })
        .collect();
    if rows.is_empty() {
        *next_id += 1;
        rows.push(SecretFieldRow::blank(*next_id));
    }
    rows
}

#[derive(Debug, thiserror::Error)]
pub(super) enum SecretFieldsError {
    #[error(transparent)]
    Name(#[from] SecretFieldKeyError),
    #[error("Duplicate field name \"{0}\".")]
    DuplicateKey(String),
    #[error("Nothing changed. Add, change or remove a field before you save.")]
    NoChange,
}

/// What a save changes. Fields that stay the same are left out, so their approvals stay.
#[derive(Debug, Default, PartialEq)]
pub(super) struct SecretChanges {
    pub(super) fields: Vec<SecretFieldInput>,
    pub(super) remove: Vec<FieldVersionUuid>,
}

/// Compare the form with the fields that it showed when it was opened.
pub(super) fn secret_changes(
    rows: &[SecretFieldRow],
    shown: &[FieldVersionUuid],
) -> Result<SecretChanges, SecretFieldsError> {
    let mut names = BTreeSet::new();
    let mut kept = BTreeSet::new();
    let mut fields = Vec::new();
    rows.iter().try_for_each(|row| {
        let name = row.key.trim();
        if name.is_empty() {
            return Ok(());
        }
        if !names.insert(name) {
            return Err(SecretFieldsError::DuplicateKey(name.to_owned()));
        }
        // A value belongs to the name of its field, so a new name is a new field.
        let same_field = row.original.as_ref().filter(|old| old.name.trim() == name);
        if let Some(old) = same_field {
            kept.insert(old.id);
            if old.formatted == row.value {
                return Ok(());
            }
        }
        fields.push(SecretFieldInput {
            // An old name can have spaces around it. The server compares names exactly.
            name: SecretFieldKey::try_new(same_field.map_or(name, |old| old.name.as_str()))?,
            value: row.to_json_value(),
            replaces: same_field.map(|old| old.id),
        });
        Ok(())
    })?;
    let remove: Vec<FieldVersionUuid> = shown
        .iter()
        .copied()
        .filter(|id| !kept.contains(id))
        .collect();
    if fields.is_empty() && remove.is_empty() {
        return Err(SecretFieldsError::NoChange);
    }
    Ok(SecretChanges { fields, remove })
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
pub(super) fn saved_message(outcome: SecretUpsertOutcome) -> &'static str {
    match outcome {
        SecretUpsertOutcome::Created => "Added vault secret.",
        SecretUpsertOutcome::Updated => "Saved vault secret.",
        SecretUpsertOutcome::Unchanged => "Nothing changed.",
    }
}

/// What to tell a person after they restore an earlier value of the field `name`.
pub(super) fn restored_message(outcome: SecretUpsertOutcome, name: &str) -> String {
    match outcome {
        SecretUpsertOutcome::Created | SecretUpsertOutcome::Updated => {
            format!("Restored an earlier value of \"{name}\".")
        }
        SecretUpsertOutcome::Unchanged => {
            format!("Nothing changed. \"{name}\" already has this value.")
        }
    }
}
