use jiff::Timestamp;
use myctx_types::{RecordPrefix, RecordUuid};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum ClearableField {
    StartsOn,
    EndsOn,
    ExternalKey,
    Prefix,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(inline)]
pub struct TextEdit {
    pub old_text: String,
    pub new_text: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SaveRecordInput {
    pub id: Option<String>,
    pub expected_revision: Option<i32>,
    /// Create only (default personal).
    pub space: Option<String>,
    pub prefix: Option<String>,
    /// Title or file name.
    pub title: Option<String>,
    /// Replaces all Markdown. For a file, its description or what it says.
    pub text: Option<String>,
    /// Not with `text`. Copy `old_text` exactly. Must occur once. Empty `new_text` deletes. All or none.
    pub edits: Option<Vec<TextEdit>>,
    pub tags: Option<Vec<String>>,
    /// Replaces all synonyms and translations. No secrets.
    pub search_aliases: Option<Vec<String>>,
    /// `YYYY-MM-DD` or RFC 3339.
    pub starts_on: Option<String>,
    pub ends_on: Option<String>,
    /// Upsert key in `space`.
    pub external_key: Option<String>,
    /// Create only: encrypt the text. Later reads need approval.
    pub sensitive: Option<bool>,
    pub clear_fields: Option<Vec<ClearableField>>,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct SaveRecordOutput {
    pub id: RecordUuid,
    pub space: String,
    pub title: String,
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starts_on: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_on: Option<Timestamp>,
    pub prefix: RecordPrefix,
    pub sensitive: bool,
    /// The page for the person.
    pub console_url: String,
    /// Missing if the assistant needed an approval.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<i32>,
    pub revision: i32,
    pub outcome: &'static str,
    pub changed: bool,
    /// What was there before, such as an old password, stays in the history. Only the person can delete it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub earlier_versions_kept: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub updated_by: String,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn each_edit_needs_both_texts_and_nothing_else() -> anyhow::Result<()> {
        let schema = serde_json::to_value(schemars::schema_for!(SaveRecordInput))?;
        assert_eq!(schema["required"], json!(["reason"]));
        let edit = &schema["properties"]["edits"]["items"];
        assert_eq!(edit["required"], json!(["old_text", "new_text"]));
        assert_eq!(edit["additionalProperties"], false);
        let parse = |edit| {
            serde_json::from_value::<SaveRecordInput>(json!({ "edits": [edit], "reason": "test" }))
        };
        let input = parse(json!({ "old_text": "a", "new_text": "" }))?;
        assert_eq!(input.edits.map(|edits| edits.len()), Some(1));
        // Without the new text, it is not clear if the piece should go away.
        assert!(parse(json!({ "old_text": "a" })).is_err());
        assert!(parse(json!({ "new_text": "a" })).is_err());
        assert!(parse(json!({ "old_text": "a", "new_text": "", "all": true })).is_err());
        Ok(())
    }
}
