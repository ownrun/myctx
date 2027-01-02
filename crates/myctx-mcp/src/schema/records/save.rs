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
pub struct SaveRecordInput {
    /// Document or file to update.
    pub id: Option<String>,
    pub expected_revision: Option<i32>,
    /// Create only (default personal).
    pub space: Option<String>,
    /// Like `Travel/2026`.
    pub prefix: Option<String>,
    /// Title or file name.
    pub title: Option<String>,
    /// Replaces all Markdown. For a file, its description or what it says.
    pub text: Option<String>,
    /// Update instead of `text`. Copy each piece exactly. It must occur once. All or none.
    pub old_texts: Option<Vec<String>>,
    /// One replacement per piece, in order. Empty string deletes.
    pub new_texts: Option<Vec<String>>,
    /// Lowercase.
    pub tags: Option<Vec<String>>,
    /// Synonyms, translations, name variants. No secrets. Replaces all. Without it, they stay.
    pub search_aliases: Option<Vec<String>>,
    /// `YYYY-MM-DD` or RFC 3339.
    pub starts_on: Option<String>,
    pub ends_on: Option<String>,
    /// Your upsert slug, while it is in `space`.
    pub external_key: Option<String>,
    /// Create only: encrypt the text. Later reads need approval.
    pub sensitive: Option<bool>,
    /// Update only.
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
    fn save_record_takes_two_flat_lists_of_texts() -> anyhow::Result<()> {
        let schema = serde_json::to_value(schemars::schema_for!(SaveRecordInput))?;
        assert_eq!(schema["required"], json!(["reason"]));
        ["old_texts", "new_texts"].into_iter().for_each(|name| {
            assert_eq!(schema["properties"][name]["items"]["type"], "string");
        });
        let input: SaveRecordInput = serde_json::from_value(json!({
            "reason": "test", "old_texts": ["one", "two"], "new_texts": ["", "2"]
        }))?;
        assert_eq!(input.old_texts, Some(vec!["one".into(), "two".into()]));
        assert_eq!(input.new_texts, Some(vec!["".into(), "2".into()]));
        assert!(
            serde_json::from_value::<SaveRecordInput>(json!({
                "reason": "test", "old_texts": [{"old_text": "one", "new_text": ""}]
            }))
            .is_err()
        );
        Ok(())
    }
}
