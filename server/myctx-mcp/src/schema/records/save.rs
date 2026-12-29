use jiff::Timestamp;
use myctx_caller::{ErrorCode, ServiceError};
use myctx_types::{RecordPrefix, RecordUuid};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::schema::access::sharing::CircleLinkAccess;

pub const MAX_CREATE_CIRCLES: usize = 10;
pub const MAX_CREATE_CO_OWNERS: usize = 20;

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
pub struct SaveRecordCircleLink {
    pub circle: String,
    pub access: Option<CircleLinkAccess>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SaveRecordInput {
    /// Document or file to update.
    pub id: Option<String>,
    pub expected_revision: Option<i32>,
    /// Create only (default personal).
    pub space: Option<String>,
    /// Like `Travel/2026`. Reuse one from `orient`.
    pub prefix: Option<String>,
    /// Title or file name.
    pub title: Option<String>,
    /// All of the Markdown, not only a part. For a file, its description or what it says.
    pub body: Option<String>,
    /// Lowercase.
    pub tags: Option<Vec<String>>,
    /// Synonyms, translations, name variants. No secrets. Send all again with a new title or body.
    pub search_aliases: Option<Vec<String>>,
    /// `YYYY-MM-DD` or RFC 3339.
    pub starts_on: Option<String>,
    pub ends_on: Option<String>,
    /// Your upsert slug, while it is in `space`.
    pub external_key: Option<String>,
    /// Create only: encrypt the body. Later reads need approval.
    pub sensitive: Option<bool>,
    /// Create only.
    pub circles: Option<Vec<SaveRecordCircleLink>>,
    /// Create only.
    pub co_owners: Option<Vec<String>>,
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

/// Aliases are phrases, independent of the catalog tag syntax.
pub fn normalize_search_aliases(terms: &[String]) -> Result<Vec<String>, ServiceError> {
    if terms.len() > 32 {
        return Err(ServiceError::tool(
            ErrorCode::InvalidInput,
            "Provide at most 32 search aliases.",
        ));
    }
    let mut result = terms.iter().map(|term| {
        let term = term.trim().to_lowercase();
        if !term.chars().any(char::is_alphanumeric)
            || term.chars().any(char::is_control)
            || term.chars().count() > 63
            || term
                .split(|c: char| !c.is_alphanumeric())
                .any(|w| w.chars().count() > 40)
        {
            return Err(ServiceError::tool(
                ErrorCode::InvalidInput,
                "Use short search aliases with letters or digits (max 63 characters, 40 per word).",
            ));
        }
        Ok(term)
    }).collect::<Result<Vec<_>, _>>()?;
    result.sort();
    result.dedup();
    Ok(result)
}
