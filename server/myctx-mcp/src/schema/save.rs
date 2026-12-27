use jiff::Timestamp;
use myctx_core::error::{AppError, ErrorCode};
use myctx_types::{RecordPrefix, RecordUuid};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::sharing::CircleLinkAccess;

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
pub struct SaveDocumentCircleLink {
    pub circle: String,
    pub access: Option<CircleLinkAccess>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SaveDocumentInput {
    /// Omit to create/upsert. Pass a document or file with `expected_revision` to update.
    pub id: Option<String>,
    pub expected_revision: Option<i32>,
    /// Create only (default personal).
    pub space: Option<String>,
    /// Like `Travel/2026`. Reuse one from `orient`.
    pub prefix: Option<String>,
    /// Title or file name.
    pub title: Option<String>,
    /// Markdown (no raw secrets). For a file, its description.
    pub body: Option<String>,
    /// Lowercase tags.
    pub tags: Option<Vec<String>>,
    /// Synonyms, translations and name variants. No secrets. [] clears.
    pub search_aliases: Option<Vec<String>>,
    /// `YYYY-MM-DD` or RFC 3339.
    pub starts_on: Option<String>,
    pub ends_on: Option<String>,
    /// Your own upsert slug in `space`. Omitted fields keep their values.
    pub external_key: Option<String>,
    /// Create-only circle links.
    pub circles: Option<Vec<SaveDocumentCircleLink>>,
    /// Create-only co-owner roles.
    pub co_owners: Option<Vec<String>>,
    /// Fields to set NULL on update.
    pub clear_fields: Option<Vec<ClearableField>>,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct SaveDocumentOutput {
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
    /// Missing if the person lets the assistant change it, but not read it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<i32>,
    pub revision: i32,
    pub outcome: &'static str,
    pub changed: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub updated_by: String,
}

/// Aliases are phrases, independent of the catalog tag syntax.
pub fn normalize_search_aliases(terms: &[String]) -> Result<Vec<String>, AppError> {
    if terms.len() > 32 {
        return Err(AppError::tool(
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
            return Err(AppError::tool(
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
