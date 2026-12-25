use myctx_core::error::{AppError, McpErrorCode};
use myctx_core::validated::SecretFieldKey;
use myctx_store::secrets::SecretTarget;
use schemars::JsonSchema;
use serde::Deserialize;

use super::parse_uuid;

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetSecretInput {
    /// Document ID.
    pub id: String,
    /// Exact top-level field name from search_documents.matches or get_document.secret_fields. Provide either key or file_id.
    pub key: Option<String>,
    /// Protected file ID from search_documents.matches or get_document.secret_files.
    pub file_id: Option<String>,
    /// Use only to retry the original request after approval. Omit for later reads, even with remembered access.
    pub request_id: Option<String>,
    pub reason: Option<String>,
}

impl GetSecretInput {
    pub(crate) fn target(&self) -> Result<SecretTarget, AppError> {
        match (&self.key, &self.file_id) {
            (Some(key), None) => Ok(SecretTarget::Field(SecretFieldKey::try_new(key)?)),
            (None, Some(file)) => parse_uuid(file, "file_id").map(SecretTarget::File),
            _ => Err(AppError::tool(
                McpErrorCode::InvalidInput,
                "Provide exactly one key or file_id.",
            )),
        }
    }
}
