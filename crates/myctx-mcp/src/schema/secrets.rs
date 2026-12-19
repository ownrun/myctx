use schemars::JsonSchema;
use serde::Deserialize;

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetSecretInput {
    /// Record ID.
    pub id: String,
    /// Exact top-level secret key.
    pub key: String,
    /// Use only to retry the original request after approval. Omit for later reads, even with remembered access.
    pub request_id: Option<String>,
    pub reason: Option<String>,
}
