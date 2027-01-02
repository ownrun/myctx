use jiff::Timestamp;
use myctx_connector_host::{PasswordItemKind, RevealedSecret};
use myctx_types::{ConnectedAccountName, ConnectedAccountUuid};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::schema::connected_accounts::NotSearched;

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct SearchPasswordsInput {
    pub query: Option<String>,
    pub kind: Option<PasswordItemKind>,
}

#[derive(Debug, Serialize)]
pub(crate) struct SearchPasswordsOutput {
    pub items: Vec<PasswordHit>,
    /// How many items fit. `items` has only the first ones.
    pub found: usize,
    pub lists: Vec<PasswordListStatus>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_searched: Vec<NotSearched>,
    /// The page where the person updates a list.
    pub update_page: String,
}

/// It names the secrets, but has none of them.
#[derive(Debug, Serialize)]
pub(crate) struct PasswordHit {
    pub account_id: ConnectedAccountUuid,
    pub item_id: Uuid,
    pub kind: PasswordItemKind,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub websites: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub collections: Vec<String>,
    pub secrets: Vec<SecretHit>,
    /// Why an assistant never gets one of them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub never_shown: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub(crate) struct SecretHit {
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// The first three as `search_passwords` returns them.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct GetPasswordInput {
    pub account_id: String,
    pub item_id: String,
    /// Of one of its `secrets`.
    pub key: String,
    /// Why, shown to the person.
    pub reason: String,
    /// After the person allowed it.
    pub request_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct GetPasswordOutput {
    #[serde(serialize_with = "myctx_secret::expose_in_json")]
    pub secret: RevealedSecret,
    /// Only of a one-time code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<Timestamp>,
}

#[derive(Debug, Serialize)]
pub(crate) struct PasswordListStatus {
    pub account_id: ConnectedAccountUuid,
    pub account_name: ConnectedAccountName,
    /// `null` if nothing was read yet.
    pub read_at: Option<Timestamp>,
}
