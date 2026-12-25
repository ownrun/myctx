use serde::{Deserialize, Serialize};

use crate::validated::FileUuid;
use crate::validated::{OidcSubject, StoredOidcIssuer};

/// Structured hit explaining why a document matched a search query (attachment, secret file,
/// or secret field key). Never contains secret values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SearchMatch {
    SecretField {
        key: String,
    },
    SecretFile {
        file_id: FileUuid,
        filename: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        page: Option<u32>,
    },
    File {
        file_id: FileUuid,
        filename: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        page: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        excerpt: Option<String>,
    },
}

impl SearchMatch {
    pub fn label(&self) -> String {
        match self {
            Self::SecretField { key } => format!("Secret field: {key}"),
            Self::SecretFile { filename, page, .. } => match page {
                Some(p) => format!("Secret file: {filename} (page {p})"),
                None => format!("Secret file: {filename}"),
            },
            Self::File { filename, page, .. } => match page {
                Some(p) => format!("File: {filename} (page {p})"),
                None => format!("File: {filename}"),
            },
        }
    }

    pub fn unique_key(&self) -> String {
        match self {
            Self::SecretField { key } => format!("key:{key}"),
            Self::SecretFile { file_id, page, .. } => match page {
                Some(p) => format!("sfile:{file_id}:{p}"),
                None => format!("sfile:{file_id}"),
            },
            Self::File { file_id, page, .. } => match page {
                Some(p) => format!("file:{file_id}:{p}"),
                None => format!("file:{file_id}"),
            },
        }
    }

    pub fn filename(&self) -> Option<&str> {
        match self {
            Self::File { filename, .. } | Self::SecretFile { filename, .. } => {
                Some(filename.as_str())
            }
            Self::SecretField { .. } => None,
        }
    }

    pub fn page(&self) -> Option<u32> {
        match self {
            Self::File { page, .. } | Self::SecretFile { page, .. } => *page,
            Self::SecretField { .. } => None,
        }
    }

    pub fn excerpt(&self) -> Option<&str> {
        match self {
            Self::File { excerpt, .. } => excerpt.as_deref().filter(|s| !s.trim().is_empty()),
            Self::SecretField { .. } | Self::SecretFile { .. } => None,
        }
    }

    pub fn file_id(&self) -> Option<FileUuid> {
        match self {
            Self::File { file_id, .. } | Self::SecretFile { file_id, .. } => Some(*file_id),
            Self::SecretField { .. } => None,
        }
    }

    pub fn is_secret_field(&self) -> bool {
        matches!(self, Self::SecretField { .. })
    }
}

/// Protected file reference returned by `context.secret_file_names(doc)` and `get_document`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFileRef {
    pub file_id: FileUuid,
    pub filename: String,
}

/// Verified MCP client identity passed to `context.observe_agent(client, valid_until)`.
/// Structurally omits `binding`, which `context.observe_agent` explicitly forbids.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentClientIdentity {
    pub issuer: StoredOidcIssuer,
    pub subject: OidcSubject,
    pub client_id: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_match_accessors_and_json_roundtrip() -> anyhow::Result<()> {
        let file_id = FileUuid::now_v7();
        let samples = vec![
            SearchMatch::SecretField {
                key: "policy_pin".to_string(),
            },
            SearchMatch::SecretFile {
                file_id,
                filename: "id-card.pdf".to_string(),
                page: Some(2),
            },
            SearchMatch::File {
                file_id,
                filename: "policy.pdf".to_string(),
                page: None,
                excerpt: Some("Coverage until 2027".to_string()),
            },
        ];

        assert!(samples[0].is_secret_field());
        assert_eq!(samples[0].file_id(), None);
        assert_eq!(samples[0].filename(), None);
        assert_eq!(samples[0].page(), None);
        assert_eq!(samples[0].label(), "Secret field: policy_pin");
        assert_eq!(samples[0].unique_key(), "key:policy_pin");

        assert_eq!(samples[1].file_id(), Some(file_id));
        assert_eq!(samples[1].filename(), Some("id-card.pdf"));
        assert_eq!(samples[1].page(), Some(2));
        assert_eq!(samples[1].excerpt(), None);
        assert_eq!(samples[1].label(), "Secret file: id-card.pdf (page 2)");
        assert_eq!(samples[1].unique_key(), format!("sfile:{file_id}:2"));

        assert_eq!(samples[2].file_id(), Some(file_id));
        assert_eq!(samples[2].filename(), Some("policy.pdf"));
        assert_eq!(samples[2].page(), None);
        assert_eq!(samples[2].excerpt(), Some("Coverage until 2027"));
        assert_eq!(samples[2].label(), "File: policy.pdf");
        assert_eq!(samples[2].unique_key(), format!("file:{file_id}"));

        let json = serde_json::to_string(&samples)?;
        let back: Vec<SearchMatch> = serde_json::from_str(&json)?;
        assert_eq!(back, samples);
        Ok(())
    }

    #[test]
    fn secret_file_ref_and_agent_client_identity_roundtrip() -> anyhow::Result<()> {
        let file_id = FileUuid::now_v7();
        let file_ref = SecretFileRef {
            file_id,
            filename: "passport.pdf".to_string(),
        };
        let file_json = serde_json::to_value(&file_ref)?;
        assert_eq!(
            file_json,
            serde_json::json!({
                "file_id": file_id,
                "filename": "passport.pdf",
            })
        );
        assert_eq!(
            serde_json::from_value::<SecretFileRef>(file_json)?,
            file_ref
        );

        let identity = AgentClientIdentity {
            issuer: StoredOidcIssuer::try_new("https://idp.example.com")?,
            subject: OidcSubject::try_new("sub-alice")?,
            client_id: "claude-mcp".to_string(),
        };
        let id_json = serde_json::to_value(&identity)?;
        assert_eq!(
            id_json,
            serde_json::json!({
                "issuer": "https://idp.example.com",
                "subject": "sub-alice",
                "client_id": "claude-mcp",
            })
        );
        assert!(id_json.get("binding").is_none());
        assert_eq!(
            serde_json::from_value::<AgentClientIdentity>(id_json)?,
            identity
        );
        Ok(())
    }
}
