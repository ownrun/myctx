//! Somebody else was faster.
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{ErrorCode, ServiceError};

/// Structured optimistic-lock conflict details returned by versioned document mutations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionConflictDetails {
    pub expected_revision: i32,
    pub current_revision: i32,
    pub updated_by: String,
    pub updated_at: Timestamp,
}

impl VersionConflictDetails {
    pub fn to_json(&self) -> Value {
        json!({
            "expected_revision": self.expected_revision,
            "current_revision": self.current_revision,
            "updated_by": self.updated_by,
            "updated_at": self.updated_at,
        })
    }

    pub fn into_app_error(&self, recovery_guidance: Option<&str>) -> ServiceError {
        let message = match recovery_guidance {
            Some(hint) if !hint.is_empty() => format!(
                "It was changed in the meantime (expected revision {}, current revision {}). {hint}",
                self.expected_revision, self.current_revision
            ),
            _ => format!(
                "It was changed in the meantime (expected revision {}, current revision {}).",
                self.expected_revision, self.current_revision
            ),
        };
        ServiceError::tool_with_details(ErrorCode::VersionConflict, message, self.to_json())
    }

    pub fn from_app_error(err: &ServiceError) -> Option<Self> {
        match err {
            ServiceError::Tool {
                code: ErrorCode::VersionConflict,
                details: Some(details),
                ..
            } => serde_json::from_value(details.clone()).ok(),
            _ => None,
        }
    }
}
