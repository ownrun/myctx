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

    fn from_app_error(err: &ServiceError) -> Option<Self> {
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

impl ServiceError {
    /// Add to a version conflict what to do now. Any other error stays as it is.
    pub fn advise_after_conflict(self, advice: &str) -> Self {
        match VersionConflictDetails::from_app_error(&self) {
            Some(details) => details.into_app_error(Some(advice)),
            None => self,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_version_conflict_gets_advice() -> Result<(), jiff::Error> {
        let details = VersionConflictDetails {
            expected_revision: 2,
            current_revision: 5,
            updated_by: "alice".to_string(),
            updated_at: "2026-12-15T00:00:00Z".parse()?,
        };
        let advised = details
            .into_app_error(None)
            .advise_after_conflict("Reload and try again.");
        assert_eq!(advised.code(), ErrorCode::VersionConflict);
        assert_eq!(
            advised.public_message(),
            "It was changed in the meantime (expected revision 2, current revision 5). Reload and try again."
        );
        assert_eq!(
            VersionConflictDetails::from_app_error(&advised),
            Some(details)
        );
        let other = ServiceError::tool(ErrorCode::NotFound, "Not found.");
        assert_eq!(
            other.advise_after_conflict("Reload.").public_message(),
            "Not found."
        );
        Ok(())
    }
}
