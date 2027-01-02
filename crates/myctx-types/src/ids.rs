use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};
use uuid::Uuid;

macro_rules! non_nil_uuid_type {
    (
        $(#[$meta:meta])*
        pub struct $ty:ident,
        error = $err:ident,
        field = $field:literal
    ) => {
        #[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
        pub enum $err {
            #[error("{} must not be empty", $field)]
            Empty,
            #[error("{} must be a valid UUID", $field)]
            InvalidUuid,
            #[error("{} must not be the nil UUID", $field)]
            NilUuid,
        }

        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
        #[serde(transparent)]
        #[repr(transparent)]
        pub struct $ty(Uuid);

        impl $ty {
            /// Generate a fresh RFC 9562 UUIDv7 identifier.
            #[must_use]
            pub fn now_v7() -> Self {
                Self(Uuid::now_v7())
            }

            /// Parse a trimmed UUID string, rejecting the nil UUID.
            pub fn try_new(raw: impl AsRef<str>) -> Result<Self, $err> {
                Self::parse(raw.as_ref())
            }

            /// Parse a trimmed UUID string, rejecting the nil UUID.
            pub fn parse(raw: &str) -> Result<Self, $err> {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err($err::Empty);
                }
                let parsed = Uuid::parse_str(trimmed).map_err(|_not_a_uuid| $err::InvalidUuid)?;
                Self::from_non_nil(parsed)
            }

            /// Construct from a `uuid::Uuid`, rejecting `Uuid::nil()`.
            pub fn from_non_nil(id: Uuid) -> Result<Self, $err> {
                if id.is_nil() {
                    return Err($err::NilUuid);
                }
                Ok(Self(id))
            }

            /// Return the underlying `uuid::Uuid`.
            #[must_use]
            pub const fn as_uuid(&self) -> Uuid {
                self.0
            }

            /// Consume and return the underlying `uuid::Uuid`.
            #[must_use]
            pub const fn into_uuid(self) -> Uuid {
                self.0
            }
        }

        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }

        impl FromStr for $ty {
            type Err = $err;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s)
            }
        }

        impl TryFrom<Uuid> for $ty {
            type Error = $err;

            fn try_from(value: Uuid) -> Result<Self, Self::Error> {
                Self::from_non_nil(value)
            }
        }

        impl TryFrom<&str> for $ty {
            type Error = $err;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::parse(value)
            }
        }

        impl TryFrom<String> for $ty {
            type Error = $err;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::parse(&value)
            }
        }

        impl From<$ty> for Uuid {
            fn from(value: $ty) -> Self {
                value.0
            }
        }

        impl AsRef<Uuid> for $ty {
            fn as_ref(&self) -> &Uuid {
                &self.0
            }
        }

        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let raw = String::deserialize(deserializer)?;
                Self::parse(&raw).map_err(serde::de::Error::custom)
            }
        }
    };
}

non_nil_uuid_type! {
    /// Validated immutable non-nil user UUID (`context.users.id`).
    pub struct UserId,
    error = UserIdError,
    field = "user_id"
}

non_nil_uuid_type! {
    /// Validated non-nil ID of a document or file (`context.records.id`).
    pub struct RecordUuid,
    error = RecordUuidError,
    field = "record_id"
}

non_nil_uuid_type! {
    /// Validated non-nil ID of one version of a record (`context.record_versions.id`).
    pub struct VersionUuid,
    error = VersionUuidError,
    field = "version_id"
}

non_nil_uuid_type! {
    /// What a caller passes to open a file: its record, or one of its versions. Links from before files were
    /// records hold the ID of a version. Only PostgreSQL knows which one it is.
    pub struct RecordOrVersionUuid,
    error = RecordOrVersionUuidError,
    field = "file_id"
}

impl From<RecordUuid> for RecordOrVersionUuid {
    fn from(id: RecordUuid) -> Self {
        Self(id.0)
    }
}

impl From<VersionUuid> for RecordOrVersionUuid {
    fn from(id: VersionUuid) -> Self {
        Self(id.0)
    }
}

non_nil_uuid_type! {
    /// Validated non-nil multipart upload identifier (`mcp.blob_uploads.id`).
    pub struct UploadUuid,
    error = UploadUuidError,
    field = "upload_id"
}

non_nil_uuid_type! {
    /// Validated non-nil connected account primary key (`ingest.connected_accounts.id`).
    pub struct ConnectedAccountUuid,
    error = ConnectedAccountUuidError,
    field = "connected_account_id"
}

non_nil_uuid_type! {
    /// One file uploaded or moved to the trash in a connected account.
    pub struct FileChangeUuid,
    error = FileChangeUuidError,
    field = "file_change_id"
}

non_nil_uuid_type! {
    /// One version of the outgoing settings that the owner chose for a mailbox.
    pub struct MailSetupUuid,
    error = MailSetupUuidError,
    field = "mail_setup_id"
}

non_nil_uuid_type! {
    /// One mail that myctx moved, or wanted to move (`ingest.mail_changes.id`).
    pub struct MailChangeUuid,
    error = MailChangeUuidError,
    field = "mail_change_id"
}

non_nil_uuid_type! {
    /// Validated non-nil durable browser session identifier (`mcp.web_sessions.id`).
    pub struct SessionUuid,
    error = SessionUuidError,
    field = "session_id"
}

non_nil_uuid_type! {
    /// Validated non-nil ID of a question about records (`context.record_grants.question_id`), as in `/a/{id}`.
    pub struct QuestionUuid,
    error = QuestionUuidError,
    field = "question_id"
}

non_nil_uuid_type! {
    /// Validated non-nil ID of one call of an assistant (`context.audit_log.call_id`). A later call has a higher one.
    pub struct CallUuid,
    error = CallUuidError,
    field = "call_id"
}

non_nil_uuid_type! {
    /// Validated non-nil OIDC browser auth transaction identifier (`mcp.auth_transactions.id`).
    pub struct AuthTxUuid,
    error = AuthTxUuidError,
    field = "auth_tx_id"
}

impl_json_schema_delegate! {
    UserId => String,
    RecordUuid => String,
    VersionUuid => String,
    RecordOrVersionUuid => String,
    UploadUuid => String,
    ConnectedAccountUuid => String,
    SessionUuid => String,
    QuestionUuid => String,
    CallUuid => String,
    AuthTxUuid => String,
}

#[cfg(test)]
mod tests;
