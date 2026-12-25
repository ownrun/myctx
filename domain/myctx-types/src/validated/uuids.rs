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
    /// Validated non-nil document primary key (`context.documents.id`).
    pub struct DocumentUuid,
    error = DocumentUuidError,
    field = "document_id"
}

non_nil_uuid_type! {
    /// Validated non-nil file primary key (`vault.files.id`).
    pub struct FileUuid,
    error = FileUuidError,
    field = "file_id"
}

non_nil_uuid_type! {
    /// Validated non-nil multipart upload identifier (`mcp.blob_uploads.id`).
    pub struct UploadUuid,
    error = UploadUuidError,
    field = "upload_id"
}

non_nil_uuid_type! {
    /// Validated non-nil external source primary key (`context.sources.id`).
    pub struct SourceUuid,
    error = SourceUuidError,
    field = "source_id"
}

non_nil_uuid_type! {
    /// Validated non-nil durable browser session identifier (`mcp.web_sessions.id`).
    pub struct SessionUuid,
    error = SessionUuidError,
    field = "session_id"
}

non_nil_uuid_type! {
    /// Validated non-nil secret approval / review / grant identifier (`vault.secret_approvals.id`).
    pub struct ApprovalUuid,
    error = ApprovalUuidError,
    field = "approval_id"
}

non_nil_uuid_type! {
    /// Validated non-nil private secret-request retry nonce (`vault.secret_approvals.request_id`).
    /// Kept distinct from [`ApprovalUuid`] so the private caller nonce can never be confused
    /// with the review/grant ID shown in Console approval URLs.
    pub struct SecretRequestUuid,
    error = SecretRequestUuidError,
    field = "request_id"
}

non_nil_uuid_type! {
    /// Validated non-nil OIDC browser auth transaction identifier (`mcp.auth_transactions.id`).
    pub struct AuthTxUuid,
    error = AuthTxUuidError,
    field = "auth_tx_id"
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! assert_entity_uuid_roundtrip {
        ($ty:ident, $err:ident) => {{
            let generated = $ty::now_v7();
            assert!(!generated.as_uuid().is_nil());
            assert_eq!($ty::from_non_nil(generated.into_uuid()), Ok(generated));
            assert_eq!(Uuid::from(generated), generated.as_uuid());
            assert_eq!(generated.as_ref(), &generated.as_uuid());

            let padded = format!("  {}  ", generated);
            assert_eq!($ty::try_new(&padded), Ok(generated));
            assert_eq!(padded.parse::<$ty>(), Ok(generated));
            assert_eq!($ty::try_from(padded.as_str()), Ok(generated));
            assert_eq!($ty::try_from(padded.clone()), Ok(generated));
            assert_eq!($ty::try_from(generated.as_uuid()), Ok(generated));

            assert_eq!($ty::parse(""), Err($err::Empty));
            assert_eq!($ty::parse("   "), Err($err::Empty));
            assert_eq!($ty::parse("not-a-uuid"), Err($err::InvalidUuid));
            assert_eq!(
                $ty::parse("00000000-0000-0000-0000-000000000000"),
                Err($err::NilUuid)
            );
            assert_eq!($ty::from_non_nil(Uuid::nil()), Err($err::NilUuid));

            let json = serde_json::to_string(&generated)?;
            assert_eq!(json, format!("\"{generated}\""));
            let back: $ty = serde_json::from_str(&json)?;
            assert_eq!(back, generated);
            assert!(
                serde_json::from_str::<$ty>("\"00000000-0000-0000-0000-000000000000\"").is_err()
            );
            assert!(serde_json::from_str::<$ty>("\"bad\"").is_err());
        }};
    }

    #[test]
    fn entity_uuid_types_validate_and_roundtrip_strictly() -> anyhow::Result<()> {
        assert_entity_uuid_roundtrip!(DocumentUuid, DocumentUuidError);
        assert_entity_uuid_roundtrip!(FileUuid, FileUuidError);
        assert_entity_uuid_roundtrip!(UploadUuid, UploadUuidError);
        assert_entity_uuid_roundtrip!(SourceUuid, SourceUuidError);
        assert_entity_uuid_roundtrip!(SessionUuid, SessionUuidError);
        assert_entity_uuid_roundtrip!(ApprovalUuid, ApprovalUuidError);
        assert_entity_uuid_roundtrip!(SecretRequestUuid, SecretRequestUuidError);
        assert_entity_uuid_roundtrip!(AuthTxUuid, AuthTxUuidError);
        Ok(())
    }

    #[test]
    fn entity_uuid_types_are_distinct_types() {
        assert_ne!(
            std::any::TypeId::of::<DocumentUuid>(),
            std::any::TypeId::of::<FileUuid>()
        );
        assert_ne!(
            std::any::TypeId::of::<ApprovalUuid>(),
            std::any::TypeId::of::<SecretRequestUuid>()
        );
        assert_ne!(
            std::any::TypeId::of::<UploadUuid>(),
            std::any::TypeId::of::<FileUuid>()
        );
        assert_ne!(
            std::any::TypeId::of::<SourceUuid>(),
            std::any::TypeId::of::<SessionUuid>()
        );
        assert_ne!(
            std::any::TypeId::of::<SessionUuid>(),
            std::any::TypeId::of::<AuthTxUuid>()
        );
    }
}
