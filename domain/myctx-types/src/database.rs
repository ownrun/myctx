//! Domain types as PostgreSQL values. Bind them in a query and read them from a row.
//! Reading validates: a stored value that the type refuses is a decode error.

use sqlx::encode::IsNull;
use sqlx::error::BoxDynError;
use sqlx::postgres::{PgArgumentBuffer, PgHasArrayType, PgTypeInfo, PgValueRef, Postgres};
use sqlx::{Decode, Encode, Type};
use uuid::Uuid;

use crate::*;

macro_rules! database_types {
    ($raw:ty, |$from:ident| $decode:expr, |$to:ident| $encode:expr, [$($ty:ident),+ $(,)?]) => {$(
        impl Type<Postgres> for $ty {
            fn type_info() -> PgTypeInfo {
                <$raw as Type<Postgres>>::type_info()
            }

            fn compatible(ty: &PgTypeInfo) -> bool {
                <$raw as Type<Postgres>>::compatible(ty)
            }
        }

        impl PgHasArrayType for $ty {
            fn array_type_info() -> PgTypeInfo {
                <$raw as PgHasArrayType>::array_type_info()
            }

            fn array_compatible(ty: &PgTypeInfo) -> bool {
                <$raw as PgHasArrayType>::array_compatible(ty)
            }
        }

        impl<'r> Decode<'r, Postgres> for $ty {
            fn decode(value: PgValueRef<'r>) -> Result<Self, BoxDynError> {
                let $from = <$raw as Decode<Postgres>>::decode(value)?;
                Ok($decode?)
            }
        }

        impl Encode<'_, Postgres> for $ty {
            fn encode_by_ref(&self, buf: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
                let $to = self;
                Encode::<Postgres>::encode($encode, buf)
            }
        }
    )+};
}

database_types!(
    &str,
    |raw| raw.parse(),
    |value| value.as_str(),
    [
        AclRole,
        AgentId,
        AgentName,
        ApprovalDecision,
        AuditReason,
        CircleAccess,
        CircleName,
        DisplayName,
        DocumentTitle,
        ExternalKey,
        GenerationCommitment,
        ImapFolder,
        LinkRelation,
        MultipartUploadStatus,
        OidcEmail,
        OidcProviderId,
        OidcSubject,
        SecretFieldKey,
        Sha256Hex,
        ShortDescription,
        SourceKind,
        SourceName,
        SpaceName,
        StoreName,
        StoredOidcIssuer,
        Tag,
        UploadFilename,
        Username,
    ]
);

database_types!(
    Uuid,
    |raw| Self::try_from(raw),
    |value| value.as_uuid(),
    [
        ApprovalUuid,
        AuthTxUuid,
        BlobId,
        DocumentUuid,
        FileUuid,
        SecretRequestUuid,
        SessionUuid,
        SourceUuid,
        StoreId,
        UploadUuid,
        UserId,
    ]
);
