//! Read the values of PostgreSQL rows into types that check them.
use std::str::FromStr;

use myctx_caller::ServiceError;
use myctx_sealing::SealedValue;
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::error::from_sqlx;

/// Read `text` and `text[]` columns into newtypes or enums, and encrypted columns into a [`SealedValue`].
pub trait RowValidated {
    fn validated<T>(&self, column: &str) -> Result<T, ServiceError>
    where
        T: FromStr,
        T::Err: std::error::Error + Send + Sync + 'static;

    fn opt_validated<T>(&self, column: &str) -> Result<Option<T>, ServiceError>
    where
        T: FromStr,
        T::Err: std::error::Error + Send + Sync + 'static;

    fn validated_vec<T>(&self, column: &str) -> Result<Vec<T>, ServiceError>
    where
        T: FromStr,
        T::Err: std::error::Error + Send + Sync + 'static;

    fn sealed(&self, column: &str) -> Result<SealedValue, ServiceError>;

    fn opt_sealed(&self, column: &str) -> Result<Option<SealedValue>, ServiceError>;
}

impl RowValidated for PgRow {
    fn validated<T>(&self, column: &str) -> Result<T, ServiceError>
    where
        T: FromStr,
        T::Err: std::error::Error + Send + Sync + 'static,
    {
        let raw: &str = self.try_get(column).map_err(from_sqlx)?;
        raw.parse::<T>()
            .map_err(|err| ServiceError::Internal(err.into()))
    }

    fn opt_validated<T>(&self, column: &str) -> Result<Option<T>, ServiceError>
    where
        T: FromStr,
        T::Err: std::error::Error + Send + Sync + 'static,
    {
        let raw: Option<&str> = self.try_get(column).map_err(from_sqlx)?;
        raw.map(|value| {
            value
                .parse::<T>()
                .map_err(|err| ServiceError::Internal(err.into()))
        })
        .transpose()
    }

    fn validated_vec<T>(&self, column: &str) -> Result<Vec<T>, ServiceError>
    where
        T: FromStr,
        T::Err: std::error::Error + Send + Sync + 'static,
    {
        let raw: Vec<String> = self.try_get(column).map_err(from_sqlx)?;
        collect_validated(raw)
    }

    fn sealed(&self, column: &str) -> Result<SealedValue, ServiceError> {
        sealed_value(self.try_get(column).map_err(from_sqlx)?)
    }

    fn opt_sealed(&self, column: &str) -> Result<Option<SealedValue>, ServiceError> {
        let raw: Option<Vec<u8>> = self.try_get(column).map_err(from_sqlx)?;
        raw.map(sealed_value).transpose()
    }
}

pub(crate) fn sealed_value(raw: Vec<u8>) -> Result<SealedValue, ServiceError> {
    SealedValue::try_new(raw).map_err(|err| ServiceError::Internal(err.into()))
}

/// Convert a `Vec<String>` returned by PostgreSQL into validated domain newtypes or enums.
pub fn collect_validated<T>(raw: Vec<String>) -> Result<Vec<T>, ServiceError>
where
    T: FromStr,
    T::Err: std::error::Error + Send + Sync + 'static,
{
    raw.into_iter()
        .map(|value| {
            value
                .parse::<T>()
                .map_err(|err| ServiceError::Internal(err.into()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use myctx_types::{
        AclRole, CircleName, DocumentTitle, ExternalKey, RecordLevel, SpaceName, Tag, Username,
    };

    use super::*;

    #[test]
    fn collect_validated_parses_newtypes_and_enums() -> anyhow::Result<()> {
        let tags = collect_validated::<Tag>(vec!["  Travel ".into(), "finance".into()])?;
        assert_eq!(
            tags,
            vec![Tag::try_new("travel")?, Tag::try_new("finance")?]
        );

        let empty = collect_validated::<CircleName>(Vec::new())?;
        assert!(empty.is_empty());

        let roles = collect_validated::<AclRole>(vec!["read".into(), "owner".into()])?;
        assert_eq!(roles, vec![AclRole::Read, AclRole::Owner]);

        let levels = collect_validated::<RecordLevel>(vec!["find".into(), "edit".into()])?;
        assert_eq!(levels, vec![RecordLevel::Find, RecordLevel::Edit]);
        Ok(())
    }

    #[test]
    fn collect_validated_maps_invalid_row_values_to_internal_error() {
        let err = collect_validated::<SpaceName>(vec!["alice".into(), "1invalid".into()]);
        assert!(matches!(err, Err(ServiceError::Internal(_))));

        let enum_err = collect_validated::<AclRole>(vec!["admin".into()]);
        assert!(matches!(enum_err, Err(ServiceError::Internal(_))));
    }

    #[test]
    fn pg_row_satisfies_row_validated_bounds() {
        fn check_pg_row_calls(row: &PgRow) -> Result<(), ServiceError> {
            let _space: SpaceName = row.validated("space")?;
            let _member: Username = row.validated("member")?;
            let _title: DocumentTitle = row.validated("title")?;
            let _role: AclRole = row.validated("role")?;
            let _level: RecordLevel = row.validated("level")?;
            let _ext: Option<ExternalKey> = row.opt_validated("external_key")?;
            let _tags: Vec<Tag> = row.validated_vec("tags")?;
            let _circles: Vec<CircleName> = row.validated_vec("circles")?;
            Ok(())
        }
        let _: fn(&PgRow) -> Result<(), ServiceError> = check_pg_row_calls;
    }
}
