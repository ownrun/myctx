//! Read the values of PostgreSQL rows into types that check them.
use std::str::FromStr;

use myctx_caller::ServiceError;
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::error::from_sqlx;

/// Read `text` and `text[]` columns into newtypes or enums.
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
}

fn collect_validated<T>(raw: Vec<String>) -> Result<Vec<T>, ServiceError>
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
    use myctx_types::{AclRole, CircleName, RecordLevel, SpaceName, Tag};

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
}
