//! Validated text and enum decoding helpers for PostgreSQL rows and queries.
use std::str::FromStr;

use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::error::AppError;

/// Read `text` and `text[]` columns from PostgreSQL rows into validated domain newtypes or enums.
pub trait RowValidated {
    fn validated<T>(&self, column: &str) -> Result<T, AppError>
    where
        T: FromStr,
        T::Err: std::error::Error + Send + Sync + 'static;

    fn opt_validated<T>(&self, column: &str) -> Result<Option<T>, AppError>
    where
        T: FromStr,
        T::Err: std::error::Error + Send + Sync + 'static;

    fn validated_vec<T>(&self, column: &str) -> Result<Vec<T>, AppError>
    where
        T: FromStr,
        T::Err: std::error::Error + Send + Sync + 'static;
}

impl RowValidated for PgRow {
    fn validated<T>(&self, column: &str) -> Result<T, AppError>
    where
        T: FromStr,
        T::Err: std::error::Error + Send + Sync + 'static,
    {
        let raw: &str = self.try_get(column)?;
        raw.parse::<T>()
            .map_err(|err| AppError::Internal(err.into()))
    }

    fn opt_validated<T>(&self, column: &str) -> Result<Option<T>, AppError>
    where
        T: FromStr,
        T::Err: std::error::Error + Send + Sync + 'static,
    {
        let raw: Option<&str> = self.try_get(column)?;
        raw.map(|value| {
            value
                .parse::<T>()
                .map_err(|err| AppError::Internal(err.into()))
        })
        .transpose()
    }

    fn validated_vec<T>(&self, column: &str) -> Result<Vec<T>, AppError>
    where
        T: FromStr,
        T::Err: std::error::Error + Send + Sync + 'static,
    {
        let raw: Vec<String> = self.try_get(column)?;
        collect_validated(raw)
    }
}

/// Convert a `Vec<String>` returned by PostgreSQL into validated domain newtypes or enums.
pub fn collect_validated<T>(raw: Vec<String>) -> Result<Vec<T>, AppError>
where
    T: FromStr,
    T::Err: std::error::Error + Send + Sync + 'static,
{
    raw.into_iter()
        .map(|value| {
            value
                .parse::<T>()
                .map_err(|err| AppError::Internal(err.into()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use myctx_types::{
        AclRole, ApprovalDecision, CircleName, DocumentTitle, ExternalKey, SecretFieldKey,
        SpaceName, Tag, Username,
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

        let decisions =
            collect_validated::<ApprovalDecision>(vec!["pending".into(), "always".into()])?;
        assert_eq!(
            decisions,
            vec![ApprovalDecision::Pending, ApprovalDecision::Always]
        );
        Ok(())
    }

    #[test]
    fn collect_validated_maps_invalid_row_values_to_internal_error() {
        let err = collect_validated::<SpaceName>(vec!["alice".into(), "1invalid".into()]);
        assert!(matches!(err, Err(AppError::Internal(_))));

        let enum_err = collect_validated::<AclRole>(vec!["admin".into()]);
        assert!(matches!(enum_err, Err(AppError::Internal(_))));
    }

    #[test]
    fn pg_row_satisfies_row_validated_bounds() {
        fn check_pg_row_calls(row: &PgRow) -> Result<(), AppError> {
            let _space: SpaceName = row.validated("space")?;
            let _member: Username = row.validated("member")?;
            let _title: DocumentTitle = row.validated("title")?;
            let _key: SecretFieldKey = row.validated("key")?;
            let _role: AclRole = row.validated("role")?;
            let _decision: ApprovalDecision = row.validated("decision")?;
            let _ext: Option<ExternalKey> = row.opt_validated("external_key")?;
            let _tags: Vec<Tag> = row.validated_vec("tags")?;
            let _circles: Vec<CircleName> = row.validated_vec("circles")?;
            Ok(())
        }
        let _: fn(&PgRow) -> Result<(), AppError> = check_pg_row_calls;
    }
}
