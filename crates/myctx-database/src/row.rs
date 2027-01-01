//! Read the values of PostgreSQL rows into types that check them.
use std::str::FromStr;

use myctx_caller::ServiceError;
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::error::{from_sqlx, invalid_value};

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
        raw.parse::<T>().map_err(|err| invalid_value(column, err))
    }

    fn opt_validated<T>(&self, column: &str) -> Result<Option<T>, ServiceError>
    where
        T: FromStr,
        T::Err: std::error::Error + Send + Sync + 'static,
    {
        let raw: Option<&str> = self.try_get(column).map_err(from_sqlx)?;
        raw.map(|value| value.parse::<T>().map_err(|err| invalid_value(column, err)))
            .transpose()
    }

    fn validated_vec<T>(&self, column: &str) -> Result<Vec<T>, ServiceError>
    where
        T: FromStr,
        T::Err: std::error::Error + Send + Sync + 'static,
    {
        let raw: Vec<String> = self.try_get(column).map_err(from_sqlx)?;
        collect_validated(column, raw)
    }
}

fn collect_validated<T>(column: &str, raw: Vec<String>) -> Result<Vec<T>, ServiceError>
where
    T: FromStr,
    T::Err: std::error::Error + Send + Sync + 'static,
{
    raw.into_iter()
        .map(|value| value.parse::<T>().map_err(|err| invalid_value(column, err)))
        .collect()
}

#[cfg(test)]
mod tests {
    use myctx_test_database::isolated;
    use myctx_types::{AclRole, CircleName, RecordLevel, SpaceName, Tag, UserId};

    use super::*;
    use crate::RowEntityUuid as _;

    #[test]
    fn collect_validated_parses_newtypes_and_enums() -> anyhow::Result<()> {
        let tags = collect_validated::<Tag>("tags", vec!["  Travel ".into(), "finance".into()])?;
        assert_eq!(
            tags,
            vec![Tag::try_new("travel")?, Tag::try_new("finance")?]
        );

        let empty = collect_validated::<CircleName>("circles", Vec::new())?;
        assert!(empty.is_empty());

        let roles = collect_validated::<AclRole>("roles", vec!["read".into(), "owner".into()])?;
        assert_eq!(roles, vec![AclRole::Read, AclRole::Owner]);

        let levels =
            collect_validated::<RecordLevel>("levels", vec!["find".into(), "edit".into()])?;
        assert_eq!(levels, vec![RecordLevel::Find, RecordLevel::Edit]);
        Ok(())
    }

    #[test]
    fn collect_validated_maps_invalid_row_values_to_internal_error() {
        let named = |err: Option<ServiceError>, column: &str| matches!(err, Some(ServiceError::Internal(err)) if err.to_string().ends_with(column));
        let raw = vec!["alice".into(), "1invalid".into()];
        assert!(named(
            collect_validated::<SpaceName>("spaces", raw).err(),
            "spaces"
        ));
        let raw = vec!["admin".into()];
        assert!(named(
            collect_validated::<AclRole>("roles", raw).err(),
            "roles"
        ));
    }

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL 18"]
    async fn a_value_that_a_type_refuses_names_its_column() -> anyhow::Result<()> {
        isolated(async |db| {
            let row = sqlx::query(
                "SELECT '' AS space, '00000000-0000-0000-0000-000000000000'::uuid AS id",
            )
            .fetch_one(&db.admin)
            .await?;
            let shown = |err: Option<ServiceError>| match err {
                Some(ServiceError::Internal(err)) => format!("{err:#}"),
                other => format!("{other:?}"),
            };
            [
                ("space", shown(row.validated::<SpaceName>("space").err())),
                (
                    "space",
                    shown(row.opt_validated::<SpaceName>("space").err()),
                ),
                ("id", shown(row.entity_uuid::<UserId>("id").err())),
                ("id", shown(row.opt_entity_uuid::<UserId>("id").err())),
            ]
            .into_iter()
            .for_each(|(column, shown)| {
                let expected = format!("cannot read column {column}: ");
                assert!(shown.starts_with(&expected), "{shown}");
            });
            Ok(())
        })
        .await
    }
}
