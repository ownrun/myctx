//! Read IDs from PostgreSQL rows into their types, and give them back to queries.
use myctx_caller::ServiceError;
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::error::{from_sqlx, invalid_value};

/// Read `uuid` columns into the types of our IDs.
pub trait RowEntityUuid {
    fn entity_uuid<T>(&self, column: &str) -> Result<T, ServiceError>
    where
        T: TryFrom<Uuid>,
        T::Error: std::error::Error + Send + Sync + 'static;

    fn opt_entity_uuid<T>(&self, column: &str) -> Result<Option<T>, ServiceError>
    where
        T: TryFrom<Uuid>,
        T::Error: std::error::Error + Send + Sync + 'static;
}

impl RowEntityUuid for PgRow {
    fn entity_uuid<T>(&self, column: &str) -> Result<T, ServiceError>
    where
        T: TryFrom<Uuid>,
        T::Error: std::error::Error + Send + Sync + 'static,
    {
        let raw: Uuid = self.try_get(column).map_err(from_sqlx)?;
        T::try_from(raw).map_err(|err| invalid_value(column, err))
    }

    fn opt_entity_uuid<T>(&self, column: &str) -> Result<Option<T>, ServiceError>
    where
        T: TryFrom<Uuid>,
        T::Error: std::error::Error + Send + Sync + 'static,
    {
        let raw: Option<Uuid> = self.try_get(column).map_err(from_sqlx)?;
        raw.map(|id| T::try_from(id).map_err(|err| invalid_value(column, err)))
            .transpose()
    }
}

/// Turn the IDs of a `uuid[]` column into their type.
pub fn collect_entity_uuids<T>(raw: Vec<Uuid>) -> Result<Vec<T>, ServiceError>
where
    T: TryFrom<Uuid>,
    T::Error: std::error::Error + Send + Sync + 'static,
{
    raw.into_iter()
        .map(|id| T::try_from(id).map_err(|err| ServiceError::Internal(err.into())))
        .collect()
}

/// The IDs in the form that `sqlx` binds as an array.
pub fn to_raw_uuids<T: Copy + Into<Uuid>>(ids: &[T]) -> Vec<Uuid> {
    ids.iter().copied().map(Into::into).collect()
}
