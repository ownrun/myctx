//! Entity UUID decoding and binding helpers for PostgreSQL rows and queries.
use myctx_caller::ServiceError;
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

/// Read `uuid` columns from PostgreSQL rows into validated non-nil entity UUID newtypes.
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
        let raw: Uuid = self.get(column);
        T::try_from(raw).map_err(|err| ServiceError::Internal(err.into()))
    }

    fn opt_entity_uuid<T>(&self, column: &str) -> Result<Option<T>, ServiceError>
    where
        T: TryFrom<Uuid>,
        T::Error: std::error::Error + Send + Sync + 'static,
    {
        let raw: Option<Uuid> = self.get(column);
        raw.map(|id| T::try_from(id).map_err(|err| ServiceError::Internal(err.into())))
            .transpose()
    }
}

/// Convert a `Vec<Uuid>` returned by PostgreSQL into validated non-nil entity UUIDs.
pub fn collect_entity_uuids<T>(raw: Vec<Uuid>) -> Result<Vec<T>, ServiceError>
where
    T: TryFrom<Uuid>,
    T::Error: std::error::Error + Send + Sync + 'static,
{
    raw.into_iter()
        .map(|id| T::try_from(id).map_err(|err| ServiceError::Internal(err.into())))
        .collect()
}

/// Convert a slice of entity UUID newtypes into raw `Uuid` values for `sqlx` array bindings.
pub fn to_raw_uuids<T: Copy + Into<Uuid>>(ids: &[T]) -> Vec<Uuid> {
    ids.iter().copied().map(Into::into).collect()
}
