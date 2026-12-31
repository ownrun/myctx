//! Find enabled accounts without a person, for sign-in and for work of the server.
use jiff::Timestamp;
use myctx_caller::ServiceError;
use myctx_transactions::db::DbPools;
use myctx_transactions::{RowEntityUuid as _, RowTimestamp as _, RowValidated as _, from_sqlx};
use myctx_types::{DisplayName, UserId, Username};
use sqlx::postgres::PgRow;

/// An account that was enabled when it was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnabledUser {
    pub user_id: UserId,
    pub username: Username,
    pub display_name: DisplayName,
    /// Sign-ins and links from before do not count any more.
    pub tokens_valid_after: Option<Timestamp>,
}

impl EnabledUser {
    /// Reads the columns with the names of the fields. The query has to leave out disabled accounts, and `-infinity`
    /// in `tokens_valid_after`.
    pub fn from_row(row: &PgRow) -> Result<Self, ServiceError> {
        Ok(Self {
            user_id: row.entity_uuid("user_id")?,
            username: row.validated("username")?,
            display_name: row.validated("display_name")?,
            tokens_valid_after: row.opt_timestamp("tokens_valid_after"),
        })
    }
}

pub async fn find_enabled_user(
    pools: &DbPools,
    user_id: UserId,
) -> Result<Option<EnabledUser>, ServiceError> {
    sqlx::query(
        "SELECT user_id, username, display_name, NULLIF(tokens_valid_after, '-infinity') AS tokens_valid_after
         FROM mcp.users_ro WHERE enabled AND user_id = $1",
    )
    .bind(user_id.as_uuid())
    .fetch_optional(pools.system())
    .await
    .map_err(from_sqlx)?
    .as_ref()
    .map(EnabledUser::from_row)
    .transpose()
}

pub async fn find_enabled_user_by_name(
    pools: &DbPools,
    username: &Username,
) -> Result<Option<EnabledUser>, ServiceError> {
    sqlx::query(
        "SELECT user_id, username, display_name, NULLIF(tokens_valid_after, '-infinity') AS tokens_valid_after
         FROM mcp.users_ro WHERE enabled AND username = $1",
    )
    .bind(username.as_str())
    .fetch_optional(pools.system())
    .await
    .map_err(from_sqlx)?
    .as_ref()
    .map(EnabledUser::from_row)
    .transpose()
}

/// All of them by username.
pub async fn list_enabled_users(pools: &DbPools) -> Result<Vec<EnabledUser>, ServiceError> {
    sqlx::query(
        "SELECT user_id, username, display_name, NULLIF(tokens_valid_after, '-infinity') AS tokens_valid_after
         FROM mcp.users_ro WHERE enabled ORDER BY username",
    )
    .fetch_all(pools.system())
    .await
    .map_err(from_sqlx)?
    .iter()
    .map(EnabledUser::from_row)
    .collect()
}
