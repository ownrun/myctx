//! Maintenance as the database owner `context`. The access rules do not limit the owner.
#![expect(
    clippy::disallowed_types,
    reason = "it defines the types that say whose rights apply"
)]

use std::ops::{Deref, DerefMut};

use anyhow::{Context as _, Result};
use myctx_database::transfers::publish::upload_lock;
use myctx_types::{UserId, VersionUuid};
use sqlx::{PgConnection, PgPool, Postgres, Transaction};

/// A transaction with the rights of the database owner. The access rules do not apply to it, so only this crate can
/// start one.
#[derive(Debug)]
#[must_use = "it is undone unless it is committed"]
pub struct OwnerTx(Transaction<'static, Postgres>);

impl OwnerTx {
    pub(crate) async fn begin(pool: &PgPool) -> sqlx::Result<Self> {
        pool.begin().await.map(Self)
    }

    pub async fn commit(self) -> sqlx::Result<()> {
        self.0.commit().await
    }

    pub async fn rollback(self) -> sqlx::Result<()> {
        self.0.rollback().await
    }

    /// Add, change, merge or link people one after the other. `02_users.sql` takes it too, before any row of a user.
    pub(crate) async fn lock_users(&mut self) -> sqlx::Result<()> {
        self.lock_number(7104).await
    }

    /// Count the open invites and add one, without another command in between.
    pub(crate) async fn lock_invites(&mut self) -> sqlx::Result<()> {
        self.lock_number(7103).await
    }

    /// What a person sets for assistants changes only under this lock. Take it before the row of the user, as
    /// `10_approvals.sql` does.
    pub(crate) async fn lock_assistant_settings(&mut self, user: UserId) -> sqlx::Result<()> {
        self.lock_name(&user.to_string(), 507).await
    }

    /// The server publishes or removes what an upload in parts stored under the same lock.
    pub(crate) async fn lock_upload(&mut self, version: VersionUuid) -> sqlx::Result<()> {
        self.lock_name(&upload_lock(version), 0).await
    }

    async fn lock_number(&mut self, number: i64) -> sqlx::Result<()> {
        sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
            .bind(number)
            .execute(&mut **self)
            .await?;
        Ok(())
    }

    async fn lock_name(&mut self, name: &str, seed: i64) -> sqlx::Result<()> {
        sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1, $2))")
            .bind(name)
            .bind(seed)
            .execute(&mut **self)
            .await?;
        Ok(())
    }
}

impl Deref for OwnerTx {
    type Target = PgConnection;

    fn deref(&self) -> &PgConnection {
        &self.0
    }
}

impl DerefMut for OwnerTx {
    fn deref_mut(&mut self) -> &mut PgConnection {
        &mut self.0
    }
}

/// Require a login as the table owner `context`. Row rules would hide files from another role,
/// and an administrator would run code that `context` can replace.
pub async fn assert_owner(pool: &PgPool) -> Result<()> {
    // No functions, casts or operators: `context` could shadow them.
    let (session, current): (String, String) = sqlx::query_as("SELECT session_user, current_user")
        .fetch_one(pool)
        .await
        .context("failed querying the database login")?;
    if session != "context" || current != "context" {
        anyhow::bail!(
            "this command must log in as the database owner `context`, got login {session:?} with role {current:?}"
        );
    }
    Ok(())
}

/// Start a transaction whose changes the audit log records with this reason.
pub async fn begin_owner_tx(pool: &PgPool, reason: &str) -> sqlx::Result<OwnerTx> {
    let mut tx = OwnerTx::begin(pool).await?;
    sqlx::query(
        "SELECT pg_catalog.set_config('myctx.actor', 'myctx-cli', true),
                pg_catalog.set_config('myctx.reason', $1, true)",
    )
    .bind(reason)
    .execute(&mut *tx)
    .await?;
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use myctx_test_database::isolated;

    use super::*;

    #[tokio::test]
    #[ignore = "requires disposable PostgreSQL 18"]
    async fn the_server_waits_for_the_locks_of_the_owner() -> Result<()> {
        isolated(async |db| {
            let owner = PgPool::connect(&db.owner_url).await?;
            let alice = UserId::from_non_nil(db.create_user("alice").await?)?;
            let version = VersionUuid::from_non_nil(uuid::Uuid::from_u128(1))?;
            // The first sign-in of somebody new, as in the rules of `02_users.sql`.
            let sign_in = async || -> Result<()> {
                let mut tx = db.admin.begin().await?;
                sqlx::query("SET LOCAL lock_timeout = '200ms'")
                    .execute(&mut *tx)
                    .await?;
                sqlx::query(
                    "SELECT mcp.provision_oidc_user('https://id.example', 'bob', 'bob', 'Bob', '')",
                )
                .execute(&mut *tx)
                .await?;
                tx.rollback().await?;
                Ok(())
            };
            let free = async |name: String, seed: i64| -> sqlx::Result<bool> {
                sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(hashtextextended($1, $2))")
                    .bind(name)
                    .bind(seed)
                    .fetch_one(&db.admin)
                    .await
            };

            let mut tx = OwnerTx::begin(&owner).await?;
            sign_in().await?;
            tx.lock_users().await?;
            tx.lock_assistant_settings(alice).await?;
            tx.lock_upload(version).await?;
            let Err(waited) = sign_in().await else {
                anyhow::bail!("nobody can be added now");
            };
            assert!(format!("{waited:#}").contains("lock timeout"), "{waited:#}");
            assert!(!free(alice.to_string(), 507).await?);
            assert!(!free(upload_lock(version), 0).await?);

            tx.commit().await?;
            sign_in().await?;
            assert!(free(alice.to_string(), 507).await?);
            assert!(free(upload_lock(version), 0).await?);
            owner.close().await;
            Ok(())
        })
        .await
    }
}
