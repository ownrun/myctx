//! Do the access rules, migrations and upgrades of the database work?
#![expect(
    clippy::disallowed_types,
    reason = "the tests of the database switch between all roles"
)]

use std::ops::AsyncFnOnce;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Weak};

use anyhow::{Context, Result};
use futures_util::FutureExt as _;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, Executor, PgConnection, PgPool, Postgres, Transaction};
use tokio::sync::{Semaphore, SemaphorePermit, oneshot};
use url::Url;
use uuid::Uuid;

#[derive(Clone)]
pub struct TestDatabase {
    slot: Weak<SemaphorePermit<'static>>,
    pub name: String,
    pub admin: PgPool,
    pub owner_url: String,
}

// Start with the same extensions for migrations, restores and application tests.
// Keep cleanup outside the unwind boundary, including failures during setup.
async fn with_database(
    pool: &PgPool,
    url: &str,
    password: &str,
    source: &str,
    slot: &Arc<SemaphorePermit<'static>>,
    ready: oneshot::Sender<TestDatabase>,
    released: oneshot::Receiver<()>,
) -> Result<()> {
    let name = format!("lc_e2e_{}", Uuid::now_v7().simple());
    pool.execute(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE {name} OWNER context TEMPLATE {source}"
    )))
    .await?;

    let outcome = AssertUnwindSafe(async {
        let admin_url = replace_db_and_creds(url, None, None, &name)?;
        let admin = PgPoolOptions::new()
            .max_connections(4)
            .connect(&admin_url)
            .await?;
        admin
            .execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
            .await?;
        admin
            .execute("CREATE EXTENSION IF NOT EXISTS unaccent")
            .await?;
        let owner_url = replace_db_and_creds(url, Some("context"), Some(password), &name)?;
        let db = TestDatabase {
            slot: Arc::downgrade(slot),
            name: name.clone(),
            admin,
            owner_url,
        };
        if ready.send(db.clone()).is_ok() {
            // Both release and caller cancellation finish the fixture.
            released.await.unwrap_or_default();
        }
        db.admin.close().await;
        Ok(())
    })
    .catch_unwind()
    .await;
    finish(outcome, drop_database(pool, &name).await)
}

fn finish(outcome: std::thread::Result<Result<()>>, cleanup: Result<()>) -> Result<()> {
    match outcome {
        Ok(Ok(())) => cleanup,
        Ok(Err(error)) => match cleanup {
            Ok(()) => Err(error),
            Err(other) => Err(error.context(format!("cleanup also failed: {other:#}"))),
        },
        Err(panic) => {
            if let Err(error) = cleanup {
                println!("cleanup also failed: {error:#}");
            }
            std::panic::resume_unwind(panic)
        }
    }
}

pub fn replace_db_and_creds(
    base_url: &str,
    user: Option<&str>,
    password: Option<&str>,
    database: &str,
) -> Result<String> {
    let mut url = Url::parse(base_url).context("invalid MYCTX_TEST_ADMIN_URL")?;
    if let Some(u) = user {
        url.set_username(u)
            .map_err(|_invalid| anyhow::anyhow!("failed to set username on DB URL"))?;
    }
    if let Some(pw) = password {
        url.set_password(Some(pw))
            .map_err(|_invalid| anyhow::anyhow!("failed to set password on DB URL"))?;
    }
    url.set_path(&format!("/{database}"));
    Ok(url.to_string())
}

// Bound the combined admin, owner and application pools on a stock PostgreSQL service.
const DATABASE_SLOTS: u32 = 4;
static SLOTS: Semaphore = Semaphore::const_new(DATABASE_SLOTS as usize);

/// What a test needs. `cargo nextest` runs each test in its own process, so what tests share is in PostgreSQL.
#[derive(Clone, Copy)]
enum Need {
    /// A copy of the migrated database, next to other tests.
    Copy,
    /// An empty database, and no other test on the server.
    Server,
    /// Another empty database for a test that already has one.
    Sibling,
}

/// The database that others copy, because each migration of an empty one costs much more.
const MIGRATED: &str = "lc_e2e_migrated";
/// The server is disposable, and every process must know the password.
const PASSWORD: &str = "test";
/// Tests share this lock. One that needs the whole server, or cleans it up, holds it alone.
const TESTS: &str = "hashtextextended('myctx tests', 0)";
/// Held while roles change.
const ROLES: &str = "hashtextextended('myctx test roles', 0)";

fn admin_url() -> Result<String> {
    std::env::var("MYCTX_TEST_ADMIN_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .context("Set MYCTX_TEST_ADMIN_URL to a fresh disposable PostgreSQL 18 service")
}

async fn has_migrated(pool: &PgPool) -> Result<bool> {
    Ok(
        sqlx::query_scalar("SELECT EXISTS (SELECT FROM pg_database WHERE datname = $1)")
            .bind(MIGRATED)
            .fetch_one(pool)
            .await?,
    )
}

/// Call it with the lock on the roles.
async fn create_migrated(pool: &PgPool, url: &str) -> Result<()> {
    if has_migrated(pool).await? {
        return Ok(());
    }
    create_owner(pool).await?;
    let name = format!("lc_e2e_{}", Uuid::now_v7().simple());
    pool.execute(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE {name} OWNER context"
    )))
    .await?;
    let migrated = async {
        let mut admin =
            PgConnection::connect(&replace_db_and_creds(url, None, None, &name)?).await?;
        admin.execute(myctx_schema::SETUP_SQL).await?;
        admin.close().await?;
        let owner = replace_db_and_creds(url, Some("context"), Some(PASSWORD), &name)?;
        myctx_schema::migrate(
            PgConnection::connect(&owner).await?,
            &myctx_schema::Secrets::default(),
        )
        .await?;
        // Under its final name it is always complete.
        pool.execute(sqlx::AssertSqlSafe(format!(
            "ALTER DATABASE {name} RENAME TO {MIGRATED}"
        )))
        .await?;
        Ok(())
    }
    .await;
    if migrated.is_err() {
        let cleanup = async {
            drop_database(pool, &name).await?;
            drop_roles(pool).await
        }
        .await;
        return finish(Ok(migrated), cleanup);
    }
    Ok(())
}

async fn drop_database(pool: &PgPool, name: &str) -> Result<()> {
    pool.execute(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
    )))
    .await
    .map(|_| ())
    .context("dropping test database")
}

async fn drop_roles(pool: &PgPool) -> Result<()> {
    pool.execute("DROP ROLE IF EXISTS myctx_mcp, myctx_user, context")
        .await
        .map(|_| ())
        .context("dropping test roles")
}

async fn lock(db: impl sqlx::PgExecutor<'_>, call: &str, key: &str) -> Result<bool> {
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT coalesce(nullif({call}({key})::text, ''), 'true')::boolean"
    )))
    .fetch_one(db)
    .await?)
}

/// Use a private database and share cluster roles with overlapping fixtures. It has the tables and rules already, so
/// `prepare` is quick.
pub async fn isolated(run: impl AsyncFnOnce(&TestDatabase) -> Result<()>) -> Result<()> {
    run_fixture(Arc::new(SLOTS.acquire().await?), Need::Copy, run).await
}

/// Migration and bootstrap tests need an empty database in a cluster with no other myctx roles.
pub async fn exclusive(run: impl AsyncFnOnce(&TestDatabase) -> Result<()>) -> Result<()> {
    run_fixture(
        Arc::new(SLOTS.acquire_many(DATABASE_SLOTS).await?),
        Need::Server,
        run,
    )
    .await
}

// The caller can cancel at any await, including during CREATE or DROP. Keep the
// slot and SQL lifecycle on a worker that outlives cancellation and runtime shutdown.
async fn run_fixture(
    slot: Arc<SemaphorePermit<'static>>,
    need: Need,
    run: impl AsyncFnOnce(&TestDatabase) -> Result<()>,
) -> Result<()> {
    let (ready, database) = oneshot::channel();
    let (release, released) = oneshot::channel();
    let worker = tokio::task::spawn_blocking(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(with_roles(slot, need, ready, released))
    });
    let cleanup = async { worker.await.context("database fixture worker failed")? };
    let Ok(db) = database.await else {
        return cleanup.await;
    };
    let outcome = AssertUnwindSafe(async { Box::pin(run(&db)).await })
        .catch_unwind()
        .await;
    drop(release);
    finish(outcome, cleanup.await)
}

async fn with_roles(
    slot: Arc<SemaphorePermit<'static>>,
    need: Need,
    ready: oneshot::Sender<TestDatabase>,
    released: oneshot::Receiver<()>,
) -> Result<()> {
    let url = admin_url()?;
    // The one connection holds the locks until the end of the test.
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .idle_timeout(None)
        .max_lifetime(None)
        .connect(&replace_db_and_creds(&url, None, None, "postgres")?)
        .await?;
    let source = match need {
        Need::Copy => {
            lock(&pool, "pg_advisory_lock_shared", TESTS).await?;
            lock(&pool, "pg_advisory_lock", ROLES).await?;
            create_migrated(&pool, &url).await?;
            lock(&pool, "pg_advisory_unlock", ROLES).await?;
            MIGRATED
        }
        Need::Server => {
            lock(&pool, "pg_advisory_lock", TESTS).await?;
            clean(&pool).await?;
            create_owner(&pool).await?;
            "template1"
        }
        Need::Sibling => "template1",
    };
    let result = AssertUnwindSafe(with_database(
        &pool, &url, PASSWORD, source, &slot, ready, released,
    ))
    .catch_unwind()
    .await;
    let cleanup = match need {
        Need::Copy => {
            async {
                lock(&pool, "pg_advisory_unlock_shared", TESTS).await?;
                // The last test cleans up.
                if lock(&pool, "pg_try_advisory_lock", TESTS).await? {
                    clean(&pool).await?;
                }
                Ok(())
            }
            .await
        }
        Need::Server => drop_roles(&pool).await,
        Need::Sibling => Ok(()),
    };
    pool.close().await;
    finish(result, cleanup)
}

/// Remove what the copies needed. Without that database, the roles may belong to somebody else.
async fn clean(pool: &PgPool) -> Result<()> {
    if has_migrated(pool).await? {
        drop_database(pool, MIGRATED).await?;
        drop_roles(pool).await?;
    }
    Ok(())
}

async fn create_owner(pool: &PgPool) -> Result<()> {
    let existing: Vec<String> = sqlx::query_scalar(
        "SELECT rolname::text FROM pg_roles WHERE rolname IN ('context','myctx_user','myctx_mcp')",
    )
    .fetch_all(pool)
    .await?;
    anyhow::ensure!(
        existing.is_empty(),
        "Test cluster already has myctx roles: {existing:?}"
    );
    pool.execute(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE context LOGIN PASSWORD '{PASSWORD}'"
    )))
    .await?;
    Ok(())
}

/// List everything in the database, to compare it with another one.
pub async fn describe(admin: &PgPool) -> Result<Vec<(String, String)>> {
    let mut conn = admin.acquire().await?.detach();
    // Print every name with its schema.
    conn.execute("SET search_path = pg_catalog").await?;
    Ok(
        sqlx::query_as(include_str!("../../sql/helpers/list_objects.sql"))
            .fetch_all(&mut conn)
            .await?,
    )
}

/// Whether a down migration always refuses. One that only refuses for some data says `RAISE feature_not_supported`,
/// which is the same code.
pub fn irreversible(m: &sqlx::migrate::Migration) -> bool {
    m.migration_type.is_down_migration()
        && m.sql
            .as_ref()
            .split_whitespace()
            .collect::<String>()
            .contains("ERRCODE='0A000'")
}

pub async fn begin_role_tx<'a>(
    pool: &'a PgPool,
    role: &str,
    user_id: impl std::fmt::Display,
) -> Result<Transaction<'a, Postgres>> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "SELECT
           pg_catalog.set_config('role', $1, true),
           pg_catalog.set_config('myctx.user_id', $2, true),
           pg_catalog.set_config('myctx.scopes', 'console:full', true),
           pg_catalog.set_config('myctx.caller', 'background', true),
           pg_catalog.set_config('search_path', 'pg_catalog, context, public', true)",
    )
    .bind(role)
    .bind(user_id.to_string())
    .execute(&mut *tx)
    .await?;
    Ok(tx)
}

impl TestDatabase {
    // A restore needs a second database under the same cluster roles.
    pub async fn with_sibling(
        &self,
        run: impl AsyncFnOnce(&TestDatabase) -> Result<()>,
    ) -> Result<()> {
        // Reuse the parent slot even when an exclusive fixture is queued.
        let slot = self
            .slot
            .upgrade()
            .context("parent fixture already closed")?;
        run_fixture(slot, Need::Sibling, run).await
    }

    pub async fn create_user(&self, name: &str) -> Result<Uuid> {
        Ok(
            sqlx::query_scalar("INSERT INTO context.users (username) VALUES ($1) RETURNING id")
                .bind(name)
                .fetch_one(&self.admin)
                .await?,
        )
    }

    pub async fn prepare(&self) -> Result<String> {
        // setup.sql grants access in each database but also updates cluster-wide settings.
        let mut roles = PgConnection::connect(&replace_db_and_creds(
            &admin_url()?,
            None,
            None,
            "postgres",
        )?)
        .await?;
        lock(&mut roles, "pg_advisory_lock", ROLES).await?;
        self.admin.execute(myctx_schema::SETUP_SQL).await?;
        self.admin
            .execute(sqlx::AssertSqlSafe(format!(
                "ALTER ROLE myctx_mcp PASSWORD '{PASSWORD}' CONNECTION LIMIT 100"
            )))
            .await?;
        roles.close().await?;
        myctx_schema::migrate(
            PgConnection::connect(&self.owner_url).await?,
            &myctx_schema::Secrets::default(),
        )
        .await?;
        replace_db_and_creds(
            &self.owner_url,
            Some("myctx_mcp"),
            Some(PASSWORD),
            &self.name,
        )
    }
}

/// Let test helpers create temporary objects as a request role. A deployment never allows this.
pub async fn allow_temporary_objects(admin: &PgPool) -> Result<()> {
    admin
        .execute(
            "DO $$ BEGIN
               EXECUTE format('GRANT TEMPORARY ON DATABASE %I TO myctx_user',
                              current_database());
             END $$",
        )
        .await?;
    Ok(())
}

pub async fn enroll_embeddings(admin: &PgPool, user_id: Uuid) -> Result<()> {
    admin
        .execute("CREATE EXTENSION vector; SET LOCAL ROLE context; SELECT context.enable_native_embeddings()")
        .await?;
    sqlx::query("INSERT INTO context.embedding_users(user_id,include_files) VALUES ($1,true)")
        .bind(user_id)
        .execute(admin)
        .await?;
    Ok(())
}

/// Keep contents in the database, as older versions did, and return their checksum for
/// `context.add_record`. Needs the owner or an administrator.
pub async fn store_blob(admin: &PgPool, contents: impl AsRef<[u8]>) -> Result<String> {
    Ok(sqlx::query_scalar(
        "INSERT INTO context.blobs AS b (sha256, size_bytes, data)
         VALUES (encode(sha256($1), 'hex'), octet_length($1), $1)
         ON CONFLICT (sha256) DO UPDATE SET size_bytes = b.size_bytes RETURNING sha256",
    )
    .bind(contents.as_ref())
    .fetch_one(admin)
    .await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn successful_test_reports_cleanup_failure() {
        let result = finish(Ok(Ok(())), Err(anyhow::anyhow!("cleanup failed")));
        assert!(result.is_err_and(|error| error.to_string() == "cleanup failed"));
    }

    #[test]
    fn cleanup_failure_keeps_original_panic() {
        let panic = std::panic::catch_unwind(|| {
            finish(
                Err(Box::new("original panic")),
                Err(anyhow::anyhow!("cleanup failed")),
            )
        });
        assert!(
            matches!(panic, Err(value) if value.downcast_ref::<&str>() == Some(&"original panic"))
        );
    }
}
