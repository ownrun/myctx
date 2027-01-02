//! What do tests share that need a real PostgreSQL?
//!
//! Never knows: How the server starts or answers requests.
//!
//! Each test gets a database of its own with the tables and rules of `myctx-schema`. It is gone after the test, also if
//! the test fails. This is a crate and not a part of `myctx-schema`, because no program that we ship may contain it.
#![expect(
    clippy::disallowed_types,
    reason = "the tests of the database switch between all roles"
)]

use std::ops::AsyncFnOnce;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Weak};

use anyhow::{Context, Result};
use futures_util::FutureExt as _;
use myctx_age_keys::{AgeIdentities, ClassicalKeys, new_identity};
use myctx_sealing::{OpenedKey, SealedKey};
use myctx_types::FILE_EXTRACTOR_VERSION;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, Executor, PgConnection, PgPool, Postgres, Transaction};
use tokio::sync::{Mutex, Semaphore, SemaphorePermit, oneshot};
use url::Url;
use uuid::Uuid;

/// A key as the database holds it, the same key opened, and the main key that opens it.
pub fn new_data_key() -> Result<(SealedKey, OpenedKey, AgeIdentities)> {
    let (secret, _) = new_identity()?;
    let (_, restore) = new_identity()?;
    let main = AgeIdentities::parse(secret.as_ref(), ClassicalKeys::Refused)?;
    let (sealed, opened) = SealedKey::generate(&main, Some(&restore))?;
    Ok((sealed, opened, main))
}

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
        "CREATE DATABASE {name} OWNER myctx_owner TEMPLATE {source}"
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
        let owner_url = replace_db_and_creds(url, Some("myctx_owner"), Some(password), &name)?;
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

struct Roles {
    active: usize,
    owner: String,
    proxy: Option<String>,
    migrated: Option<String>,
}

static ROLES: Mutex<Roles> = Mutex::const_new(Roles {
    active: 0,
    owner: String::new(),
    proxy: None,
    migrated: None,
});

/// Make the database that the others copy, because each migration of an empty one costs much more. Call it with the
/// lock on the roles, which `setup.sql` changes.
async fn create_migrated(pool: &PgPool, url: &str, password: &str) -> Result<String> {
    let name = format!("lc_e2e_{}", Uuid::now_v7().simple());
    pool.execute(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE {name} OWNER myctx_owner"
    )))
    .await?;
    let migrated = async {
        let mut admin =
            PgConnection::connect(&replace_db_and_creds(url, None, None, &name)?).await?;
        admin.execute(myctx_schema::SETUP_SQL).await?;
        admin.close().await?;
        let owner = replace_db_and_creds(url, Some("myctx_owner"), Some(password), &name)?;
        myctx_schema::migrate(PgConnection::connect(&owner).await?, None).await
    }
    .await;
    if let Err(error) = migrated {
        finish(Ok(Err(error)), drop_database(pool, &name).await)?;
    }
    Ok(name)
}

async fn drop_database(pool: &PgPool, name: &str) -> Result<()> {
    pool.execute(sqlx::AssertSqlSafe(format!(
        "DROP DATABASE {name} WITH (FORCE)"
    )))
    .await
    .map(|_| ())
    .context("dropping test database")
}

/// Use a private database and share cluster roles with overlapping fixtures. It has the tables and rules already, so
/// `prepare` is quick.
pub async fn isolated(run: impl AsyncFnOnce(&TestDatabase) -> Result<()>) -> Result<()> {
    run_fixture(Arc::new(SLOTS.acquire().await?), true, run).await
}

/// Migration and bootstrap tests need an empty database in a cluster with no other myctx roles.
pub async fn exclusive(run: impl AsyncFnOnce(&TestDatabase) -> Result<()>) -> Result<()> {
    run_fixture(
        Arc::new(SLOTS.acquire_many(DATABASE_SLOTS).await?),
        false,
        run,
    )
    .await
}

// The caller can cancel at any await, including during CREATE or DROP. Keep the
// slot and SQL lifecycle on a worker that outlives cancellation and runtime shutdown.
async fn run_fixture(
    slot: Arc<SemaphorePermit<'static>>,
    migrated: bool,
    run: impl AsyncFnOnce(&TestDatabase) -> Result<()>,
) -> Result<()> {
    let (ready, database) = oneshot::channel();
    let (release, released) = oneshot::channel();
    let worker = tokio::task::spawn_blocking(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(with_roles(slot, migrated, ready, released))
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
    migrated: bool,
    ready: oneshot::Sender<TestDatabase>,
    released: oneshot::Receiver<()>,
) -> Result<()> {
    let url = std::env::var("MYCTX_TEST_ADMIN_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .context("Set MYCTX_TEST_ADMIN_URL to a fresh disposable PostgreSQL 18 service")?;
    let maintenance = replace_db_and_creds(&url, None, None, "postgres")?;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&maintenance)
        .await?;
    let password = {
        let mut roles = ROLES.lock().await;
        if roles.active == 0 {
            roles.owner = create_owner(&pool).await?;
            roles.proxy = None;
            roles.migrated = None;
        }
        roles.active += 1;
        roles.owner.clone()
    };
    let result = AssertUnwindSafe(async {
        let source = if migrated {
            let mut roles = ROLES.lock().await;
            match &roles.migrated {
                Some(name) => name.clone(),
                None => {
                    let name = create_migrated(&pool, &url, &password).await?;
                    roles.migrated.insert(name).clone()
                }
            }
        } else {
            "template1".to_owned()
        };
        with_database(&pool, &url, &password, &source, &slot, ready, released).await
    })
    .catch_unwind()
    .await;
    let mut roles = ROLES.lock().await;
    roles.active -= 1;
    let cleanup = if roles.active == 0 {
        async {
            if let Some(name) = roles.migrated.take() {
                drop_database(&pool, &name).await?;
            }
            pool.execute("DROP ROLE IF EXISTS myctx_runtime, myctx_request, myctx_owner")
                .await
                .map(|_| ())
                .context("dropping test roles")
        }
        .await
    } else {
        Ok(())
    };
    drop(roles);
    finish(result, cleanup)
}

async fn create_owner(pool: &PgPool) -> Result<String> {
    let existing: Vec<String> = sqlx::query_scalar(
        "SELECT rolname::text FROM pg_roles WHERE rolname IN ('myctx_owner','myctx_request','myctx_runtime')",
    )
    .fetch_all(pool)
    .await?;
    anyhow::ensure!(
        existing.is_empty(),
        "Test cluster already has myctx roles: {existing:?}"
    );
    let password = Uuid::now_v7().simple().to_string();
    pool.execute(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE myctx_owner LOGIN PASSWORD '{password}'"
    )))
    .await?;
    Ok(password)
}

/// List everything in the database, to compare it with another one.
pub async fn describe(admin: &PgPool) -> Result<Vec<(String, String)>> {
    let mut conn = admin.acquire().await?.detach();
    // Print every name with its schema.
    conn.execute("SET search_path = pg_catalog").await?;
    Ok(sqlx::query_as(include_str!(
        "../../myctx-schema/sql/helpers/list_objects.sql"
    ))
    .fetch_all(&mut conn)
    .await?)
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

/// Wait until a statement in this database waits for another transaction, or sleeps.
pub async fn until_blocked(admin: &PgPool) -> sqlx::Result<()> {
    while !sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT FROM pg_stat_activity
         WHERE datname = current_database()
           AND (cardinality(pg_blocking_pids(pid)) > 0 OR wait_event = 'PgSleep'))",
    )
    .fetch_one(admin)
    .await?
    {}
    Ok(())
}

/// Work with this role for a person. On a connection of the administrator, a test can go back to it with `RESET ROLE`.
pub async fn begin_role_tx(
    pool: &PgPool,
    role: &str,
    user_id: impl std::fmt::Display,
) -> Result<Transaction<'static, Postgres>> {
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
        run_fixture(slot, false, run).await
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
        let mut roles = ROLES.lock().await;
        self.admin.execute(myctx_schema::SETUP_SQL).await?;
        myctx_schema::migrate(PgConnection::connect(&self.owner_url).await?, None).await?;
        if roles.proxy.is_none() {
            let password = Uuid::now_v7().simple().to_string();
            self.admin
                .execute(sqlx::AssertSqlSafe(format!(
                    "ALTER ROLE myctx_runtime PASSWORD '{password}' CONNECTION LIMIT 100"
                )))
                .await?;
            roles.proxy = Some(password);
        }
        replace_db_and_creds(
            &self.owner_url,
            Some("myctx_runtime"),
            roles.proxy.as_deref(),
            &self.name,
        )
    }
}

pub async fn enroll_embeddings(admin: &PgPool, user_id: Uuid) -> Result<()> {
    admin
        .execute("CREATE EXTENSION vector; SET LOCAL ROLE myctx_owner; SELECT context.enable_native_embeddings()")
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

/// Add a file of this person with the text of its first pages, as the worker saves it. Needs an administrator.
pub async fn add_file(admin: &PgPool, user_id: Uuid, name: &str, pages: &[&str]) -> Result<Uuid> {
    let contents = store_blob(admin, name).await?;
    let mut tx = begin_role_tx(admin, "myctx_request", user_id).await?;
    let id: Uuid = sqlx::query_scalar(
        "SELECT context.add_record('file', context.acting_user(), $1, p_mime => 'application/pdf', p_checksum => $2)",
    )
    .bind(name)
    .bind(contents)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO context.record_pages (version_id, record_id, extractor, page_no, body)
         SELECT v.id, v.record_id, $2, p.number, p.body
         FROM context.record_versions v, unnest($3::text[]) WITH ORDINALITY p (body, number)
         WHERE v.record_id = $1",
    )
    .bind(id)
    .bind(FILE_EXTRACTOR_VERSION)
    .bind(pages)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(id)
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
