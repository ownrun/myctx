//! `myctx db bootstrap` on a server without myctx. PostgreSQL has to ask for passwords.
use std::fs;

use anyhow::Result;
use myctx_test_basics::TestTempDir;
use myctx_test_database::{TestDatabase, exclusive};
use sqlx::postgres::PgConnectOptions;
use sqlx::{AssertSqlSafe, Executor};
use tokio::process::Command;
use uuid::Uuid;

struct Bootstrap {
    host: String,
    port: String,
    database: String,
    admin: String,
    owner: String,
    runtime: String,
}

impl Bootstrap {
    /// The command as a setup job starts it, with all its inputs in the environment.
    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_myctx"));
        command
            .env_clear()
            // Provisioning must ignore both forms of the application override.
            .env("MYCTX_DATABASE_URL", "invalid")
            .env("MYCTX_DATABASE_URL_FILE", "missing")
            .env("PGHOST", &self.host)
            .env("PGPORT", &self.port)
            .env("PGDATABASE", &self.database)
            .env("POSTGRES_USER", "provider")
            .env("POSTGRES_PASSWORD", &self.admin)
            .env("CONTEXT_OWNER_PASSWORD", &self.owner)
            .env("MYCTX_MCP_PASSWORD", &self.runtime)
            .args(["db", "bootstrap"]);
        command
    }
}

async fn succeeds(command: &mut Command) -> Result<()> {
    let output = command.output().await?;
    anyhow::ensure!(output.status.success(), "{output:?}");
    Ok(())
}

async fn fails(command: &mut Command, reason: &str) -> Result<()> {
    let output = command.output().await?;
    let error = String::from_utf8_lossy(&output.stderr);
    anyhow::ensure!(
        !output.status.success() && error.contains(reason),
        "expected {reason:?}: {output:?}"
    );
    Ok(())
}

fn password() -> String {
    Uuid::now_v7().simple().to_string()
}

/// An empty database whose administrator is no superuser, as on managed services.
async fn new_server(run: impl AsyncFnOnce(&TestDatabase, &Bootstrap) -> Result<()>) -> Result<()> {
    exclusive(async |db| {
        let server: PgConnectOptions = db.owner_url.parse()?;
        let job = Bootstrap {
            host: server.get_host().to_owned(),
            port: server.get_port().to_string(),
            database: db.name.clone(),
            admin: password(),
            owner: password(),
            runtime: password(),
        };
        db.admin
            .execute(AssertSqlSafe(format!(
                "CREATE ROLE provider LOGIN CREATEDB CREATEROLE PASSWORD '{}';
                 DROP EXTENSION pg_trgm, unaccent;
                 ALTER DATABASE {} OWNER TO provider;
                 DROP ROLE myctx_owner",
                job.admin, db.name
            )))
            .await?;
        let outcome = run(db, &job).await;
        // The extensions belong to the administrator, and the tables of myctx use them.
        let cleanup = db
            .admin
            .execute("DROP OWNED BY provider CASCADE; DROP ROLE provider")
            .await;
        outcome?;
        cleanup?;
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn bootstrap_continues_after_an_interruption_and_refuses_wrong_input() -> Result<()> {
    new_server(async |db, job| {
        let sql = async |statements: String| db.admin.execute(AssertSqlSafe(statements)).await;

        fails(
            job.command().env("PGHOSTADDR", "127.0.0.1"),
            "unset PGHOSTADDR",
        )
        .await?;
        fails(job.command().env("PGSSLMODE", "invalid"), "ssl-mode").await?;
        fails(
            job.command().env("PGHOST", "postgres.example:5432"),
            "single PostgreSQL TCP host",
        )
        .await?;
        fails(
            job.command().env_remove("POSTGRES_PASSWORD"),
            "needs the administrator password",
        )
        .await?;
        sql("CREATE ROLE myctx_request".to_owned()).await?;
        fails(&mut job.command(), "refusing to set up").await?;
        sql("DROP ROLE myctx_request".to_owned()).await?;

        // The setup works, but `myctx_owner` cannot run the first migration.
        // PostgreSQL would store an md5 hash if it got a password instead of a verifier.
        sql(format!(
            "ALTER DATABASE {name} SET password_encryption = md5;
             ALTER DATABASE {name} SET default_transaction_read_only = on;
             ALTER ROLE provider IN DATABASE {name} SET default_transaction_read_only = off",
            name = db.name
        ))
        .await?;
        let dir = TestTempDir::new("bootstrap")?;
        let key = dir.join("database_key");
        let setup = || {
            let mut command = job.command();
            command.arg("--create-database-key-file").arg(&key);
            command
        };
        fails(&mut setup(), "failed to apply sqlx migrations").await?;
        let before = fs::read(&key)?;
        assert!(!before.is_empty());
        let hidden: bool = sqlx::query_scalar(
            "SELECT count(*) = 2 FROM pg_authid
             WHERE rolname IN ('myctx_owner', 'myctx_runtime') AND rolpassword LIKE 'SCRAM-SHA-256$%'",
        )
        .fetch_one(&db.admin)
        .await?;
        anyhow::ensure!(hidden, "the job sent a password that the server can log");
        sql(format!("ALTER DATABASE {} RESET ALL", db.name)).await?;
        // After the setup the job does not need the administrator.
        succeeds(setup().env_remove("POSTGRES_PASSWORD")).await?;
        assert!(fs::read(&key)? == before);
        let registered: bool = sqlx::query_scalar("SELECT EXISTS (SELECT FROM mcp.database_key_id)")
            .fetch_one(&db.admin)
            .await?;
        assert!(!registered);

        fails(
            job.command().env("MYCTX_MCP_PASSWORD", password()),
            "runtime login failed",
        )
        .await?;
        fails(
            job.command().env("CONTEXT_OWNER_PASSWORD", password()),
            "check CONTEXT_OWNER_PASSWORD",
        )
        .await?;
        fails(
            job.command()
                .env("CONTEXT_OWNER_PASSWORD", password())
                .env_remove("POSTGRES_PASSWORD"),
            "the login as myctx_owner was refused",
        )
        .await?;
        fails(
            job.command().env("PGDATABASE", "postgres"),
            "does not belong to myctx_owner",
        )
        .await?;

        let file = dir.join("runtime");
        fs::write(&file, format!("{}\n", job.runtime))?;
        succeeds(
            job.command()
                .env_remove("MYCTX_MCP_PASSWORD")
                .env("MYCTX_MCP_PASSWORD_FILE", &file),
        )
        .await?;

        // Someone disabled the login on purpose. The job must not enable it.
        sql("ALTER ROLE myctx_runtime NOLOGIN".to_owned()).await?;
        fails(&mut job.command(), "ALTER ROLE myctx_runtime LOGIN").await?;
        let enabled: bool =
            sqlx::query_scalar("SELECT rolcanlogin FROM pg_roles WHERE rolname = 'myctx_runtime'")
                .fetch_one(&db.admin)
                .await?;
        anyhow::ensure!(!enabled, "the job enabled a disabled login");
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn overlapping_bootstrap_jobs_all_succeed() -> Result<()> {
    new_server(async |_db, job| {
        let one = async || succeeds(&mut job.command()).await;
        let all = async || tokio::try_join!(one(), one(), one(), one());
        all().await?;
        // Again, on a finished database.
        all().await?;
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL 18"]
async fn role_rename_preserves_the_owner_membership_and_records() -> Result<()> {
    const RENAME: &str = include_str!("../../../myctx-schema/sql/rename_roles.sql");
    const UNDO: &str = include_str!("../../../myctx-schema/sql/restore_role_names.sql");
    new_server(async |db, job| {
        succeeds(&mut job.command()).await?;
        let user = db.create_user("alice").await?;
        let record = myctx_test_database::add_file(&db.admin, user, "first.txt", &["hello"]).await?;
        let dir = TestTempDir::new("existing-keyless")?;
        let file = dir.join("database_key");
        fails(
            job.command().arg("--create-database-key-file").arg(&file),
            "database key file is missing",
        )
        .await?;
        assert!(!file.exists());
        let roles = || sqlx::query_scalar::<_, i64>(
            "SELECT oid::bigint FROM pg_roles WHERE rolname IN ('myctx_owner', 'myctx_runtime', 'myctx_request')
             ORDER BY rolname",
        ).fetch_all(&db.admin);
        let before = roles().await?;
        let mut admin = db.admin.acquire().await?;
        admin.execute(UNDO).await?;
        fails(&mut job.command(), "old database roles").await?;
        let refused = admin.execute(myctx_schema::SETUP_SQL).await;
        anyhow::ensure!(refused.is_err(), "setup accepted old roles");
        // A collision on the last rename must undo the first two as well.
        admin.execute("CREATE ROLE myctx_request").await?;
        let collision = admin.execute(RENAME).await;
        admin.execute("ROLLBACK").await?;
        anyhow::ensure!(collision.is_err(), "rename accepted a collision");
        let old: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_roles WHERE rolname IN ('context', 'myctx_mcp', 'myctx_user')",
        ).fetch_one(&mut *admin).await?;
        assert_eq!(old, 3);
        admin.execute("DROP ROLE myctx_request").await?;
        admin.execute(RENAME).await?;
        drop(admin);
        succeeds(job.command().env_remove("POSTGRES_PASSWORD")).await?;
        assert_eq!(roles().await?, before);
        let kept: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT FROM context.records WHERE id = $1)
               AND (SELECT relowner = 'myctx_owner'::regrole FROM pg_class WHERE oid = 'context.records'::regclass)
               AND pg_has_role('myctx_runtime', 'myctx_request', 'SET')",
        ).bind(record).fetch_one(&db.admin).await?;
        anyhow::ensure!(kept, "lost the record, ownership or membership");
        db.admin.execute("CREATE ROLE myctx_user").await?;
        let mixed = fails(&mut job.command(), "old database roles").await;
        db.admin.execute("DROP ROLE myctx_user").await?;
        mixed
    }).await
}
