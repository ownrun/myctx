use std::collections::HashMap;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Row};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");

#[derive(Parser)]
#[command(
    name = "lifecontext",
    about = "DB migration and health-check maintenance CLI for lifecontext PostgreSQL"
)]
struct Cli {
    /// PostgreSQL connection URL (defaults to DATABASE_URL env var or .env)
    #[arg(long, env = "DATABASE_URL", hide_env_values = true)]
    database_url: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Apply all pending sqlx migrations
    Migrate,
    /// Show applied and pending migrations
    Status,
    /// Verify TLS connection, version, tables, and views
    Check,
}

/// libpq uses `sslrootcert=system`, while sqlx+rustls-webpki already trusts system/Mozilla roots
/// and would try to open a literal file named "system". Strip only that parameter so the exact
/// same DATABASE_URL works in both `psql` and `cargo`.
fn normalize_database_url(raw: &str) -> String {
    let Some((base, query)) = raw.split_once('?') else {
        return raw.to_string();
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|kv| *kv != "sslrootcert=system" && !kv.is_empty())
        .collect();
    if kept.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{}", kept.join("&"))
    }
}

async fn connect(database_url: &str) -> Result<PgPool> {
    let url = normalize_database_url(database_url);
    PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .context("failed to connect to PostgreSQL")
}

async fn cmd_migrate(pool: &PgPool) -> Result<()> {
    MIGRATOR
        .run(pool)
        .await
        .context("failed to apply sqlx migrations")?;
    println!("Migrations are up to date.");
    cmd_status(pool).await
}

async fn cmd_status(pool: &PgPool) -> Result<()> {
    let applied_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = '_sqlx_migrations')",
    )
    .fetch_one(pool)
    .await?;

    let applied: HashMap<i64, bool> = if applied_exists {
        sqlx::query("SELECT version, success FROM _sqlx_migrations ORDER BY version")
            .fetch_all(pool)
            .await?
            .into_iter()
            .map(|r| (r.get::<i64, _>("version"), r.get::<bool, _>("success")))
            .collect()
    } else {
        HashMap::new()
    };

    for m in MIGRATOR.iter() {
        let state = match applied.get(&m.version) {
            Some(true) => "applied",
            Some(false) => "FAILED",
            None => "pending",
        };
        println!("{:<8} {}  {}", state, m.version, m.description);
    }
    Ok(())
}

async fn cmd_check(pool: &PgPool) -> Result<()> {
    let row = sqlx::query(
        "SELECT current_user::text AS usr, current_database()::text AS db, version() AS ver",
    )
    .fetch_one(pool)
    .await?;
    println!("User:     {}", row.get::<String, _>("usr"));
    println!("Database: {}", row.get::<String, _>("db"));
    println!("Version:  {}", row.get::<String, _>("ver"));

    let tables = sqlx::query(
        "SELECT table_schema, table_name, table_type FROM information_schema.tables
         WHERE table_schema IN ('context', 'vault')
         ORDER BY table_type, table_schema, table_name",
    )
    .fetch_all(pool)
    .await?;
    if tables.is_empty() {
        println!("Objects:  (none yet - run `cargo migrate`)");
    } else {
        println!("Objects:");
        for t in tables {
            let table_type: String = t.get("table_type");
            let kind = match table_type.as_str() {
                "BASE TABLE" => "table",
                "VIEW" => "view ",
                other => other,
            };
            println!(
                "  [{kind}] {}.{}",
                t.get::<String, _>("table_schema"),
                t.get::<String, _>("table_name")
            );
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = dotenvy::dotenv();
    let cli = Cli::parse();
    let pool = connect(&cli.database_url).await?;

    match cli.command {
        Command::Migrate => cmd_migrate(&pool).await,
        Command::Status => cmd_status(&pool).await,
        Command::Check => cmd_check(&pool).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    #[case::no_query(
        "postgresql://user:pass@db.example:5432/context",
        "postgresql://user:pass@db.example:5432/context"
    )]
    #[case::only_sslrootcert_system(
        "postgresql://user:pass@db.example:5432/context?sslrootcert=system",
        "postgresql://user:pass@db.example:5432/context"
    )]
    #[case::strips_trailing_sslrootcert_system(
        "postgresql://user:pass@db.example:5432/context?sslmode=verify-full&sslrootcert=system",
        "postgresql://user:pass@db.example:5432/context?sslmode=verify-full"
    )]
    #[case::strips_leading_sslrootcert_system(
        "postgresql://user:pass@db.example:5432/context?sslrootcert=system&connect_timeout=10",
        "postgresql://user:pass@db.example:5432/context?connect_timeout=10"
    )]
    #[case::preserves_custom_sslrootcert_path(
        "postgresql://user:pass@db.example:5432/context?sslmode=verify-full&sslrootcert=/etc/ssl/ca.pem",
        "postgresql://user:pass@db.example:5432/context?sslmode=verify-full&sslrootcert=/etc/ssl/ca.pem"
    )]
    #[case::drops_empty_query_segments(
        "postgresql://user:pass@db.example:5432/context?&&sslrootcert=system&&sslmode=require&",
        "postgresql://user:pass@db.example:5432/context?sslmode=require"
    )]
    fn normalize_database_url_cases(#[case] raw: &str, #[case] expected: &str) {
        assert_eq!(normalize_database_url(raw), expected);
    }
}
