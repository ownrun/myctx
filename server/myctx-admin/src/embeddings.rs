use anyhow::Result;
use clap::{Args, Subcommand};
use myctx_config::EmbeddingBackend;
use myctx_config::search::embedding_profiles;
use myctx_embeddings::check_provider;
use myctx_schema::check_version;
use sqlx::PgPool;

use super::database::{DatabaseUrlArg, with_owner_pool};
use super::embedding_models::{self, ModelAction};
use crate::owner::OwnerTx;
use crate::owner::assert_owner;

#[derive(Debug, Clone, Args)]
pub struct EmbeddingsArgs {
    #[command(flatten)]
    database: DatabaseUrlArg,
    #[command(subcommand)]
    action: Option<Action>,
}

#[derive(Debug, Clone, Subcommand)]
enum Action {
    /// Manage embedding models and monitor background indexing.
    #[command(subcommand)]
    Models(ModelAction),
    /// Send fixed test sentences to each configured provider. Changes nothing.
    Check,
    /// Enroll new targets for documents, files and eligible queries.
    /// No encoder gets sensitive records.
    Enable(Target),
    /// Stop processing without deleting cached vectors.
    Disable(Target),
    /// Extend existing enrollments of documents only to include files.
    Upgrade(Target),
}

#[derive(Debug, Clone, Args)]
#[group(required = true, multiple = false)]
struct Target {
    /// All current enabled users and active circles (disable removes all enrollments).
    #[arg(long)]
    all: bool,
    /// Personal space and query access for this username.
    #[arg(long)]
    user: Option<String>,
    /// Shared articles in this circle. Users must also be enrolled.
    #[arg(long)]
    circle: Option<String>,
}

async fn check() -> Result<()> {
    let profiles = embedding_profiles(&EmbeddingBackend::profiles_from_env()?);
    anyhow::ensure!(!profiles.is_empty(), "no embedding provider is configured");
    let mut failed = 0;
    for (name, backend) in &profiles {
        match check_provider(backend).await.map_err(anyhow::Error::from) {
            Ok(check) => {
                let (status, note) = match check.same_model {
                    Some(true) => ("ok", ", vectors match BGE-M3"),
                    Some(false) => ("FAILED", ", vectors do not match BGE-M3"),
                    None => ("ok", ""),
                };
                failed += usize::from(check.same_model == Some(false));
                println!(
                    "{name} {status} provider={} model={} query_ms={}{note}",
                    check.provider,
                    check.model,
                    check.query_duration.as_millis()
                );
            }
            Err(error) => {
                failed += 1;
                println!("{name} FAILED {error:#}");
            }
        }
    }
    anyhow::ensure!(
        failed == 0,
        "{failed} embedding provider(s) failed the check"
    );
    Ok(())
}

pub async fn run_embeddings_cmd(args: EmbeddingsArgs) -> Result<()> {
    with_owner_pool(args.database.database_url.as_ref(), async |pool| {
        check_version(pool).await?;
        cmd_embeddings(pool, &args).await
    })
    .await
}

async fn cmd_embeddings(pool: &PgPool, args: &EmbeddingsArgs) -> Result<()> {
    assert_owner(pool).await?;
    let enrollment = match &args.action {
        Some(Action::Models(action)) => {
            return embedding_models::command(pool, action).await;
        }
        Some(Action::Check) => return check().await,
        Some(Action::Enable(t) | Action::Upgrade(t)) => Some((true, t)),
        Some(Action::Disable(t)) => Some((false, t)),
        None => None,
    };
    let mut tx = OwnerTx::begin(pool).await?;
    if let Some((enable, target)) = enrollment {
        let upgrade = matches!(args.action, Some(Action::Upgrade(_)));
        if target.all || target.user.is_some() {
            let sql = if upgrade {
                "UPDATE context.embedding_users e SET include_files=true FROM context.users u
                 WHERE e.user_id=u.id AND u.enabled AND u.merged_into_user_id IS NULL
                   AND ($1::text IS NULL OR u.username=$1)"
            } else if enable {
                "INSERT INTO context.embedding_users (user_id,include_files)
                 SELECT id,true FROM context.users WHERE enabled AND merged_into_user_id IS NULL
                   AND ($1::text IS NULL OR username = $1)
                 ON CONFLICT DO NOTHING"
            } else {
                "DELETE FROM context.embedding_users e USING context.users u
                 WHERE e.user_id = u.id AND ($1::text IS NULL OR u.username = $1)"
            };
            if let Some(user) = &target.user {
                anyhow::ensure!(
                    sqlx::query_scalar::<_, bool>(
                        "SELECT EXISTS (SELECT FROM context.users WHERE username=$1
                       AND (NOT $2 OR (enabled AND merged_into_user_id IS NULL)))"
                    )
                    .bind(user)
                    .bind(enable)
                    .fetch_one(&mut *tx)
                    .await?,
                    "unknown or unavailable user"
                );
            }
            sqlx::query(sql)
                .bind(&target.user)
                .execute(&mut *tx)
                .await?;
        }
        if target.all || target.circle.is_some() {
            let sql = if upgrade {
                "UPDATE context.embedding_circles e SET include_files=true FROM context.circles c
                 WHERE e.circle=c.name AND c.archived_at IS NULL AND ($1::text IS NULL OR c.name=$1)"
            } else if enable {
                "INSERT INTO context.embedding_circles (circle,include_files)
                 SELECT name,true FROM context.circles WHERE archived_at IS NULL
                   AND ($1::text IS NULL OR name=$1)
                 ON CONFLICT DO NOTHING"
            } else {
                "DELETE FROM context.embedding_circles WHERE $1::text IS NULL OR circle=$1"
            };
            if let Some(circle) = &target.circle {
                anyhow::ensure!(
                    sqlx::query_scalar::<_, bool>(
                        "SELECT EXISTS (SELECT FROM context.circles WHERE name=$1
                       AND (NOT $2 OR archived_at IS NULL))"
                    )
                    .bind(circle)
                    .bind(enable)
                    .fetch_one(&mut *tx)
                    .await?,
                    "unknown or unavailable circle"
                );
            }
            sqlx::query(sql)
                .bind(&target.circle)
                .execute(&mut *tx)
                .await?;
        }
    }
    let rows: Vec<(String, String, bool)> = sqlx::query_as(
        "SELECT 'user', u.username, e.include_files FROM context.embedding_users e JOIN context.users u ON u.id=e.user_id
         UNION ALL SELECT 'circle', circle, include_files FROM context.embedding_circles ORDER BY 1,2"
    ).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    println!("Enrolled spaces: {}", rows.len());
    rows.into_iter().for_each(|(kind, name, files)| {
        let coverage = if files {
            "notes and files"
        } else {
            "notes only"
        };
        println!("{kind} {name} ({coverage})");
    });
    Ok(())
}
