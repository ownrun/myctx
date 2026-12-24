use anyhow::{Result, ensure};
use clap::{Args, Subcommand};
use sqlx::PgPool;

use super::{DatabaseUrlArg, assert_owner_role};

#[derive(Debug, Clone, Args)]
pub struct EmbeddingsArgs {
    #[command(flatten)]
    pub database: DatabaseUrlArg,
    #[command(subcommand)]
    action: Option<Action>,
}

#[derive(Debug, Clone, Subcommand)]
enum Action {
    /// Manage embedding models and monitor background indexing.
    #[command(subcommand)]
    Models(super::ModelAction),
    /// Enroll new targets for notes, ordinary files and eligible queries.
    /// A designated local encoder may also process protected files and field names.
    Enable(Target),
    /// Stop processing without deleting cached vectors.
    Disable(Target),
    /// Extend existing notes-only enrollments to include files and field names.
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

pub async fn cmd_embeddings(pool: &PgPool, args: &EmbeddingsArgs) -> Result<()> {
    assert_owner_role(pool).await?;
    let enrollment = match &args.action {
        Some(Action::Models(action)) => {
            return super::embedding_models::command(pool, action).await;
        }
        Some(Action::Enable(t) | Action::Upgrade(t)) => Some((true, t)),
        Some(Action::Disable(t)) => Some((false, t)),
        None => None,
    };
    let mut tx = pool.begin().await?;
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
                ensure!(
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
                ensure!(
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
