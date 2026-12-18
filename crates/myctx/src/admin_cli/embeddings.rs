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
    /// Allow external encoding of titles, passages (including archives) and eligible queries.
    Enable(Target),
    /// Stop processing without deleting cached vectors.
    Disable(Target),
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
    let mut tx = pool.begin().await?;
    if let Some(action) = &args.action {
        let (enable, target) = match action {
            Action::Enable(t) => (true, t),
            Action::Disable(t) => (false, t),
        };
        if target.all || target.user.is_some() {
            let sql = if enable {
                "INSERT INTO context.embedding_users (user_id)
                 SELECT id FROM context.users WHERE enabled AND merged_into_user_id IS NULL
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
            let sql = if enable {
                "INSERT INTO context.embedding_circles (circle)
                 SELECT name FROM context.circles WHERE archived_at IS NULL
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
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT 'user', u.username FROM context.embedding_users e JOIN context.users u ON u.id=e.user_id
         UNION ALL SELECT 'circle', circle FROM context.embedding_circles ORDER BY 1,2"
    ).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    println!("Enrolled spaces: {}", rows.len());
    for (kind, name) in rows {
        println!("{kind} {name}");
    }
    Ok(())
}
