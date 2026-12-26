use std::collections::BTreeMap;

use anyhow::{Context, Result};
use clap::Subcommand;
use myctx_core::config::{Config, EmbeddingBackend};
use myctx_core::owner::assert_owner;
use myctx_core::types::{FILE_EXTRACTOR_VERSION, IMPORTED_OCR_VERSION};
use myctx_store::embeddings::model_identity;
use sqlx::{PgConnection, PgPool, Row};

#[derive(Debug, Clone, Subcommand)]
pub enum ModelAction {
    /// Show registered profiles without scanning content.
    List,
    /// Measure source coverage, failures and vector storage per model.
    Status,
    /// Register a configured profile. Register the existing default first.
    Add { name: String },
    /// Switch to a fully indexed model and keep the previous one warm.
    Activate { name: String },
    /// Set how far a semantic match may be, from 0 (identical) to 2. Applies to new searches.
    Cutoff { name: String, distance: f64 },
    /// Stop maintaining an inactive model and retain its vectors.
    Retire { name: String },
    /// Permanently remove a retired model's vectors.
    Purge {
        name: String,
        #[arg(long, required = true)]
        yes: bool,
    },
}

type Profiles = BTreeMap<String, EmbeddingBackend>;

pub(super) async fn command(pool: &PgPool, action: &ModelAction) -> Result<()> {
    let profiles = match action {
        ModelAction::Add { .. } | ModelAction::Activate { .. } => {
            EmbeddingBackend::profiles_from_env()?
        }
        _ => Profiles::new(),
    };
    let trusted = match action {
        ModelAction::Status => {
            sqlx::query_scalar(
                "SELECT EXISTS (SELECT FROM context.embedding_models WHERE trusted_local)",
            )
            .fetch_one(pool)
            .await?
        }
        ModelAction::Activate { name } => profiles
            .get(name)
            .is_some_and(EmbeddingBackend::accepts_protected_inputs),
        _ => false,
    };
    let allow_secrets = trusted && Config::embedding_secrets_enabled()?;
    run_models(pool, action, &profiles, allow_secrets).await
}

async fn coverage(conn: &mut PgConnection, key: &str, protected: bool) -> Result<(i64, i64)> {
    Ok(sqlx::query_as(include_str!("embedding_coverage.sql"))
        .bind(key)
        .bind(protected)
        .bind(FILE_EXTRACTOR_VERSION)
        .bind(IMPORTED_OCR_VERSION)
        .fetch_one(conn)
        .await?)
}

async fn report(conn: &mut PgConnection, detailed: bool, allow_secrets: bool) -> Result<()> {
    let rows = sqlx::query(
        "SELECT name,model,dimensions,modality,trusted_local,state,failed_passes,
        last_failure_at::text,purged_at IS NOT NULL AS purged,
        context.embedding_cutoff(model) AS cutoff FROM context.embedding_models ORDER BY name",
    )
    .fetch_all(&mut *conn)
    .await?;
    if rows.is_empty() {
        println!("No registered models. Using the default provider when configured.");
    }
    for row in rows {
        let trusted = row.get::<bool, _>("trusted_local");
        println!(
            "{} {} {} dimensions={} trusted_local={} cutoff={} purged={}",
            row.get::<String, _>("name"),
            row.get::<String, _>("state"),
            row.get::<String, _>("modality"),
            row.get::<i32, _>("dimensions"),
            trusted,
            row.get::<f64, _>("cutoff"),
            row.get::<bool, _>("purged")
        );
        if detailed {
            let key = row.get::<String, _>("model");
            let (total, pending) = coverage(conn, &key, trusted && allow_secrets).await?;
            let bytes: i64 = sqlx::query_scalar("SELECT
                coalesce((SELECT sum(pg_column_size(embedding)) FROM context.document_embeddings WHERE model=$1),0)
                + coalesce((SELECT sum(pg_column_size(embedding)) FROM context.target_embeddings WHERE model=$1),0)")
                .bind(&key).fetch_one(&mut *conn).await?;
            println!(
                "  covered={}/{} pending={} vector_bytes={} failed_passes={} last_failure={}",
                total - pending,
                total,
                pending,
                bytes,
                row.get::<i64, _>("failed_passes"),
                row.get::<Option<String>, _>("last_failure_at")
                    .as_deref()
                    .unwrap_or("never")
            );
        }
    }
    Ok(())
}

pub async fn run_models(
    pool: &PgPool,
    action: &ModelAction,
    profiles: &Profiles,
    allow_secrets: bool,
) -> Result<()> {
    assert_owner(pool).await?;
    let mut tx = pool.begin().await?;
    if !matches!(action, ModelAction::List | ModelAction::Status) {
        // Serialize owner transitions independently of ordinary search and publication.
        sqlx::query("LOCK TABLE context.embedding_models IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await?;
    }
    match action {
        ModelAction::Add { name } | ModelAction::Activate { name } => {
            let backend = profiles.get(name).context("unknown deployment profile")?;
            let (key, dimensions) = model_identity(backend);
            let trusted = backend.accepts_protected_inputs();
            anyhow::ensure!(
                sqlx::query_scalar::<_, bool>("SELECT to_regtype('public.vector') IS NOT NULL")
                    .fetch_one(&mut *tx)
                    .await?,
                "enable pgvector before registering models"
            );
            if matches!(action, ModelAction::Add { .. }) {
                let first: bool =
                    sqlx::query_scalar("SELECT NOT EXISTS (SELECT FROM context.embedding_models)")
                        .fetch_one(&mut *tx)
                        .await?;
                anyhow::ensure!(
                    !first || name == "default" || !profiles.contains_key("default"),
                    "register default first to preserve current searches"
                );
                let state = if first && name == "default" {
                    "active"
                } else {
                    "indexing"
                };
                let result = sqlx::query("INSERT INTO context.embedding_models AS m (name,model,dimensions,trusted_local,state)
                    VALUES ($1,$2,$3,$4,$5) ON CONFLICT(name) DO UPDATE SET state='indexing',purged_at=NULL
                    WHERE m.state='retired' AND m.model=excluded.model AND m.trusted_local=excluded.trusted_local
                    AND m.dimensions=excluded.dimensions")
                    .bind(name).bind(&key).bind(dimensions).bind(trusted).bind(state).execute(&mut *tx).await?;
                anyhow::ensure!(
                    result.rows_affected() == 1,
                    "profile already registered or identity changed"
                );
            } else {
                anyhow::ensure!(sqlx::query_scalar::<_,bool>("SELECT EXISTS (SELECT FROM context.embedding_models
                    WHERE name=$1 AND model=$2 AND dimensions=$3 AND trusted_local=$4 AND state IN ('indexing','standby'))")
                    .bind(name).bind(&key).bind(dimensions).bind(trusted).fetch_one(&mut *tx).await?,
                    "activation requires a matching indexing or standby profile");
                let (_, pending) = coverage(&mut tx, &key, trusted && allow_secrets).await?;
                anyhow::ensure!(
                    pending == 0,
                    "{pending} eligible sources still need embeddings"
                );
                sqlx::query(
                    "UPDATE context.embedding_models SET state='standby' WHERE state='active'",
                )
                .execute(&mut *tx)
                .await?;
                sqlx::query("UPDATE context.embedding_models SET state='active' WHERE name=$1")
                    .bind(name)
                    .execute(&mut *tx)
                    .await?;
            }
        }
        ModelAction::Cutoff { name, distance } => {
            anyhow::ensure!(
                *distance > 0.0 && *distance <= 2.0,
                "the cutoff must be above 0 and at most 2"
            );
            let result =
                sqlx::query("UPDATE context.embedding_models SET max_distance=$2 WHERE name=$1")
                    .bind(name)
                    .bind(distance)
                    .execute(&mut *tx)
                    .await?;
            anyhow::ensure!(result.rows_affected() == 1, "register the profile first");
        }
        ModelAction::Retire { name } => {
            let result = sqlx::query("UPDATE context.embedding_models SET state='retired' WHERE name=$1 AND state IN ('indexing','standby')")
                .bind(name).execute(&mut *tx).await?;
            anyhow::ensure!(
                result.rows_affected() == 1,
                "only indexing or standby models can retire"
            );
        }
        ModelAction::Purge { name, yes } => {
            anyhow::ensure!(*yes, "confirm purge with --yes");
            let key: String = sqlx::query_scalar(
                "UPDATE context.embedding_models SET purged_at=now()
                WHERE name=$1 AND state='retired' AND purged_at IS NULL RETURNING model",
            )
            .bind(name)
            .fetch_optional(&mut *tx)
            .await?
            .context("expected an unpurged retired model")?;
            sqlx::query("DELETE FROM context.target_embeddings WHERE model=$1")
                .bind(&key)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM context.document_embeddings WHERE model=$1")
                .bind(&key)
                .execute(&mut *tx)
                .await?;
        }
        ModelAction::List | ModelAction::Status => {
            return report(
                &mut tx,
                matches!(action, ModelAction::Status),
                allow_secrets,
            )
            .await;
        }
    }
    tx.commit().await?;
    Ok(())
}
