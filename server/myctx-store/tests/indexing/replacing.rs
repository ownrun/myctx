//! Two people change the same file at the same moment.
use std::time::Duration;

use anyhow::{Context, Result};
use myctx_core::db::TxContext;
use myctx_core::error::{AppError, ErrorCode};
use myctx_store::files::archive_file;
use myctx_store::secrets::protect_file;
use myctx_types::{AgentId, EffectiveScopes, FileUuid};
use sqlx::{Executor as _, PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::StoreFixture;
use super::publication::insert_document;

async fn replace(tx: &mut Transaction<'_, Postgres>, old: Uuid) -> sqlx::Result<Uuid> {
    sqlx::query_scalar(
        "SELECT vault.save_file(e.document_id, 'plan.pdf', 'application/pdf', NULL,
                                p_external_uri => 'paperless:doc/1', p_replaces => $1)
         FROM vault.file_versions v JOIN vault.entries e ON e.id = v.entry_id WHERE v.id = $1",
    )
    .bind(old)
    .fetch_one(&mut **tx)
    .await
}

async fn someone_waits(db: &PgPool) -> Result<()> {
    while !sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT FROM pg_stat_activity
         WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0)",
    )
    .fetch_one(db)
    .await?
    {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Ok(())
}

async fn commit_once_blocked(db: &PgPool, tx: Transaction<'_, Postgres>) -> Result<()> {
    someone_waits(db).await?;
    Ok(tx.commit().await?)
}

pub async fn replacing_and_removing(env: &StoreFixture) -> Result<()> {
    let db = &env.ephemeral_admin_pool;
    let context = |scopes| {
        TxContext::read_write(
            env.alice_id,
            scopes,
            "test".into(),
            None,
            env.pools.default_statement_timeout(),
        )
    };
    let doc = insert_document(env, "Trip").await?;
    let mut tx = env.begin_vault_tx().await?;
    let first: Uuid = sqlx::query_scalar(
        "SELECT vault.save_file($1, 'plan.pdf', 'application/pdf', NULL, p_external_uri => 'paperless:doc/1')",
    )
    .bind(doc)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    // The person removes the version they see, not the new one that is being saved.
    let mut saving = env.begin_vault_tx().await?;
    let second = replace(&mut saving, first).await?;
    let console = context(EffectiveScopes::console_full());
    let seen = FileUuid::from_non_nil(first)?;
    let (committed, removed) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            commit_once_blocked(db, saving),
            archive_file(&env.pools, &console, seen, None)
        )
    })
    .await
    .context("removing did not wait for the new version")?;
    committed?;
    assert!(!removed?.changed, "removed a version nobody has seen");

    // The same for protection: the owner decides about the contents they see.
    let contents = myctx_database_tests::store_blob(db, "plan").await?;
    let mut tx = env.begin_vault_tx().await?;
    let secret: Uuid = sqlx::query_scalar(
        "SELECT vault.save_file($1, 'plan.txt', 'text/plain', $2, p_is_secret => true)",
    )
    .bind(doc)
    .bind(contents)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    let mut saving = env.begin_vault_tx().await?;
    replace(&mut saving, secret).await?;
    let seen = FileUuid::from_non_nil(secret)?;
    let (committed, opened) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            commit_once_blocked(db, saving),
            protect_file(&env.pools, &console, seen, false)
        )
    })
    .await
    .context("the change of protection did not wait for the new version")?;
    committed?;
    assert!(
        matches!(opened, Err(AppError::Conflict(_))),
        "opened a version nobody has seen"
    );

    // Everyone locks the document, then the version, then the entry. In another order, two people
    // can wait for each other, and PostgreSQL stops one of them.
    let current: Uuid = sqlx::query_scalar(
        "SELECT v.id FROM vault.file_versions v JOIN vault.entries e ON e.id = v.entry_id
         WHERE e.is_secret AND v.replaced_at IS NULL",
    )
    .fetch_one(db)
    .await?;
    let mut reading = db.begin().await?;
    let mut saving = env.begin_vault_tx().await?;
    sqlx::query("SELECT FROM vault.file_versions WHERE id = $1 FOR NO KEY UPDATE")
        .bind(current)
        .execute(&mut *saving)
        .await?;
    let (saved, read) = tokio::join!(
        async {
            someone_waits(db).await?;
            let new = replace(&mut saving, current).await?;
            saving.commit().await?;
            anyhow::Ok(new)
        },
        sqlx::query("SELECT vault.lock_secret($1, $2)")
            .bind(current)
            .bind(env.alice_id.as_uuid())
            .execute(&mut *reading)
    );
    let current = saved.context("saving and reading waited for each other")?;
    read.context("reading and saving waited for each other")?;
    reading.rollback().await?;

    // Removing a file queues its document for indexing. The foreign key of the queue locks the document.
    let contents = myctx_database_tests::store_blob(db, "note").await?;
    let mut tx = env.begin_vault_tx().await?;
    let note: Uuid =
        sqlx::query_scalar("SELECT vault.save_file($1, 'note.txt', 'text/plain', $2)")
            .bind(doc)
            .bind(contents)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    let mut removing = env.begin_vault_tx().await?;
    sqlx::query("SELECT FROM vault.file_versions WHERE id = $1 FOR NO KEY UPDATE")
        .bind(note)
        .execute(&mut *removing)
        .await?;
    let seen = FileUuid::from_non_nil(note)?;
    let (removed, protected) = tokio::join!(
        async {
            someone_waits(db).await?;
            sqlx::query("SELECT FROM context.documents WHERE id = $1 FOR KEY SHARE")
                .bind(doc)
                .execute(&mut *removing)
                .await?;
            anyhow::Ok(removing.rollback().await?)
        },
        protect_file(&env.pools, &console, seen, true)
    );
    removed.context("removing and the change of protection waited for each other")?;
    protected.context("the change of protection and removing waited for each other")?;

    let mut saving = env.begin_vault_tx().await?;
    sqlx::query("SELECT FROM context.documents WHERE id = $1 FOR SHARE")
        .bind(doc)
        .execute(&mut *saving)
        .await?;
    let (saved, opened) = tokio::join!(
        async {
            someone_waits(db).await?;
            replace(&mut saving, current).await?;
            anyhow::Ok(saving.commit().await?)
        },
        protect_file(
            &env.pools,
            &console,
            FileUuid::from_non_nil(current)?,
            false
        )
    );
    saved.context("saving and the change of protection waited for each other")?;
    assert!(matches!(opened, Err(AppError::Conflict(_))), "{opened:?}");

    let mut removing = env.begin_vault_tx().await?;
    removing
        .execute(
            "UPDATE vault.entries e SET archived_at = now()
             FROM (SELECT entry_id FROM vault.file_versions WHERE replaced_at IS NULL FOR SHARE) f
             WHERE f.entry_id = e.id",
        )
        .await?;
    let mut late = env.begin_vault_tx().await?;
    let (committed, saved) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            commit_once_blocked(db, removing),
            replace(&mut late, second)
        )
    })
    .await
    .context("saving did not wait for the removal")?;
    committed?;
    let refused = saved
        .err()
        .context("saved a new version of a removed file")?;
    assert!(refused.to_string().contains("not the current version"));
    late.rollback().await?;

    // Without the console, the row rules refuse a secret. The answer names the vault, not the space.
    let scopes = EffectiveScopes::from_external_scope_str("context:read vault:read vault:write")?;
    let assistant = context(scopes.with_agent(Some(AgentId::try_new("a".repeat(64))?)));
    let refused = env
        .pools
        .with_user_tx(&assistant, |tx| {
            Box::pin(async move {
                sqlx::query("INSERT INTO vault.entries (document_id, kind, is_secret) VALUES ($1, 'file', true)")
                    .bind(doc)
                    .execute(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)
            })
        })
        .await;
    let refused = refused
        .err()
        .context("added a secret without the console")?;
    assert!(
        matches!(
            &refused,
            AppError::Tool {
                code: ErrorCode::VaultAccessDenied,
                ..
            }
        ),
        "{refused:?}"
    );
    Ok(())
}
