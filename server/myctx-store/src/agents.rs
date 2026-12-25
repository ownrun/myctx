//! Console access inventory. Read documents under the person's own RLS and
//! evaluate the same eligibility predicate used for the agent's requests.
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::AppError;
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    revision: i64,
    selected: bool,
    files: bool,
    documents: Vec<Uuid>,
    circles: Vec<String>,
}

pub async fn save(
    pools: &DbPools,
    ctx: &TxContext,
    id: String,
    limits: Limits,
) -> Result<(), AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let saved: bool =
                    sqlx::query_scalar("SELECT vault.set_agent_access($1,$2,$3,$4,$5,$6)")
                        .bind(id)
                        .bind(limits.revision)
                        .bind(limits.selected)
                        .bind(limits.files)
                        .bind(limits.documents)
                        .bind(limits.circles)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                if !saved {
                    return Err(AppError::Conflict(
                        "Access changed. Refresh and review the selection.".into(),
                    ));
                }
                Ok(())
            })
        })
        .await
}

pub async fn directory(pools: &DbPools, ctx: &TxContext) -> Result<Vec<Value>, AppError> {
    pools
        .with_user_tx(ctx, |tx| {
            Box::pin(async move {
                sqlx::query_scalar(
            "SELECT jsonb_build_object(
              'id',g.agent_id,'name',coalesce(g.custom_name,g.default_name,'Unidentified apps'),
              'client',g.client_id,'issuer',g.issuer,'seen',g.last_seen,
              'revision',g.access_revision,'selected',g.selected_only,'files',g.files_enabled,
              'tokens',ARRAY(
                SELECT jsonb_build_object('until',s.expires_at,
                  'scopes',context.agent_scope_subset(s.scopes,g.selected_only,g.files_enabled))
                FROM vault.agent_scopes s WHERE s.user_id=g.user_id AND s.agent_id=g.agent_id
                AND s.expires_at>now() ORDER BY s.expires_at DESC),
              'documents',ARRAY(SELECT a.document_id FROM vault.agent_documents a
                JOIN context.documents i ON i.id=a.document_id
                WHERE a.user_id=g.user_id AND a.agent_id=g.agent_id),
              'circles',ARRAY(SELECT a.circle FROM vault.agent_circles a
                JOIN context.circles c ON c.name=a.circle AND c.archived_at IS NULL
                WHERE a.user_id=g.user_id AND a.agent_id=g.agent_id))
             FROM vault.agents g WHERE g.last_seen IS NOT NULL ORDER BY g.last_seen DESC,g.agent_id"
        ).fetch_all(&mut **tx).await.map_err(AppError::from_sqlx)
            })
        })
        .await
}

pub async fn new_agents_limited(pools: &DbPools, ctx: &TxContext) -> Result<bool, AppError> {
    pools
        .with_user_tx(ctx, |tx| {
            Box::pin(async move {
                sqlx::query_scalar("SELECT coalesce(vault.new_agents_limited(),false)")
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)
            })
        })
        .await
}

pub async fn limit_new_agents(
    pools: &DbPools,
    ctx: &TxContext,
    limited: bool,
) -> Result<(), AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let saved: bool = sqlx::query_scalar("SELECT vault.limit_new_agents($1)")
                    .bind(limited)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                if !saved {
                    return Err(AppError::Conflict("The setting was not saved.".into()));
                }
                Ok(())
            })
        })
        .await
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Browse {
    q: String,
    offset: u32,
    edit: bool,
}

pub async fn documents(
    pools: &DbPools,
    ctx: &TxContext,
    id: String,
    page: Browse,
) -> Result<Value, AppError> {
    pools.with_user_tx(ctx, move |tx| Box::pin(async move {
        sqlx::query_scalar(
            "SELECT jsonb_build_object(
              'revision',g.access_revision,
              'circles', ARRAY(SELECT circle FROM context.my_circles()),
              'documents', ARRAY(
                SELECT jsonb_build_object('id',i.id,'title',i.title,'space',i.space,
                  'archived',i.archived_at IS NOT NULL,'role',context.my_document_access_name(i.id),
                  'has_secret',context.document_has_secret(i.id),
                  'files',ARRAY(SELECT f.filename FROM vault.files f WHERE f.document_id=i.id AND f.archived_at IS NULL AND NOT f.is_secret ORDER BY f.filename),
                  'circles',ARRAY(SELECT ic.circle FROM context.document_circles ic WHERE ic.document_id=i.id))
                FROM context.documents i WHERE ($2 OR vault.agent_includes(g.agent_id,i.id))
                  AND ($3='' OR strpos(lower(i.title),lower($3))>0 OR strpos(lower(i.space),lower($3))>0)
                ORDER BY i.title,i.id OFFSET $4 LIMIT 51))
             FROM vault.agents g WHERE g.agent_id=$1 AND g.last_seen IS NOT NULL"
        ).bind(id).bind(page.edit).bind(page.q.trim()).bind(i64::from(page.offset))
        .fetch_optional(&mut **tx).await.map_err(AppError::from_sqlx)?
        .ok_or_else(|| AppError::BadRequest("Unknown agent.".into()))
    })).await
}
