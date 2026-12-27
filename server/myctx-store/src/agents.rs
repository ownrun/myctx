//! Console access inventory. Read documents under the person's own RLS and
//! evaluate the same eligibility predicate used for the agent's requests.
use jiff::Timestamp;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::AppError;
use myctx_core::to_raw_uuids;
use myctx_types::{
    AclRole, AgentId, AuthScope, CircleName, DocumentUuid, SpaceName, StoredOidcIssuer,
};
use serde::{Deserialize, Serialize};
use sqlx::types::Json;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentLimits {
    pub revision: i64,
    pub selected: bool,
    pub files: bool,
    pub documents: Vec<DocumentUuid>,
    pub circles: Vec<CircleName>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentDocumentsFilter {
    pub q: String,
    pub offset: u32,
    pub edit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentTokenEntry {
    pub until: Timestamp,
    pub scopes: Vec<AuthScope>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDirectoryEntry {
    pub id: AgentId,
    pub name: String,
    pub client: String,
    pub issuer: StoredOidcIssuer,
    pub seen: Timestamp,
    pub revision: i64,
    pub selected: bool,
    pub files: bool,
    #[serde(default)]
    pub documents: Vec<DocumentUuid>,
    #[serde(default)]
    pub circles: Vec<CircleName>,
    #[serde(default)]
    pub tokens: Vec<AgentTokenEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDocumentEntry {
    pub id: DocumentUuid,
    pub title: String,
    pub space: SpaceName,
    pub role: AclRole,
    pub archived: bool,
    pub has_secret: bool,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub circles: Vec<CircleName>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentDocumentsPage {
    pub revision: i64,
    #[serde(default)]
    pub circles: Vec<CircleName>,
    #[serde(default)]
    pub documents: Vec<AgentDocumentEntry>,
}

pub async fn save(
    pools: &DbPools,
    ctx: &TxContext,
    id: AgentId,
    limits: AgentLimits,
) -> Result<(), AppError> {
    let circles: Vec<String> = limits
        .circles
        .into_iter()
        .map(CircleName::into_inner)
        .collect();
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let saved: bool =
                    sqlx::query_scalar("SELECT vault.set_agent_access($1,$2,$3,$4,$5,$6)")
                        .bind(id.as_str())
                        .bind(limits.revision)
                        .bind(limits.selected)
                        .bind(limits.files)
                        .bind(to_raw_uuids(&limits.documents))
                        .bind(circles)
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

pub async fn directory(
    pools: &DbPools,
    ctx: &TxContext,
) -> Result<Vec<AgentDirectoryEntry>, AppError> {
    pools
        .with_user_tx(ctx, |tx| {
            Box::pin(async move {
                let rows: Vec<Json<AgentDirectoryEntry>> = sqlx::query_scalar(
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
        ).fetch_all(&mut **tx).await.map_err(AppError::from_sqlx)?;
                Ok(rows.into_iter().map(|row| row.0).collect())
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

pub async fn documents(
    pools: &DbPools,
    ctx: &TxContext,
    id: AgentId,
    page: AgentDocumentsFilter,
) -> Result<AgentDocumentsPage, AppError> {
    pools.with_user_tx(ctx, move |tx| Box::pin(async move {
        let row: Option<Json<AgentDocumentsPage>> = sqlx::query_scalar(
            "SELECT jsonb_build_object(
              'revision',g.access_revision,
              'circles', ARRAY(SELECT circle FROM context.my_circles()),
              'documents', ARRAY(
                SELECT jsonb_build_object('id',i.id,'title',i.title,'space',i.space,
                  'archived',i.archived_at IS NOT NULL,'role',context.my_document_access_name(i.id),
                  'has_secret',context.document_has_secret(i.id),
                  'files',ARRAY(SELECT f.filename FROM vault.entries e JOIN vault.file_versions f ON f.entry_id=e.id
                    WHERE e.document_id=i.id AND e.archived_at IS NULL AND NOT e.is_secret AND f.replaced_at IS NULL ORDER BY f.filename),
                  'circles',ARRAY(SELECT ic.circle FROM context.document_circles ic WHERE ic.document_id=i.id))
                FROM context.documents i WHERE ($2 OR vault.agent_includes(g.agent_id,i.id))
                  AND ($3='' OR strpos(lower(i.title),lower($3))>0 OR strpos(lower(i.space),lower($3))>0)
                ORDER BY i.title,i.id OFFSET $4 LIMIT 51))
             FROM vault.agents g WHERE g.agent_id=$1 AND g.last_seen IS NOT NULL"
        ).bind(id.as_str()).bind(page.edit).bind(page.q.trim()).bind(i64::from(page.offset))
        .fetch_optional(&mut **tx).await.map_err(AppError::from_sqlx)?;
        row.map(|r| r.0)
            .ok_or_else(|| AppError::BadRequest("Unknown agent.".into()))
    })).await
}

#[cfg(test)]
mod tests {
    use super::*;

    const AGENT_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn agent_directory_entry_decodes_postgres_jsonb_timestamps_and_rejects_invalid_ids()
    -> anyhow::Result<()> {
        let doc_id = DocumentUuid::now_v7();
        let entry: AgentDirectoryEntry = serde_json::from_value(serde_json::json!({
            "id": AGENT_HEX,
            "name": "Research Bot",
            "client": "dyn$bot",
            "issuer": "https://idp.example.com",
            "seen": "2026-12-20T12:00:00.123456+00:00",
            "revision": 3,
            "selected": true,
            "files": false,
            "documents": [doc_id],
            "circles": ["family"],
            "tokens": [{
                "until": "2026-12-21T12:00:00+00:00",
                "scopes": ["context:read"]
            }]
        }))?;
        assert_eq!(entry.id.as_str(), AGENT_HEX);
        assert_eq!(entry.circles, vec![CircleName::try_new("family")?]);
        assert_eq!(entry.documents, vec![doc_id]);
        assert_eq!(entry.tokens.len(), 1);
        assert_eq!(entry.tokens[0].scopes, vec![AuthScope::ContextRead]);

        assert!(
            serde_json::from_value::<AgentDirectoryEntry>(serde_json::json!({
                "id": "not-a-hex-agent-id",
                "name": "Bad",
                "client": "dyn$bot",
                "issuer": "https://idp.example.com",
                "seen": "2026-12-20T12:00:00Z",
                "revision": 1,
                "selected": false,
                "files": true
            }))
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn agent_documents_page_decodes_roles_circles_and_rejects_invalid_role() -> anyhow::Result<()> {
        let doc_id = DocumentUuid::now_v7();
        let page: AgentDocumentsPage = serde_json::from_value(serde_json::json!({
            "revision": 2,
            "circles": ["family", "taxes"],
            "documents": [{
                "id": doc_id,
                "title": "Home Policy",
                "space": "family",
                "archived": false,
                "role": "owner",
                "has_secret": true,
                "files": ["policy.pdf"],
                "circles": ["family"]
            }]
        }))?;
        assert_eq!(page.revision, 2);
        assert_eq!(page.circles.len(), 2);
        assert_eq!(page.documents[0].role, AclRole::Owner);

        assert!(
            serde_json::from_value::<AgentDocumentsPage>(serde_json::json!({
                "revision": 2,
                "circles": [],
                "documents": [{
                    "id": doc_id,
                    "title": "Home Policy",
                    "space": "family",
                    "archived": false,
                    "role": "superuser",
                    "has_secret": false
                }]
            }))
            .is_err()
        );
        Ok(())
    }
}
