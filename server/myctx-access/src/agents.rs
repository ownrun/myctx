//! Console access inventory. Read records under the person's own RLS and
//! evaluate the same eligibility predicate used for the agent's requests.
pub mod limits;

use jiff::Timestamp;
use myctx_caller::{Caller, ServiceError};
use myctx_db::db::DbPools;
use myctx_db::tx::UserTx;
use myctx_db::{from_sqlx, to_raw_uuids};
use myctx_types::{
    AclRole, AgentClientIdentity, AgentId, AuthScope, CircleName, EffectiveScopes, RecordKind,
    RecordLevel, RecordPrefix, RecordUuid, SpaceName, StoredOidcIssuer,
};
use serde::Deserialize;
use sqlx::types::Json;

use crate::Access;
use crate::approvals::level_of_person;

/// Notes that this assistant signed in for the person. Returns the scopes that its limits leave, with its ID.
pub async fn observe_agent(
    pools: &DbPools,
    caller: &Caller,
    client: AgentClientIdentity,
    expiry: Timestamp,
) -> anyhow::Result<EffectiveScopes> {
    let (id, effective): (String, Vec<String>) = pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                sqlx::query_as("SELECT id,effective FROM context.observe_agent($1,$2)")
                    .bind(Json(client))
                    .bind(expiry.as_second())
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(from_sqlx)
            })
        })
        .await?;
    let id = AgentId::try_new(id)
        .map_err(|err| anyhow::anyhow!("invalid agent_id from context.observe_agent: {err}"))?;
    Ok(EffectiveScopes::from_external_scope_str(&effective.join(" "))?.with_agent(Some(id)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentLimits {
    pub revision: i64,
    pub selected: bool,
    /// What it may do with ordinary records without asking.
    pub level: RecordLevel,
    /// Missing if they stay as they are.
    pub records: Option<Vec<RecordUuid>>,
    pub circles: Option<Vec<CircleName>>,
    /// Whether it can use the mailboxes and Paperless servers. Missing if that stays as it is.
    pub use_plugins: Option<bool>,
    /// Whether it can find logins in the password managers. Missing if that stays as it is.
    pub use_passwords: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentRecordsFilter {
    pub q: String,
    pub offset: u32,
    pub edit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AgentTokenEntry {
    pub until: Timestamp,
    pub scopes: Vec<AuthScope>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AgentDirectoryEntry {
    pub id: AgentId,
    pub name: String,
    pub client: String,
    pub issuer: StoredOidcIssuer,
    pub seen: Timestamp,
    pub revision: i64,
    pub selected: bool,
    /// What it may do with ordinary records without asking.
    pub level: RecordLevel,
    pub records: Vec<RecordUuid>,
    pub circles: Vec<CircleName>,
    pub use_plugins: bool,
    pub use_passwords: bool,
    pub tokens: Vec<AgentTokenEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AgentRecordEntry {
    pub id: RecordUuid,
    pub kind: RecordKind,
    pub title: String,
    pub space: SpaceName,
    pub prefix: RecordPrefix,
    pub role: AclRole,
    pub archived: bool,
    pub sensitive: bool,
    /// The most that an assistant of the person can do with it without asking.
    pub most: RecordLevel,
    pub circles: Vec<CircleName>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AgentRecordsPage {
    pub revision: i64,
    pub circles: Vec<CircleName>,
    pub records: Vec<AgentRecordEntry>,
}

pub async fn save(
    Access { pools }: &Access,
    caller: &Caller,
    id: AgentId,
    limits: AgentLimits,
) -> Result<(), ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move { set_access(tx, &id, limits).await })
        })
        .await
}

pub async fn set_access(
    tx: &mut UserTx,
    id: &AgentId,
    limits: AgentLimits,
) -> Result<(), ServiceError> {
    let circles: Option<Vec<String>> = limits
        .circles
        .map(|circles| circles.into_iter().map(CircleName::into_inner).collect());
    let saved: bool = sqlx::query_scalar(
        "SELECT context.set_agent_access($1,$2,$3,$4,$5,$6, p_plugins => $7, p_passwords => $8)",
    )
    .bind(id.as_str())
    .bind(limits.revision)
    .bind(limits.selected)
    .bind(limits.level.as_str())
    .bind(limits.records.map(|records| to_raw_uuids(&records)))
    .bind(circles)
    .bind(limits.use_plugins)
    .bind(limits.use_passwords)
    .fetch_one(&mut **tx)
    .await
    .map_err(from_sqlx)?;
    if !saved {
        return Err(ServiceError::Conflict(
            "Access changed. Refresh and review the selection.".into(),
        ));
    }
    Ok(())
}

pub async fn directory(
    Access { pools }: &Access,
    caller: &Caller,
) -> Result<Vec<AgentDirectoryEntry>, ServiceError> {
    pools.with_read_tx(caller, |tx| Box::pin(all(tx))).await
}

/// The assistants of the person that connected at least once, the last seen first.
pub async fn all(tx: &mut UserTx) -> Result<Vec<AgentDirectoryEntry>, ServiceError> {
    crate::check_access_once(tx).await?;
    let rows: Vec<Json<AgentDirectoryEntry>> = sqlx::query_scalar(
            "SELECT jsonb_build_object(
              'id',g.agent_id,'name',coalesce(g.custom_name,g.default_name,'Unidentified apps'),
              'client',g.client_id,'issuer',g.issuer,'seen',g.last_seen,
              'revision',g.access_revision,'selected',g.selected_only,'level',g.level,'use_plugins',g.use_plugins,
              'use_passwords',g.use_passwords,
              'tokens',ARRAY(
                SELECT jsonb_build_object('until',s.expires_at,
                  'scopes',context.agent_scope_subset(s.scopes,g.selected_only))
                FROM context.agent_scopes s WHERE s.user_id=g.user_id AND s.agent_id=g.agent_id
                AND s.expires_at>now() ORDER BY s.expires_at DESC),
              'records',ARRAY(SELECT a.record_id FROM context.agent_records a
                JOIN context.records i ON i.id=a.record_id
                WHERE a.user_id=g.user_id AND a.agent_id=g.agent_id),
              'circles',ARRAY(SELECT a.circle FROM context.agent_circles a
                JOIN context.circles c ON c.name=a.circle AND c.archived_at IS NULL
                WHERE a.user_id=g.user_id AND a.agent_id=g.agent_id))
             FROM context.agents g WHERE g.last_seen IS NOT NULL ORDER BY g.last_seen DESC,g.agent_id"
        ).fetch_all(&mut **tx).await.map_err(from_sqlx)?;
    Ok(rows.into_iter().map(|row| row.0).collect())
}

pub async fn new_agents_limited(
    Access { pools }: &Access,
    caller: &Caller,
) -> Result<bool, ServiceError> {
    pools
        .with_read_tx(caller, |tx| {
            Box::pin(async move {
                sqlx::query_scalar("SELECT coalesce(context.new_agents_limited(),false)")
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(from_sqlx)
            })
        })
        .await
}

pub async fn limit_new_agents(
    Access { pools }: &Access,
    caller: &Caller,
    limited: bool,
) -> Result<(), ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                let saved: bool = sqlx::query_scalar("SELECT context.limit_new_agents($1)")
                    .bind(limited)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(from_sqlx)?;
                if !saved {
                    return Err(ServiceError::Conflict("The setting was not saved.".into()));
                }
                Ok(())
            })
        })
        .await
}

pub async fn records(
    Access { pools }: &Access,
    caller: &Caller,
    id: AgentId,
    page: AgentRecordsFilter,
) -> Result<AgentRecordsPage, ServiceError> {
    pools.with_read_tx(caller, move |tx| Box::pin(async move {
        // Check all records at once.
        sqlx::query("SELECT set_config('myctx.keyword_search','on',true)")
            .execute(&mut **tx).await.map_err(from_sqlx)?;
        let row: Option<Json<AgentRecordsPage>> = sqlx::query_scalar(
            concat!("SELECT jsonb_build_object(
              'revision',g.access_revision,
              'circles', ARRAY(SELECT circle FROM context.my_circles()),
              'records', ARRAY(
                SELECT jsonb_build_object('id',r.id,'kind',r.kind,'title',r.title,'space',r.space,'prefix',r.prefix,
                  'archived',r.archived_at IS NOT NULL,'role',context.my_record_access_name(r.id),
                  'sensitive',r.sensitive,
                  'most',CASE WHEN r.sensitive THEN 'find' WHEN ", level_of_person!(), " = 3 THEN 'edit' ELSE 'read' END,
                  'circles',ARRAY(SELECT ic.circle FROM context.record_circles ic WHERE ic.record_id=r.id))
                FROM context.records r WHERE ($2 OR context.agent_includes(g.agent_id,r.id))
                  AND ($3='' OR strpos(lower(r.title),lower($3))>0 OR strpos(lower(r.space),lower($3))>0)
                ORDER BY r.title,r.id OFFSET $4 LIMIT 51))
             FROM context.agents g WHERE g.agent_id=$1 AND g.last_seen IS NOT NULL")
        ).bind(id.as_str()).bind(page.edit).bind(page.q.trim()).bind(i64::from(page.offset))
        .fetch_optional(&mut **tx).await.map_err(from_sqlx)?;
        row.map(|r| r.0)
            .ok_or_else(|| ServiceError::Invalid("Unknown agent.".into()))
    })).await
}

#[cfg(test)]
mod tests {
    use serde::de::DeserializeOwned;
    use serde_json::{Value, json};

    use super::*;

    const AGENT_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// Every part of the JSON is needed, so a wrong name in the SQL fails instead of showing an
    /// agent without access.
    fn assert_all_required<T: DeserializeOwned>(json: &Value) {
        json.as_object()
            .into_iter()
            .flat_map(|fields| fields.keys())
            .for_each(|name| {
                let mut json = json.clone();
                json.as_object_mut().and_then(|fields| fields.remove(name));
                assert!(serde_json::from_value::<T>(json).is_err(), "missing {name}");
            });
    }

    #[test]
    fn agent_directory_entry_decodes_postgres_jsonb_timestamps_and_rejects_invalid_ids()
    -> anyhow::Result<()> {
        let doc_id = RecordUuid::now_v7();
        let mut json = json!({
            "id": AGENT_HEX,
            "name": "Research Bot",
            "client": "dyn$bot",
            "issuer": "https://idp.example.com",
            "seen": "2026-12-20T12:00:00.123456+00:00",
            "revision": 3,
            "selected": true,
            "level": "find",
            "use_plugins": false,
            "use_passwords": false,
            "records": [doc_id],
            "circles": ["family"],
            "tokens": [{
                "until": "2026-12-21T12:00:00+00:00",
                "scopes": ["context:read"]
            }]
        });
        let entry: AgentDirectoryEntry = serde_json::from_value(json.clone())?;
        assert_eq!(entry.id.as_str(), AGENT_HEX);
        assert_eq!(entry.circles, vec![CircleName::try_new("family")?]);
        assert_eq!(entry.records, vec![doc_id]);
        assert_eq!(entry.level, RecordLevel::Find);
        assert_eq!(entry.tokens.len(), 1);
        assert_eq!(entry.tokens[0].scopes, vec![AuthScope::ContextRead]);
        assert_all_required::<AgentDirectoryEntry>(&json);

        json["id"] = json!("not-a-hex-agent-id");
        assert!(serde_json::from_value::<AgentDirectoryEntry>(json).is_err());
        Ok(())
    }

    #[test]
    fn agent_documents_page_decodes_roles_circles_and_rejects_invalid_role() -> anyhow::Result<()> {
        let mut json = json!({
            "revision": 2,
            "circles": ["family", "taxes"],
            "records": [{
                "id": RecordUuid::now_v7(),
                "kind": "document",
                "title": "Home Policy",
                "space": "family",
                "prefix": "Insurance",
                "archived": false,
                "role": "owner",
                "sensitive": true,
                "most": "find",
                "circles": ["family"]
            }]
        });
        let page: AgentRecordsPage = serde_json::from_value(json.clone())?;
        assert_eq!(page.revision, 2);
        assert_eq!(page.circles.len(), 2);
        assert_eq!(page.records[0].role, AclRole::Owner);
        assert_all_required::<AgentRecordsPage>(&json);
        assert_all_required::<AgentRecordEntry>(&json["records"][0]);

        json["records"][0]["role"] = json!("superuser");
        assert!(serde_json::from_value::<AgentRecordsPage>(json).is_err());
        Ok(())
    }
}
