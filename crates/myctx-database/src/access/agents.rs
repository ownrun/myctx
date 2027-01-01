//! The assistants of a person: their names, their limits and what they can open.
pub mod limits;

use jiff::Timestamp;
use myctx_types::{
    AclRole, AgentId, AgentName, AuthScope, CircleName, EffectiveScopes, OidcSubject, RecordKind,
    RecordLevel, RecordPrefix, RecordUuid, SpaceName, StoredOidcIssuer,
};
use serde::{Deserialize, Serialize};
use sqlx::types::Json;

use crate::access::check_access_once;
use crate::db::DbPools;
use crate::tx::UserTx;
use crate::{Caller, Database, ServiceError};
use crate::{from_sqlx, to_raw_uuids};

/// Verified MCP client identity passed to `context.observe_agent(client, valid_until)`.
/// Structurally omits `binding`, which `context.observe_agent` explicitly forbids.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentClientIdentity {
    pub issuer: StoredOidcIssuer,
    pub subject: OidcSubject,
    pub client_id: String,
}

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
    pub circles: Vec<CircleName>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AgentRecordsPage {
    pub revision: i64,
    pub circles: Vec<CircleName>,
    pub records: Vec<AgentRecordEntry>,
}

pub async fn save(
    Database { pools, .. }: &Database,
    caller: &Caller,
    id: AgentId,
    limits: AgentLimits,
) -> Result<(), ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move { save_in_tx(tx, &id, limits).await })
        })
        .await
}

pub(crate) async fn save_in_tx(
    tx: &mut UserTx,
    id: &AgentId,
    limits: AgentLimits,
) -> Result<(), ServiceError> {
    let circles: Option<Vec<String>> = limits
        .circles
        .map(|circles| circles.into_iter().map(CircleName::into_inner).collect());
    let saved: bool = sqlx::query_scalar("SELECT context.set_agent_access($1,$2,$3,$4,$5,$6)")
        .bind(id.as_str())
        .bind(limits.revision)
        .bind(limits.selected)
        .bind(limits.level.as_str())
        .bind(limits.records.map(|records| to_raw_uuids(&records)))
        .bind(circles)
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
    Database { pools, .. }: &Database,
    caller: &Caller,
) -> Result<Vec<AgentDirectoryEntry>, ServiceError> {
    pools
        .with_read_tx(caller, |tx| Box::pin(directory_in_tx(tx)))
        .await
}

/// The assistants of the person that connected at least once, the last seen first.
async fn directory_in_tx(tx: &mut UserTx) -> Result<Vec<AgentDirectoryEntry>, ServiceError> {
    check_access_once(tx).await?;
    let rows: Vec<Json<AgentDirectoryEntry>> = sqlx::query_scalar(
            "SELECT jsonb_build_object(
              'id',g.agent_id,'name',coalesce(g.custom_name,g.default_name,'Unidentified apps'),
              'client',g.client_id,'issuer',g.issuer,'seen',g.last_seen,
              'revision',g.access_revision,'selected',g.selected_only,'level',g.level,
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
    Database { pools, .. }: &Database,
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
    Database { pools, .. }: &Database,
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
    Database { pools, .. }: &Database,
    caller: &Caller,
    id: AgentId,
    page: AgentRecordsFilter,
) -> Result<AgentRecordsPage, ServiceError> {
    pools.with_read_tx(caller, move |tx| Box::pin(async move {
        check_access_once(tx).await?;
        let row: Option<Json<AgentRecordsPage>> = sqlx::query_scalar(
            "SELECT jsonb_build_object(
              'revision',g.access_revision,
              'circles', ARRAY(SELECT circle FROM context.my_circles()),
              'records', ARRAY(
                SELECT jsonb_build_object('id',i.id,'kind',i.kind,'title',i.title,'space',i.space,'prefix',i.prefix,
                  'archived',i.archived_at IS NOT NULL,'role',context.my_record_access_name(i.id),
                  'sensitive',i.sensitive,
                  'circles',ARRAY(SELECT ic.circle FROM context.record_circles ic WHERE ic.record_id=i.id))
                FROM context.records i WHERE ($2 OR context.agent_includes(g.agent_id,i.id))
                  AND ($3='' OR strpos(lower(i.title),lower($3))>0 OR strpos(lower(i.space),lower($3))>0)
                ORDER BY i.title,i.id OFFSET $4 LIMIT 51))
             FROM context.agents g WHERE g.agent_id=$1 AND g.last_seen IS NOT NULL"
        ).bind(id.as_str()).bind(page.edit).bind(page.q.trim()).bind(i64::from(page.offset))
        .fetch_optional(&mut **tx).await.map_err(from_sqlx)?;
        row.map(|r| r.0)
            .ok_or_else(|| ServiceError::Invalid("Unknown agent.".into()))
    })).await
}

/// A display hint from initialize may be used on another replica. The
/// database scopes it to the authenticated caller, independently of grants.
pub async fn remember_client_name(
    Database { pools, .. }: &Database,
    caller: &Caller,
    name: &str,
) -> Result<(), ServiceError> {
    let is_plain = |c: char| c.is_alphanumeric() || " ._-()/@".contains(c);
    let Some(name) = AgentName::try_new(name)
        .ok()
        .filter(|name| name.as_str().chars().all(is_plain))
        .map(AgentName::into_inner)
    else {
        return Ok(());
    };
    let query = if caller.secret_client().is_some() {
        "SELECT context.remember_agent_name($1)"
    } else {
        "SELECT context.name_agent($1)"
    };
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                sqlx::query(query)
                    .bind(name)
                    .execute(&mut **tx)
                    .await
                    .map_err(from_sqlx)?;
                Ok(())
            })
        })
        .await
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct InactiveAgent {
    pub agent_id: AgentId,
    pub name: String,
}

/// Show retained names independently of the active access directory.
pub async fn inactive_agents(
    Database { pools, .. }: &Database,
    caller: &Caller,
) -> Result<Vec<InactiveAgent>, ServiceError> {
    pools.with_read_tx(caller, |tx| Box::pin(async move {
        let rows: Vec<Json<InactiveAgent>> = sqlx::query_scalar(
            "SELECT jsonb_build_object('agent_id',g.agent_id,'name',coalesce(g.custom_name,g.default_name))
             FROM context.agents g WHERE g.default_name IS NOT NULL AND context.can_forget_agent(g.agent_id)
             ORDER BY lower(coalesce(g.custom_name,g.default_name))"
        ).fetch_all(&mut **tx).await.map_err(from_sqlx)?;
        Ok(rows.into_iter().map(|row| row.0).collect())
    })).await
}

pub async fn forget_agent(
    Database { pools, .. }: &Database,
    caller: &Caller,
    agent: AgentId,
) -> Result<(), ServiceError> {
    pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                let removed: bool = sqlx::query_scalar("SELECT context.forget_agent($1)")
                    .bind(agent.as_str())
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(from_sqlx)?;
                if !removed {
                    return Err(ServiceError::Conflict(
                        "Assistant changed. Refresh and review its access.".into(),
                    ));
                }
                Ok(())
            })
        })
        .await
}

/// For the ID of a person: what they allow their assistants. `09_agents.sql`, `10_approvals.sql`,
/// `14_connected_accounts.sql` and `myctx-admin` take the same lock.
const AGENTS_LOCK: i64 = 507;

/// Only the name is editable. The registration key and grants stay unchanged.
pub async fn name_agent(
    Database { pools, .. }: &Database,
    caller: &Caller,
    agent: AgentId,
    name: AgentName,
) -> Result<(), ServiceError> {
    let person = caller.user_id().as_uuid().to_string();
    pools.with_write_tx(caller, move |tx| {
        Box::pin(async move {
            // Serialize with the allocation of default names for new registrations.
            tx.lock(&person, AGENTS_LOCK).await?;
            let result = sqlx::query(
                "UPDATE context.agents n SET custom_name = nullif($2, default_name)
                 WHERE agent_id = $1 AND user_id = context.acting_user_id()
                   AND default_name IS NOT NULL AND NOT EXISTS (
                     SELECT FROM context.agents other
                     WHERE other.user_id = n.user_id AND other.agent_id <> n.agent_id
                       AND (lower(other.default_name) = lower($2) OR lower(other.custom_name) = lower($2))
                   )",
            )
            .bind(agent.as_str())
            .bind(name.as_str())
            .execute(&mut **tx).await.map_err(from_sqlx)?;
            if result.rows_affected() != 1 {
                return Err(ServiceError::Conflict(
                    "This name is already in use or the assistant is unavailable.".into(),
                ));
            }
            Ok(())
        })
    }).await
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

    #[test]
    fn agent_client_identity_roundtrips_without_binding() -> anyhow::Result<()> {
        let identity = AgentClientIdentity {
            issuer: StoredOidcIssuer::try_new("https://idp.example.com")?,
            subject: OidcSubject::try_new("sub-alice")?,
            client_id: "claude-mcp".to_string(),
        };
        let id_json = serde_json::to_value(&identity)?;
        assert_eq!(
            id_json,
            serde_json::json!({
                "issuer": "https://idp.example.com",
                "subject": "sub-alice",
                "client_id": "claude-mcp",
            })
        );
        assert!(id_json.get("binding").is_none());
        assert_eq!(
            serde_json::from_value::<AgentClientIdentity>(id_json)?,
            identity
        );
        Ok(())
    }
}
