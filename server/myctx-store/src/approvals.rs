//! Requests of agents for secrets, the decisions about them, and the names of agents.
use anyhow::Context as _;
use jiff::Timestamp;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::AppError;
use myctx_core::{RowEntityUuid, to_raw_uuids};
pub use myctx_types::ApprovalDecision as SecretApprovalDecision;
use myctx_types::{
    AgentId, AgentName, ApprovalUuid, ConnectionId, DocumentUuid, EncryptedValue, FileUuid,
    SecretFieldId, SecretFieldKey, SecretRequestUuid, SpaceName, StoredOidcIssuer,
};
use serde::Deserialize;
use serde_json::Value;
use sqlx::types::Json;

use crate::secrets::SecretCipher;

pub enum SecretTarget {
    Field(SecretFieldKey),
    File(FileUuid),
}

// Internal replies are intentionally not serializable or printable. Only the
// public response constructed by the MCP tool can leave the server.
#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecretReply {
    Pending {
        request_id: SecretRequestUuid,
        review_id: ApprovalUuid,
        expires_at: String,
    },
    Approved(ApprovedSecret),
    Denied,
    RateLimited,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum ApprovedSecret {
    Field { key: String, value: Value },
    File { grant_id: ApprovalUuid },
}

pub async fn request_target(
    pools: &DbPools,
    cipher: Option<SecretCipher>,
    ctx: &TxContext,
    document: DocumentUuid,
    target: &SecretTarget,
    request: Option<SecretRequestUuid>,
) -> Result<SecretReply, AppError> {
    let (key, file) = match target {
        SecretTarget::Field(key) => (Some(key.as_str().to_owned()), None),
        SecretTarget::File(id) => (None, Some(id.into_uuid())),
    };
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let reply = sqlx::query_scalar::<_, sqlx::types::Json<SecretReply>>(
                    "SELECT vault.request_secret_target($1,$2,$3,$4)",
                )
                .bind(document.as_uuid())
                .bind(key)
                .bind(request.map(SecretRequestUuid::into_uuid))
                .bind(file)
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .0;
                // An error here rolls back, so it does not use up a one-time approval.
                match reply {
                    SecretReply::Approved(ApprovedSecret::Field { key, value }) => {
                        let stored: EncryptedValue = value
                            .as_str()
                            .unwrap_or_default()
                            .parse()
                            .map_err(anyhow::Error::from)?;
                        let value = cipher
                            .context("no key for secret fields")?
                            .open(document, &key, &stored)?;
                        Ok(SecretReply::Approved(ApprovedSecret::Field { key, value }))
                    }
                    reply => Ok(reply),
                }
            })
        })
        .await
}

/// A display hint from initialize may be used on another replica. The
/// database scopes it to the authenticated caller, independently of grants.
pub async fn remember_client_name(
    pools: &DbPools,
    ctx: &TxContext,
    name: &str,
) -> Result<(), AppError> {
    let name = name.trim();
    if name.is_empty()
        || name.len() > 80
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || " ._-()/@".contains(c))
    {
        return Ok(());
    }
    let name = name.to_owned();
    let query = if ctx.secret_client.is_some() {
        "SELECT vault.remember_agent_name($1)"
    } else {
        "SELECT context.name_agent($1)"
    };
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                sqlx::query(query)
                    .bind(name)
                    .execute(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                Ok(())
            })
        })
        .await
}

/// Pending and granted reads. The tests check how many history entries it reads.
pub const APPROVALS: &str = "SELECT jsonb_build_object(
                'id', a.id, 'document_id', a.document_id, 'title', i.title, 'space', i.space,
                'key', coalesce(a.key_name,f.filename,'Unavailable file'), 'file_id', a.file_id, 'issuer', n.issuer, 'client_id', n.client_id,
                'connection_id', encode(sha256(convert_to(a.binding,'UTF8')),'hex'),
                'agent_id', a.agent_id,
                'access_agent_id', vault.secret_agent_id(n.user_id, jsonb_build_object(
                  'issuer',n.issuer,'subject',n.subject,'client_id',n.client_id)),
                'default_name', n.default_name, 'custom_name', n.custom_name,
                'field_id', CASE WHEN a.key_name IS NULL THEN encode(sha256(uuid_send(a.file_id)),'hex') ELSE encode(sha256(convert_to(jsonb_build_array(a.user_id, a.document_id,
                    a.key_name)::text,'UTF8')),'hex') END,
                'can_remember', n.client_id <> 'external-as',
                'decision', a.decision, 'requested_at', a.requested_at,
                'granted_at', a.granted_at,
                'expires_at', CASE WHEN a.decision <> 'always' THEN a.request_until END,
                'available', e.id IS NOT NULL AND i.archived_at IS NULL,
                'earlier_title', CASE WHEN a.decision = 'pending' THEN nullif(past.title,i.title) END)
                || CASE WHEN a.reported_name IS NULL THEN '{}'::jsonb
                        ELSE jsonb_build_object('reported_name', a.reported_name) END,
                CASE WHEN e.id IS NOT NULL THEN v.value::text END
             FROM vault.secret_approvals a
             JOIN vault.agents n ON n.user_id = a.user_id
               AND n.agent_id = a.agent_id
             LEFT JOIN context.documents i ON i.id = a.document_id
             LEFT JOIN vault.file_versions f ON f.id = a.file_id AND f.replaced_at IS NULL
             LEFT JOIN vault.field_versions v ON v.id = a.field_id AND v.replaced_at IS NULL
             LEFT JOIN vault.entries e ON e.id = coalesce(f.entry_id, v.entry_id) AND e.document_id = i.id
               AND e.is_secret AND e.archived_at IS NULL
             -- The first change after the secret was saved, or after this person got access, still has
             -- the title from before it. Later renames cannot hide it. The start time is a
             -- subquery so that the index skips older entries, which an agent could pile up.
             LEFT JOIN LATERAL (
               SELECT coalesce(l.old_data ->> 'title', l.new_data ->> 'title') AS title
               FROM context.audit_log l
               WHERE a.decision = 'pending' AND l.document_id = i.id AND l.table_name = 'context.documents'
                 AND l.action = 'UPDATE' AND l.changed_at > (SELECT greatest(context.my_document_added_at(i.id), f.created_at, v.created_at))
                 AND coalesce(l.old_data ->> 'title', l.new_data ->> 'title') IS NOT NULL
               ORDER BY l.changed_at, l.id LIMIT 1) past ON true
             WHERE (a.decision = 'always' OR a.request_until > now())
               AND ($1::uuid IS NULL OR (a.document_id = $1 AND a.decision <> 'pending'))
               AND (a.decision = 'pending' OR e.id IS NOT NULL OR i.id IS NULL)
             ORDER BY (a.decision = 'pending') DESC, a.requested_at DESC";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SecretApprovalEntry {
    pub id: ApprovalUuid,
    pub document_id: DocumentUuid,
    pub title: Option<String>,
    pub space: Option<SpaceName>,
    pub key: String,
    pub file_id: Option<FileUuid>,
    pub issuer: StoredOidcIssuer,
    pub client_id: String,
    pub connection_id: ConnectionId,
    pub agent_id: AgentId,
    pub access_agent_id: Option<AgentId>,
    pub default_name: Option<String>,
    pub custom_name: Option<String>,
    #[serde(default)]
    pub reported_name: Option<String>,
    pub field_id: SecretFieldId,
    pub can_remember: bool,
    pub decision: SecretApprovalDecision,
    pub requested_at: Timestamp,
    pub granted_at: Option<Timestamp>,
    pub expires_at: Option<Timestamp>,
    pub available: bool,
    /// Whether the field holds several values. PostgreSQL cannot tell, so it is set after decryption.
    pub nested: Option<bool>,
    pub earlier_title: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct InactiveAgent {
    pub agent_id: AgentId,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SingleApprovalAction {
    Once,
    Always,
    Deny,
    Revoke,
}

impl SingleApprovalAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::Always => "always",
            Self::Deny => "deny",
            Self::Revoke => "revoke",
        }
    }
}

/// Console-only metadata. Never return the MCP nonce, token binding, or a secret value.
pub async fn approvals(
    pools: &DbPools,
    cipher: Option<SecretCipher>,
    ctx: &TxContext,
    document_id: Option<DocumentUuid>,
) -> Result<Vec<SecretApprovalEntry>, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let rows: Vec<(Json<SecretApprovalEntry>, Option<String>)> = sqlx::query_as(APPROVALS)
                    .bind(document_id.map(DocumentUuid::into_uuid))
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                Ok(rows
                    .into_iter()
                    .map(|(Json(mut entry), stored)| {
                        entry.nested = stored.map(|stored| {
                            let Some(cipher) = &cipher else {
                                return true;
                            };
                            stored
                                .parse()
                                .map_err(anyhow::Error::from)
                                .and_then(|stored| {
                                    cipher.open(entry.document_id, &entry.key, &stored)
                                })
                                .inspect_err(|error| {
                                    tracing::warn!(document_id = %entry.document_id, ?error, "cannot read a secret value for its approval");
                                })
                                .map_or(true, |value| value.is_object() || value.is_array())
                        });
                        entry
                    })
                    .collect())
            })
        })
        .await
}

/// Show retained names independently of the active access directory.
pub async fn inactive_agents(
    pools: &DbPools,
    ctx: &TxContext,
) -> Result<Vec<InactiveAgent>, AppError> {
    pools.with_user_tx(ctx, |tx| Box::pin(async move {
        let rows: Vec<Json<InactiveAgent>> = sqlx::query_scalar(
            "SELECT jsonb_build_object('agent_id',g.agent_id,'name',coalesce(g.custom_name,g.default_name))
             FROM vault.agents g WHERE g.default_name IS NOT NULL AND NOT (g.selected_only AND NOT (
               vault.new_agents_limited()
               AND NOT EXISTS (SELECT FROM vault.agent_documents d WHERE d.user_id = g.user_id AND d.agent_id = g.agent_id)
               AND NOT EXISTS (SELECT FROM vault.agent_circles c WHERE c.user_id = g.user_id AND c.agent_id = g.agent_id)))
             AND g.files_enabled AND NOT EXISTS (
               SELECT FROM vault.agent_scopes s WHERE s.user_id = g.user_id
                 AND s.agent_id = g.agent_id AND s.expires_at > now()
             ) AND NOT EXISTS (
               SELECT FROM vault.secret_approvals a
               WHERE a.user_id = g.user_id AND a.agent_id = g.agent_id
                 AND (a.decision = 'always' OR a.request_until > now())
             ) ORDER BY lower(coalesce(g.custom_name,g.default_name))"
        ).fetch_all(&mut **tx).await.map_err(AppError::from_sqlx)?;
        Ok(rows.into_iter().map(|row| row.0).collect())
    })).await
}

pub async fn forget_agent(
    pools: &DbPools,
    ctx: &TxContext,
    agent: AgentId,
) -> Result<(), AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let removed: bool = sqlx::query_scalar("SELECT vault.forget_agent($1)")
                    .bind(agent.as_str())
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                if !removed {
                    return Err(AppError::Conflict(
                        "Agent changed. Refresh and review its access.".into(),
                    ));
                }
                Ok(())
            })
        })
        .await
}

/// Only the name is editable. The registration key and grants stay unchanged.
pub async fn name_agent(
    pools: &DbPools,
    ctx: &TxContext,
    agent: AgentId,
    name: AgentName,
) -> Result<(), AppError> {
    pools.with_user_tx(ctx, move |tx| {
        Box::pin(async move {
            // Serialize with the allocation of default names for new registrations.
            sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended(context.acting_user_id()::text, 507))")
                .execute(&mut **tx).await.map_err(AppError::from_sqlx)?;
            let result = sqlx::query(
                "UPDATE vault.agents n SET custom_name = nullif($2, default_name)
                 WHERE agent_id = $1 AND user_id = context.acting_user_id()
                   AND default_name IS NOT NULL AND NOT EXISTS (
                     SELECT FROM vault.agents other
                     WHERE other.user_id = n.user_id AND other.agent_id <> n.agent_id
                       AND (lower(other.default_name) = lower($2) OR lower(other.custom_name) = lower($2))
                   )",
            )
            .bind(agent.as_str())
            .bind(name.as_str())
            .execute(&mut **tx).await.map_err(AppError::from_sqlx)?;
            if result.rows_affected() != 1 {
                return Err(AppError::Conflict(
                    "This name is already in use or the agent is unavailable.".into(),
                ));
            }
            Ok(())
        })
    }).await
}

pub async fn decide_approval(
    pools: &DbPools,
    ctx: &TxContext,
    id: ApprovalUuid,
    action: SingleApprovalAction,
) -> Result<bool, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                sqlx::query_scalar("SELECT vault.decide_secret_request($1,$2)")
                    .bind(id.as_uuid())
                    .bind(action.as_str())
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)
            })
        })
        .await
}

pub enum RevokeScope {
    Agent,
    Connection,
    Field,
}

/// Revoke the reviewed set atomically. The display fingerprint is never authority.
/// Match the complete agent, connection or field identity under the same Console RLS as the list.
pub async fn revoke_approvals(
    pools: &DbPools,
    ctx: &TxContext,
    id: ApprovalUuid,
    scope: RevokeScope,
    mut expected_ids: Vec<ApprovalUuid>,
) -> Result<(), AppError> {
    expected_ids.sort_unstable();
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                // Serialize the comparison with new decisions as well as reads.
                sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended(context.acting_user_id()::text, 507))")
                    .execute(&mut **tx).await.map_err(AppError::from_sqlx)?;
                let ids: Vec<ApprovalUuid> = sqlx::query(
                    "SELECT a.id FROM vault.secret_approvals a
                     LEFT JOIN context.documents i ON i.id = a.document_id
                     LEFT JOIN vault.file_versions f ON f.id = a.file_id AND f.replaced_at IS NULL
                     LEFT JOIN vault.field_versions v ON v.id = a.field_id AND v.replaced_at IS NULL
                     LEFT JOIN vault.entries e ON e.id = coalesce(f.entry_id, v.entry_id) AND e.document_id = i.id
                       AND e.is_secret AND e.archived_at IS NULL
                     JOIN vault.secret_approvals anchor ON anchor.id = $1
                     WHERE CASE $2::text
                       WHEN 'agent' THEN a.user_id = anchor.user_id
                         AND a.agent_id = anchor.agent_id
                       WHEN 'connection' THEN a.agent_id = anchor.agent_id AND a.binding = anchor.binding
                       WHEN 'field' THEN a.file_id = anchor.file_id OR a.field_id = anchor.field_id
                       END
                       AND a.decision IN ('once','always') AND (a.decision = 'always' OR a.request_until > now())
                       AND (e.id IS NOT NULL OR i.id IS NULL)
                     ORDER BY a.id",
                )
                .bind(id.as_uuid())
                .bind(match scope {
                    RevokeScope::Agent => "agent",
                    RevokeScope::Connection => "connection",
                    RevokeScope::Field => "field",
                })
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .into_iter()
                .map(|r| r.entity_uuid("id"))
                .collect::<Result<Vec<_>, AppError>>()?;
                let changed = || {
                    AppError::Conflict(
                        "Access changed. Refresh and review the grants again.".into(),
                    )
                };
                if !ids.contains(&id) || ids != expected_ids {
                    return Err(changed());
                }
                // Reuse the locked, audited decision path for each grant. An
                // intervening read or revocation rolls back the whole batch.
                let all_revoked: bool = sqlx::query_scalar(
                    "SELECT bool_and(vault.decide_secret_request(grant_id,'revoke'))
                     FROM unnest($1::uuid[]) AS grants(grant_id)",
                )
                .bind(to_raw_uuids(&ids))
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if !all_revoked {
                    return Err(changed());
                }
                Ok(())
            })
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEX_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const HEX_B: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    #[test]
    fn secret_approval_entry_decodes_nullable_fields() -> anyhow::Result<()> {
        let id = ApprovalUuid::now_v7();
        let doc_id = DocumentUuid::now_v7();
        let entry: SecretApprovalEntry = serde_json::from_value(serde_json::json!({
            "id": id,
            "document_id": doc_id,
            "title": "Home Network",
            "space": "family",
            "key": "wifi_password",
            "file_id": null,
            "issuer": "https://idp.example.com",
            "client_id": "dyn$bot",
            "connection_id": HEX_B,
            "agent_id": HEX_A,
            "access_agent_id": HEX_A,
            "default_name": "Assistant",
            "custom_name": null,
            "field_id": HEX_B,
            "can_remember": true,
            "decision": "pending",
            "requested_at": "2026-12-20T12:00:00.250+00:00",
            "granted_at": null,
            "expires_at": "2026-12-20T12:10:00+00:00",
            "available": true,
            "nested": null,
            "earlier_title": null
        }))?;
        assert_eq!(entry.decision, SecretApprovalDecision::Pending);
        assert_eq!(entry.reported_name, None);
        assert_eq!(entry.nested, None);

        let inactive: InactiveAgent = serde_json::from_value(serde_json::json!({
            "agent_id": HEX_A,
            "name": "Retired Bot"
        }))?;
        assert_eq!(inactive.agent_id.as_str(), HEX_A);
        assert!(
            serde_json::from_value::<InactiveAgent>(serde_json::json!({
                "agent_id": "invalid",
                "name": "Retired Bot"
            }))
            .is_err()
        );
        Ok(())
    }
}
