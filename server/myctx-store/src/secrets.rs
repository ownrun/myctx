mod cipher;

use std::collections::HashMap;
use std::fmt;

use anyhow::Context as _;
pub use cipher::SecretCipher;
use jiff::Timestamp;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::{RowEntityUuid, RowTimestamp, RowValidated, to_raw_uuids};
pub use myctx_types::ApprovalDecision as SecretApprovalDecision;
use myctx_types::{
    AUDIT_ACTOR_UI, AgentId, AgentName, ApprovalUuid, ConnectionId, DocumentUuid, EncryptedValue,
    FieldVersionUuid, FileUuid, SecretFieldId, SecretFieldKey, SecretRequestUuid,
    SecretUpsertOutcome, SpaceName, StoredOidcIssuer,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::types::Json;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::vault_secret_privileges;

pub const MAX_SECRET_DATA_BYTES: usize = 65_536;

/// One opened version of a secret field.
pub struct RevealedField {
    pub id: FieldVersionUuid,
    pub name: String,
    pub value: Value,
    pub created_by: String,
    pub created_at: Timestamp,
}

impl fmt::Debug for RevealedField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealedField")
            .field("id", &self.id)
            .field("name", &"[REDACTED]")
            .field("value", &"[REDACTED]")
            .field("created_by", &self.created_by)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// One version of a secret field, without its value.
#[derive(Debug, Clone)]
pub struct FieldVersion {
    pub id: FieldVersionUuid,
    pub name: String,
    pub created_by: String,
    pub created_at: Timestamp,
    pub archived: bool,
    /// A newer version took its place.
    pub replaced: bool,
}

/// A value to save. `replaces` is the current version that the person saw.
pub struct FieldChange {
    pub name: SecretFieldKey,
    pub value: Value,
    pub replaces: Option<FieldVersionUuid>,
}

/// Open the current secret fields of a document, or one version of a field, and record it.
pub async fn reveal_fields(
    pools: &DbPools,
    cipher: SecretCipher,
    ctx: &TxContext,
    document_id: DocumentUuid,
    entry: Option<FieldVersionUuid>,
) -> Result<Vec<RevealedField>, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                require_field_read(tx).await?;
                let fields = sqlx::query(
                    "SELECT v.id, e.name, v.value::text AS value, v.created_at,
                            context.person_name(v.created_by) AS created_by
                     FROM vault.entries e JOIN vault.field_versions v ON v.entry_id = e.id
                     WHERE e.document_id = $1
                       AND CASE WHEN $2::uuid IS NULL THEN e.archived_at IS NULL AND v.replaced_at IS NULL
                                ELSE v.id = $2 END
                     ORDER BY e.name",
                )
                .bind(document_id.as_uuid())
                .bind(entry.map(FieldVersionUuid::into_uuid))
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .into_iter()
                .map(|row| {
                    let name: String = row.get("name");
                    Ok(RevealedField {
                        id: row.entity_uuid("id")?,
                        value: cipher.open(document_id, &name, &row.validated("value")?)?,
                        name,
                        created_by: row.get("created_by"),
                        created_at: row.timestamp("created_at"),
                    })
                })
                .collect::<Result<Vec<_>, AppError>>()?;
                if fields.is_empty() {
                    return Err(AppError::tool(
                        ErrorCode::NotFound,
                        "Secret not found for this document.",
                    ));
                }
                // Without this record, nothing is returned.
                sqlx::query("SELECT vault.log_secret_read($1)")
                    .bind(to_raw_uuids(
                        &fields.iter().map(|field| field.id).collect::<Vec<_>>(),
                    ))
                    .execute(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                Ok(fields)
            })
        })
        .await
}

async fn require_field_read(tx: &mut Transaction<'_, Postgres>) -> Result<(), AppError> {
    if !vault_secret_privileges(tx).await?.can_select_secrets {
        return Err(AppError::tool(
            ErrorCode::VaultAccessDenied,
            "Your account cannot read secret fields.",
        ));
    }
    Ok(())
}

/// List the versions of all fields of a document: all current ones, then the newest `earlier` ones.
/// Never the values.
pub async fn field_versions(
    pools: &DbPools,
    ctx: &TxContext,
    document_id: DocumentUuid,
    earlier: i64,
) -> Result<Vec<FieldVersion>, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                require_field_read(tx).await?;
                let access: i16 = sqlx::query_scalar("SELECT context.my_document_access($1)")
                    .bind(document_id.as_uuid())
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                if access < 1 {
                    return Err(AppError::tool(ErrorCode::NotFound, "Document not found."));
                }
                sqlx::query(
                    "SELECT v.id, e.name, context.person_name(v.created_by) AS created_by, v.created_at,
                            coalesce(v.replaced_at, e.archived_at) IS NOT NULL AS archived,
                            v.replaced_at IS NOT NULL AS replaced
                     FROM vault.entries e JOIN vault.field_versions v ON v.entry_id = e.id
                     WHERE e.document_id = $1
                     ORDER BY e.archived_at IS NULL AND v.replaced_at IS NULL DESC, v.created_at DESC, e.name, v.id DESC
                     LIMIT $2 + (SELECT count(*) FROM vault.entries
                                 WHERE document_id = $1 AND kind = 'field' AND archived_at IS NULL)",
                )
                .bind(document_id.as_uuid())
                .bind(earlier)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .into_iter()
                .map(|row| {
                    Ok(FieldVersion {
                        id: row.entity_uuid("id")?,
                        name: row.get("name"),
                        created_by: row.get("created_by"),
                        created_at: row.timestamp("created_at"),
                        archived: row.get("archived"),
                        replaced: row.get("replaced"),
                    })
                })
                .collect()
            })
        })
        .await
}

/// The owners of a document can see who opened its secret files. Without this record, the
/// console sends nothing.
pub async fn record_file_read(
    pools: &DbPools,
    ctx: &TxContext,
    file: FileUuid,
) -> Result<(), AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                sqlx::query("SELECT vault.log_secret_file_read($1)")
                    .bind(file.as_uuid())
                    .execute(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                Ok(())
            })
        })
        .await
}

pub struct SecretRead {
    pub read_at: Timestamp,
    pub person: myctx_types::Username,
    /// Missing for a file.
    pub keys: Option<Vec<String>>,
    pub filename: Option<String>,
    pub in_console: bool,
    pub agent_id: Option<myctx_types::AgentId>,
    pub agent_name: Option<String>,
}

/// List who read the document's secrets. Only its owners may see this.
pub async fn secret_reads(
    pools: &DbPools,
    ctx: &TxContext,
    document_id: DocumentUuid,
) -> Result<Vec<SecretRead>, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let access: i16 = sqlx::query_scalar("SELECT context.my_document_access($1)")
                    .bind(document_id.as_uuid())
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                match access {
                    0 => Err(AppError::tool(ErrorCode::NotFound, "Document not found.")),
                    1 | 2 => Err(AppError::tool(
                        ErrorCode::OwnerAccessRequired,
                        "Only a document owner can see who read its secrets.",
                    )),
                    _ => Ok(sqlx::query("SELECT * FROM vault.secret_reads($1,$2)")
                        .bind(document_id.as_uuid())
                        .bind(AUDIT_ACTOR_UI)
                        .fetch_all(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?
                        .into_iter()
                        .map(|row| {
                            Ok(SecretRead {
                                read_at: row.timestamp("read_at"),
                                person: row.validated("person")?,
                                keys: row.get("keys"),
                                filename: row.get("filename"),
                                in_console: row.get("in_console"),
                                agent_id: row.opt_validated("agent_id")?,
                                agent_name: row.get("agent_name"),
                            })
                        })
                        .collect::<Result<Vec<_>, AppError>>()?),
                }
            })
        })
        .await
}

struct CurrentField {
    id: FieldVersionUuid,
    stored: EncryptedValue,
}

/// Save new values and remove fields, all or nothing. Fields that are not listed stay.
/// A field that changed since the person saw it stops the save.
pub async fn save_fields(
    pools: &DbPools,
    cipher: SecretCipher,
    ctx: &TxContext,
    document_id: DocumentUuid,
    changes: Vec<FieldChange>,
    remove: Vec<FieldVersionUuid>,
) -> Result<SecretUpsertOutcome, AppError> {
    let (outcome, added) = pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                if !vault_secret_privileges(tx).await?.can_write_secrets {
                    return Err(AppError::tool(
                        ErrorCode::VaultAccessDenied,
                        "Your account cannot change secret fields.",
                    ));
                }
                lock_document_for_fields(tx, document_id).await?;
                let mut current = sqlx::query(
                    "SELECT v.id, e.name, v.value::text AS value
                     FROM vault.entries e JOIN vault.field_versions v ON v.entry_id = e.id
                     WHERE e.document_id = $1 AND e.archived_at IS NULL AND v.replaced_at IS NULL",
                )
                .bind(document_id.as_uuid())
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .into_iter()
                .map(|row| {
                    Ok((
                        row.get::<String, _>("name"),
                        CurrentField {
                            id: row.entity_uuid("id")?,
                            stored: row.validated("value")?,
                        },
                    ))
                })
                .collect::<Result<HashMap<_, _>, AppError>>()?;

                let conflict = || {
                    AppError::tool(
                        ErrorCode::VersionConflict,
                        "The secret changed in the meantime. Reload it and try again.",
                    )
                };
                let before = current.len();
                current.retain(|_, field| !remove.contains(&field.id));
                if before - current.len() != remove.len()
                    || changes.iter().any(|change| {
                        current.get(change.name.as_str()).map(|field| field.id) != change.replaces
                    })
                {
                    return Err(conflict());
                }

                // Approvals belong to one version, so the same value must not get a new one.
                let changed: Vec<(FieldChange, Option<CurrentField>)> = changes
                    .into_iter()
                    .map(|change| {
                        let old = current.remove(change.name.as_str());
                        (change, old)
                    })
                    .filter(|(change, old)| {
                        !old.as_ref().is_some_and(|old| {
                            cipher
                                .open(document_id, change.name.as_str(), &old.stored)
                                // Saving a new value must still work, so that a damaged one can be replaced.
                                .inspect_err(|error| {
                                    tracing::warn!(%document_id, error = format!("{error:#}"), "replacing an unreadable secret value");
                                })
                                .is_ok_and(|value| value == change.value)
                        })
                    })
                    .collect();
                let mut changed = changed
                    .into_iter()
                    .map(|(change, old)| {
                        let sealed = cipher.seal(
                            document_id,
                            change.name.as_str(),
                            &serde_json::to_vec(&change.value)?,
                        )?;
                        Ok((change, old, sealed))
                    })
                    .collect::<anyhow::Result<Vec<_>>>()?;
                // The database checks the total size after each field, so shorter values go first.
                changed.sort_by_key(|(_, old, sealed)| {
                    old.as_ref()
                        .is_none_or(|old| sealed.as_str().len() > old.stored.as_str().len())
                });
                let replaces: Vec<Option<Uuid>> = changed
                    .iter()
                    .map(|(_, old, _)| old.as_ref().map(|old| old.id.into_uuid()))
                    .collect();

                sqlx::query(
                    "UPDATE vault.entries SET archived_at = now()
                     WHERE id IN (SELECT entry_id FROM vault.field_versions WHERE id = ANY($1))",
                )
                .bind(to_raw_uuids(&remove))
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                sqlx::query(
                    "SELECT vault.save_field($1, f.name, f.value, f.replaces)
                     FROM unnest($2::text[], $3::text[], $4::uuid[]) AS f (name, value, replaces)",
                )
                .bind(document_id.as_uuid())
                .bind(
                    changed
                        .iter()
                        .map(|(change, _, _)| change.name.as_str())
                        .collect::<Vec<_>>(),
                )
                .bind(
                    changed
                        .iter()
                        .map(|(_, _, sealed)| sealed.as_str())
                        .collect::<Vec<_>>(),
                )
                .bind(&replaces)
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                let outcome = if changed.is_empty() && remove.is_empty() {
                    SecretUpsertOutcome::Unchanged
                } else if before == 0 {
                    SecretUpsertOutcome::Created
                } else {
                    SecretUpsertOutcome::Updated
                };
                Ok((outcome, replaces.contains(&None)))
            })
        })
        .await?;
    // Search by meaning uses the names of fields, so only a new name matters.
    if added {
        pools.wake_embeddings();
    }
    Ok(outcome)
}

/// Other saves, shares and requests of assistants wait for this lock.
async fn lock_document_for_fields(
    tx: &mut Transaction<'_, Postgres>,
    document_id: DocumentUuid,
) -> Result<(), AppError> {
    let active: Option<bool> = sqlx::query_scalar(
        "SELECT archived_at IS NULL FROM context.documents WHERE id = $1 FOR NO KEY UPDATE",
    )
    .bind(document_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from_sqlx)?;
    match active {
        Some(true) => Ok(()),
        Some(false) => Err(AppError::tool(
            ErrorCode::DocumentArchived,
            "Cannot modify secrets on an archived document.",
        )),
        None => {
            let access: i16 = sqlx::query_scalar("SELECT context.my_document_access($1)")
                .bind(document_id.as_uuid())
                .fetch_one(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
            Err(if access > 0 {
                AppError::tool(
                    ErrorCode::WriteAccessDenied,
                    "You only have read access to this document and cannot modify its vault secret.",
                )
            } else {
                AppError::tool(ErrorCode::NotFound, "Document not found.")
            })
        }
    }
}

/// Refuse to start with another key than the one that encrypted the secret fields.
pub async fn check_encryption(pool: &PgPool, cipher: Option<&SecretCipher>) -> anyhow::Result<()> {
    let used: Vec<String> = sqlx::query_scalar("SELECT mcp.secret_key_ids()")
        .fetch_all(pool)
        .await
        .context("failed to read which key encrypts the secrets")?;
    let Some(cipher) = cipher else {
        if !used.is_empty() {
            tracing::warn!(
                "the database has secret fields, but nobody can read or change them without MYCTX_SECRETS_KEY_FILE or MYCTX_SECRETS_KEY"
            );
        }
        return Ok(());
    };
    if let Some(other) = used.iter().find(|id| *id != cipher.key_id()) {
        anyhow::bail!(
            "the database has secret values encrypted with key {other}, but MYCTX_SECRETS_KEY is key {}. Use the key from before",
            cipher.key_id()
        );
    }
    Ok(())
}

/// Only an owner may make an existing attachment available to ordinary file clients.
pub async fn protect_file(
    pools: &DbPools,
    ctx: &TxContext,
    id: FileUuid,
    secret: bool,
) -> Result<(), AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                // Uploads lock the document first too, so the two never wait for each other. A stronger
                // lock would also stop a removal of the file that queues the document for indexing.
                sqlx::query(
                    "SELECT FROM context.documents WHERE id = (
                       SELECT e.document_id FROM vault.file_versions v JOIN vault.entries e ON e.id = v.entry_id
                       WHERE v.id = $1) FOR NO KEY UPDATE",
                )
                .bind(id.as_uuid())
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                let changed = sqlx::query(
                    "UPDATE vault.entries e SET is_secret = $2
                     -- The lock waits for a new version that is being saved.
                     FROM (SELECT v.entry_id, v.checksum FROM vault.file_versions v
                           WHERE v.id = $1 AND v.replaced_at IS NULL FOR SHARE) f
                     WHERE f.entry_id = e.id
                       AND e.archived_at IS NULL AND e.is_secret <> $2
                       AND context.has_scope('console:full') AND context.my_document_access(e.document_id) >= 3
                       AND EXISTS (SELECT FROM context.documents i WHERE i.id = e.document_id
                                   AND i.archived_at IS NULL)
                       AND f.checksum IS NOT NULL",
                )
                .bind(id.as_uuid())
                .bind(secret)
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if changed.rows_affected() != 1 {
                    return Err(AppError::Conflict(
                        "File changed or unavailable. Only document owners can change protection.".into(),
                    ));
                }
                Ok(())
            })
        })
        .await?;
    if !secret {
        pools.wake_file_indexing();
    }
    Ok(())
}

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    fn secret_approval_entry_decodes_nullable_fields_and_omits_absent_reported_name()
    -> anyhow::Result<()> {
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

        let encoded = serde_json::to_value(&entry)?;
        assert!(encoded.get("reported_name").is_none());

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
