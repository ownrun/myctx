mod cipher;

use std::fmt;
use std::time::Duration;

use anyhow::Context as _;
pub use cipher::SecretCipher;
use jiff::Timestamp;
use myctx_core::audit::AUDIT_ACTOR_UI;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::{AppError, ErrorCode};
pub use myctx_core::types::ApprovalDecision as SecretApprovalDecision;
use myctx_core::{RowEntityUuid, RowTimestamp, RowValidated, to_raw_uuids};
use myctx_types::{
    AgentId, AgentName, ApprovalUuid, AuthScope, ConnectionId, DocumentUuid, FileUuid,
    SecretFieldId, SecretFieldKey, SecretRequestUuid, SpaceName, StoredOidcIssuer,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sqlx::types::Json;
use sqlx::{PgConnection, PgPool, Row};

use crate::{has_scope, lock_active_document_for_share, vault_secret_privileges};

pub const MAX_SECRET_KEYS: usize = 64;
pub const MAX_SECRET_DATA_BYTES: usize = 65_536;

/// Audited secret reveal result (custom `Debug` redacts `data`).
pub struct RevealedSecret {
    pub document_id: DocumentUuid,
    pub space: SpaceName,
    /// Parent document title when caller also holds `context:read`; `None` for vault-only tokens.
    pub title: Option<String>,
    pub ends_on: Option<Timestamp>,
    pub version: i32,
    pub latest_version: i32,
    pub versions_available: Vec<i32>,
    pub is_historical: bool,
    pub data: Value,
    pub updated_at: Timestamp,
    pub updated_by: String,
    pub actor_app: Option<String>,
    pub change_reason: Option<String>,
    pub changed_fields: Option<Vec<String>>,
}

impl fmt::Debug for RevealedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealedSecret")
            .field("document_id", &self.document_id)
            .field("space", &self.space)
            .field("version", &self.version)
            .field("latest_version", &self.latest_version)
            .field("is_historical", &self.is_historical)
            .field("updated_by", &self.updated_by)
            .field("updated_at", &self.updated_at)
            .field("data", &"[REDACTED]")
            .finish()
    }
}

/// Metadata-only entry for a secret version (never includes `data` or `changed_fields`).
#[derive(Debug, Clone)]
pub struct SecretVersionMeta {
    pub version: i32,
    pub changed_by: String,
    pub changed_at: Timestamp,
}

/// Metadata-only secret version list for a document.
#[derive(Debug, Clone)]
pub struct SecretVersionsList {
    pub document_id: DocumentUuid,
    pub latest_version: Option<i32>,
    pub versions: Vec<SecretVersionMeta>,
}

/// Parameters for `upsert_secret`.
pub struct UpsertSecretParams {
    pub document_id: DocumentUuid,
    pub secret_value: Value,
    pub merge: bool,
    pub expected_version: Option<i32>,
}

impl fmt::Debug for UpsertSecretParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpsertSecretParams")
            .field("document_id", &self.document_id)
            .field("merge", &self.merge)
            .field("expected_version", &self.expected_version)
            .field("secret_value", &"[REDACTED]")
            .finish()
    }
}

/// Outcome of a `vault.secrets` upsert operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretUpsertOutcome {
    Created,
    Updated,
    Unchanged,
}

impl SecretUpsertOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Updated => "updated",
            Self::Unchanged => "unchanged",
        }
    }
}

/// Metadata-only outcome of `upsert_secret` (never returns secret values).
#[derive(Debug, Clone)]
pub struct UpsertSecretResult {
    pub document_id: DocumentUuid,
    pub version: i32,
    pub outcome: SecretUpsertOutcome,
    pub changed: bool,
    pub keys: Vec<String>,
    pub merge: bool,
    pub updated_at: Timestamp,
    pub updated_by: String,
}

/// Audited secret read across `vault.secrets` / `vault.secret_versions`.
/// Atomically invokes `vault.log_secret_read` (key names ONLY) inside the same transaction.
pub async fn reveal_secret(
    pools: &DbPools,
    cipher: SecretCipher,
    ctx: &TxContext,
    document_id: DocumentUuid,
    requested_version: Option<i32>,
    include_versions_available: bool,
) -> Result<RevealedSecret, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let privs = vault_secret_privileges(tx).await?;
                if !privs.can_select_secrets
                    || (requested_version.is_some() && !privs.can_select_versions)
                {
                    return Err(AppError::tool(
                        ErrorCode::VaultAccessDenied,
                        "Your account lacks `vault.secrets` read privilege or scope.",
                    ));
                }

                let has_context_read = has_scope(tx, AuthScope::ContextRead).await?;

                struct LoadedSecretRow {
                    document_id: DocumentUuid,
                    space: SpaceName,
                    title: Option<String>,
                    ends_on: Option<Timestamp>,
                    latest_version: i32,
                    data: Option<Value>,
                    updated_at: Option<Timestamp>,
                    updated_by: Option<String>,
                }

                let sql = if requested_version.is_some() {
                    "SELECT m.id, m.space, s.version
                     FROM vault.secrets s
                     CROSS JOIN LATERAL context.vault_parent_document_meta(s.document_id, false) m
                     WHERE s.document_id = $1::uuid"
                } else {
                    "SELECT m.id, m.space, s.version, s.data, s.updated_at,
                            context.person_name(s.updated_by) AS updated_by
                     FROM vault.secrets s
                     CROSS JOIN LATERAL context.vault_parent_document_meta(s.document_id, false) m
                     WHERE s.document_id = $1::uuid"
                };
                let row = sqlx::query(sql)
                    .bind(document_id.as_uuid())
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                    .ok_or_else(|| {
                        AppError::tool(
                            ErrorCode::NotFound,
                            "Secret not found for this document.",
                        )
                    })?;

                let (title, ends_on) = if has_context_read {
                    let ctx_row = sqlx::query(
                        "SELECT title, ends_on FROM context.documents WHERE id = $1::uuid",
                    )
                    .bind(document_id.as_uuid())
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?;
                    match ctx_row {
                        Some(cr) => (Some(cr.get("title")), cr.opt_timestamp("ends_on")),
                        None => (None, None),
                    }
                } else {
                    (None, None)
                };

                let loaded = LoadedSecretRow {
                    document_id: row.entity_uuid("id")?,
                    space: row.validated("space")?,
                    title,
                    ends_on,
                    latest_version: row.get("version"),
                    data: if requested_version.is_none() {
                        Some(row.try_get("data").map_err(AppError::from_sqlx)?)
                    } else {
                        None
                    },
                    updated_at: if requested_version.is_none() {
                        Some(row.timestamp("updated_at"))
                    } else {
                        None
                    },
                    updated_by: if requested_version.is_none() {
                        Some(row.get("updated_by"))
                    } else {
                        None
                    },
                };

                let document_id = loaded.document_id;
                let title = loaded.title;
                let ends_on = loaded.ends_on;
                let latest_version = loaded.latest_version;
                let versions_available = if include_versions_available && privs.can_select_versions
                {
                    sqlx::query_scalar(
                        "SELECT version FROM vault.secret_versions
                         WHERE document_id = $1::uuid ORDER BY version ASC",
                    )
                    .bind(document_id.as_uuid())
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                } else {
                    Vec::new()
                };

                let mut out = if let Some(req_ver) = requested_version {
                    let ver_row = sqlx::query(
                        "SELECT version, space, data, changed_at,
                                context.person_name(changed_by) AS changed_by, actor_app, change_reason, changed_fields
                         FROM vault.secret_versions WHERE document_id = $1::uuid AND version = $2::integer",
                    )
                    .bind(document_id.as_uuid())
                    .bind(req_ver)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                    .ok_or_else(|| {
                        AppError::tool(ErrorCode::NotFound, "Requested secret version not found.")
                    })?;

                    RevealedSecret {
                        document_id,
                        space: ver_row.validated("space")?,
                        title,
                        ends_on,
                        version: ver_row.get("version"),
                        latest_version,
                        versions_available,
                        is_historical: true,
                        data: ver_row.try_get("data").map_err(AppError::from_sqlx)?,
                        updated_at: ver_row.timestamp("changed_at"),
                        updated_by: ver_row.get("changed_by"),
                        actor_app: ver_row.get("actor_app"),
                        change_reason: ver_row.get("change_reason"),
                        changed_fields: Some(ver_row.get("changed_fields")),
                    }
                } else {
                    RevealedSecret {
                        document_id,
                        space: loaded.space,
                        title,
                        ends_on,
                        version: latest_version,
                        latest_version,
                        versions_available,
                        is_historical: false,
                        data: loaded.data.ok_or_else(|| {
                            AppError::Internal(anyhow::anyhow!(
                                "missing current secret data in reveal_secret"
                            ))
                        })?,
                        updated_at: loaded.updated_at.ok_or_else(|| {
                            AppError::Internal(anyhow::anyhow!(
                                "missing updated_at in reveal_secret"
                            ))
                        })?,
                        updated_by: loaded.updated_by.ok_or_else(|| {
                            AppError::Internal(anyhow::anyhow!(
                                "missing updated_by in reveal_secret"
                            ))
                        })?,
                        actor_app: None,
                        change_reason: None,
                        changed_fields: None,
                    }
                };

                out.data = open_fields(&cipher, document_id, out.data)?;

                // Fail-closed atomic read audit inside the exact same transaction (key names ONLY!).
                let mut audit_keys: Vec<String> = out
                    .data
                    .as_object()
                    .map(|m| m.keys().cloned().collect())
                    .unwrap_or_default();
                audit_keys.sort();

                sqlx::query(
                    "SELECT vault.log_secret_read($1::uuid, $2::integer, $3::text, $4::text[])",
                )
                .bind(out.document_id.as_uuid())
                .bind(out.version)
                .bind(out.space.as_str())
                .bind(&audit_keys)
                .execute(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                Ok(out)
            })
        })
        .await
}

/// Metadata-only listing of secret version history (never selects `data` or `changed_fields`).
pub async fn list_secret_versions(
    pools: &DbPools,
    ctx: &TxContext,
    document_id: DocumentUuid,
    limit: i64,
) -> Result<SecretVersionsList, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let privs = vault_secret_privileges(tx).await?;
                if !privs.can_select_versions || !privs.can_select_secrets {
                    return Err(AppError::tool(
                        ErrorCode::VaultAccessDenied,
                        "Your account lacks vault secret read privilege.",
                    ));
                }

                let exists: Option<i32> = sqlx::query_scalar(
                    "SELECT 1 FROM context.vault_parent_document_meta($1::uuid, false)",
                )
                .bind(document_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if exists.is_none() {
                    return Err(AppError::tool(ErrorCode::NotFound, "Document not found."));
                }

                let latest_version: Option<i32> = sqlx::query_scalar(
                    "SELECT version FROM vault.secrets WHERE document_id = $1::uuid",
                )
                .bind(document_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let versions = sqlx::query(
                    "SELECT version, context.person_name(changed_by) AS changed_by, changed_at
                     FROM vault.secret_versions
                     WHERE document_id = $1::uuid ORDER BY version DESC LIMIT $2",
                )
                .bind(document_id.as_uuid())
                .bind(limit)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .into_iter()
                .map(|r| SecretVersionMeta {
                    version: r.get("version"),
                    changed_by: r.get("changed_by"),
                    changed_at: r.timestamp("changed_at"),
                })
                .collect();

                Ok(SecretVersionsList {
                    document_id,
                    latest_version,
                    versions,
                })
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

/// Create or update a document's vault secret with write-access check, `FOR SHARE` parent lock,
/// optional optimistic version check (supporting `expected_version == Some(0)` for create-only),
/// and metadata-only return value.
pub async fn upsert_secret(
    pools: &DbPools,
    cipher: SecretCipher,
    ctx: &TxContext,
    params: UpsertSecretParams,
) -> Result<UpsertSecretResult, AppError> {
    let (out, added_key) = pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                let privs = vault_secret_privileges(tx).await?;
                if !privs.can_write_secrets {
                    return Err(AppError::tool(
                        ErrorCode::VaultAccessDenied,
                        "Your account lacks required `vault.secrets` write privileges or scope.",
                    ));
                }

                let has_context_write = has_scope(tx, AuthScope::ContextWrite).await?;

                // Verify parent document write access and active status.
                let document_row = sqlx::query(
                    "SELECT archived_at IS NOT NULL AS is_archived
                     FROM context.vault_parent_document_meta($1::uuid, true)",
                )
                .bind(params.document_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                match document_row {
                    None => {
                        let readable = sqlx::query(
                            "SELECT 1 FROM context.vault_parent_document_meta($1::uuid, false)",
                        )
                        .bind(params.document_id.as_uuid())
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                        if readable.is_some() {
                            return Err(AppError::tool(
                                ErrorCode::WriteAccessDenied,
                                "You only have read access to this document and cannot modify its vault secret.",
                            ));
                        }
                        return Err(AppError::tool(ErrorCode::NotFound, "Document not found."));
                    }
                    Some(row) => {
                        if row.get::<bool, _>("is_archived") {
                            return Err(AppError::tool(
                                ErrorCode::DocumentArchived,
                                "Cannot modify secrets on an archived document.",
                            ));
                        }
                    }
                }

                // When `context:write` is also held, lock parent document FOR SHARE against concurrent
                // archive or space move (PostgreSQL evaluates FOR UPDATE RLS policies on FOR SHARE).
                if has_context_write {
                    lock_active_document_for_share(
                        tx,
                        params.document_id,
                        "Cannot modify secrets on an archived document.",
                    )
                    .await?;
                }

                let (existing_version, existing): (Option<i32>, Option<Value>) = sqlx::query_as(
                    "SELECT version, data FROM vault.secrets WHERE document_id = $1::uuid FOR UPDATE",
                )
                .bind(params.document_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .unzip();

                if let Some(expected) = params.expected_version {
                    let current = existing_version.unwrap_or(0);
                    if current != expected {
                        let msg = if existing_version.is_none() {
                            format!(
                                "Secret version conflict: expected version {expected}, but no secret exists yet (current version is 0)."
                            )
                        } else {
                            format!(
                                "Secret version conflict: expected version {expected}, current version is {current}."
                            )
                        };
                        return Err(AppError::tool_with_details(
                            ErrorCode::VersionConflict,
                            msg,
                            json!({
                                "expected_version": expected,
                                "current_version": current,
                            }),
                        ));
                    }
                }

                let sealed = seal_fields(
                    &cipher,
                    params.document_id,
                    params.secret_value,
                    existing.as_ref(),
                )?;

                macro_rules! secret_upsert_sql {
                    ($conflict:literal) => {
                        concat!(
                            "INSERT INTO vault.secrets (document_id, data) VALUES ($1::uuid, $2::jsonb)",
                            $conflict,
                            " RETURNING version, updated_at,
                               context.person_name(updated_by) AS updated_by,
                               ARRAY(SELECT k FROM jsonb_object_keys(data) AS k ORDER BY k) AS keys,
                               EXISTS (SELECT FROM jsonb_object_keys(data) AS k
                                       WHERE NOT (coalesce(old.data, '{}'::jsonb) ? k)) AS added_key"
                        )
                    };
                }

                let row = if params.expected_version == Some(0) {
                    sqlx::query(secret_upsert_sql!(""))
                        .bind(params.document_id.as_uuid())
                        .bind(sealed)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(|e| {
                            if let sqlx::Error::Database(ref db_err) = e
                                && db_err.code().as_deref() == Some("23505")
                            {
                                return AppError::tool(
                                    ErrorCode::VersionConflict,
                                    "Secret was modified concurrently; refresh and try again.",
                                );
                            }
                            AppError::from_sqlx(e)
                        })?
                } else {
                    sqlx::query(secret_upsert_sql!(
                        " ON CONFLICT (document_id) DO UPDATE SET data = CASE WHEN $3 THEN vault.secrets.data || EXCLUDED.data ELSE EXCLUDED.data END"
                    ))
                    .bind(params.document_id.as_uuid())
                    .bind(sealed)
                    .bind(params.merge)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                };

                let new_version: i32 = row.get("version");
                let (outcome, changed) = match existing_version {
                    None => (SecretUpsertOutcome::Created, true),
                    Some(prev) if new_version > prev => (SecretUpsertOutcome::Updated, true),
                    Some(_) => (SecretUpsertOutcome::Unchanged, false),
                };

                Ok((UpsertSecretResult {
                    document_id: params.document_id,
                    version: new_version,
                    outcome,
                    changed,
                    keys: row.get("keys"),
                    merge: params.merge,
                    updated_at: row.timestamp("updated_at"),
                    updated_by: row.get("updated_by"),
                }, row.get::<bool, _>("added_key")))
            })
        })
        .await?;
    if added_key {
        pools.wake_embeddings();
    }
    Ok(out)
}

fn open_fields(
    cipher: &SecretCipher,
    document: DocumentUuid,
    stored: Value,
) -> Result<Value, AppError> {
    let Value::Object(fields) = stored else {
        return Err(AppError::Internal(anyhow::anyhow!(
            "stored secret data is not an object"
        )));
    };
    Ok(Value::Object(
        fields
            .into_iter()
            .map(|(key, value)| {
                let value = cipher.open(document, &key, &value)?;
                Ok((key, value))
            })
            .collect::<anyhow::Result<Map<_, _>>>()?,
    ))
}

/// Encrypt the fields to save. An unchanged field keeps its stored text, because PostgreSQL ends
/// the approvals of each field whose text changes.
fn seal_fields(
    cipher: &SecretCipher,
    document: DocumentUuid,
    fields: Value,
    existing: Option<&Value>,
) -> Result<Value, AppError> {
    let Value::Object(fields) = fields else {
        return Err(AppError::Internal(anyhow::anyhow!(
            "secret data to save is not an object"
        )));
    };
    Ok(Value::Object(
        fields
            .into_iter()
            .map(|(key, value)| {
                let unchanged = existing.and_then(|stored| stored.get(&key)).filter(|stored| {
                    cipher
                        .open(document, &key, stored)
                        // Saving a new value must still work, so that a damaged one can be replaced.
                        .inspect_err(|error| {
                            tracing::warn!(%document, error = format!("{error:#}"), "replacing an unreadable secret value");
                        })
                        .is_ok_and(|current| current == value)
                });
                let stored = match unchanged {
                    Some(stored) => stored.clone(),
                    None => cipher
                        .seal(document, &key, &serde_json::to_vec(&value)?)?
                        .into(),
                };
                Ok((key, stored))
            })
            .collect::<anyhow::Result<Map<_, _>>>()?,
    ))
}

/// Refuse to start with another key, or while a value is not encrypted.
pub async fn check_encryption(pool: &PgPool, cipher: Option<&SecretCipher>) -> anyhow::Result<()> {
    let used = key_ids(pool).await?;
    if used.contains(&None) {
        anyhow::bail!(
            "the database has secret values that are not encrypted. Run `myctx db encrypt-secrets` as the database owner"
        );
    }
    if cipher.is_none() && !used.is_empty() {
        tracing::warn!(
            "the database has secret fields, but nobody can read or change them without MYCTX_SECRETS_KEY_FILE or MYCTX_SECRETS_KEY"
        );
    }
    check_key_ids(&used, cipher)
}

async fn key_ids(pool: &PgPool) -> anyhow::Result<Vec<Option<String>>> {
    sqlx::query_scalar("SELECT mcp.secret_key_ids()")
        .fetch_all(pool)
        .await
        .context("failed to read which key encrypts the secrets")
}

fn check_key_ids(used: &[Option<String>], cipher: Option<&SecretCipher>) -> anyhow::Result<()> {
    if let Some(cipher) = cipher
        && let Some(other) = used.iter().flatten().find(|id| *id != cipher.key_id())
    {
        anyhow::bail!(
            "the database has secret values encrypted with key {other}, but MYCTX_SECRETS_KEY is key {}. Use the key from before",
            cipher.key_id()
        );
    }
    Ok(())
}

/// `VACUUM FULL` keeps replaced rows while a transaction from before the change is open in any database.
// shortcut: a long read-only transaction in this database or a replication slot is not noticed,
// check for them if the command must work on a server that is in use.
async fn wait_for_older_transactions(pool: &PgPool) -> anyhow::Result<()> {
    let current: String = sqlx::query_scalar("SELECT pg_current_xact_id()::text")
        .fetch_one(pool)
        .await?;
    let finished = async {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT pg_snapshot_xmin(pg_current_snapshot()) > $1::xid8",
        )
        .bind(&current)
        .fetch_one(pool)
        .await?
        {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        anyhow::Ok(())
    };
    tokio::time::timeout(Duration::from_secs(60), finished)
        .await
        .context("the values are encrypted, but another transaction is still open on this PostgreSQL server, so the old rows cannot be removed. Wait for it to finish, for example a backup, and run this again")?
}

/// Encrypt values saved by versions without encryption, including the history. Run as the database
/// owner while the server is stopped. Returns how many values it encrypted.
pub async fn encrypt_existing(pool: &PgPool, cipher: &SecretCipher) -> anyhow::Result<usize> {
    check_key_ids(&key_ids(pool).await?, Some(cipher))?;
    // Versions, approvals and the audit log stay as they are, because no value changes.
    let mut tx = pool.begin().await?;
    sqlx::raw_sql(
        "LOCK TABLE vault.secrets, vault.secret_versions IN ACCESS EXCLUSIVE MODE;
         ALTER TABLE vault.secrets DISABLE TRIGGER USER",
    )
    .execute(&mut *tx)
    .await?;
    let secrets = encrypt_table(&mut tx, cipher, "vault.secrets").await?;
    let versions = encrypt_table(&mut tx, cipher, "vault.secret_versions").await?;
    sqlx::raw_sql(
        "ALTER TABLE vault.secrets ENABLE TRIGGER USER;
         ALTER TABLE vault.secrets VALIDATE CONSTRAINT secrets_encrypted;
         ALTER TABLE vault.secret_versions VALIDATE CONSTRAINT secret_versions_encrypted",
    )
    .execute(&mut *tx)
    .await
    .context("a secret value is still not encrypted")?;
    tx.commit().await?;
    // The old rows stay in the table files until they are rewritten.
    wait_for_older_transactions(pool).await?;
    sqlx::query("VACUUM (FULL, ANALYZE) vault.secrets, vault.secret_versions")
        .execute(pool)
        .await
        .context("the values are encrypted, but removing the old rows failed. Run this again")?;
    // Statistics keep samples of the old values. Without the right to clean them, PostgreSQL only warns.
    let owner: bool = sqlx::query_scalar(
        "SELECT pg_has_role(datdba, 'USAGE') FROM pg_database WHERE datname = current_database()",
    )
    .fetch_one(pool)
    .await?;
    anyhow::ensure!(
        owner,
        "the values are encrypted, but `context` does not own this database and cannot remove samples of the old ones. Run `VACUUM FULL pg_statistic` as the PostgreSQL administrator, then start the server"
    );
    wait_for_older_transactions(pool).await?;
    sqlx::query("VACUUM FULL pg_statistic")
        .execute(pool)
        .await
        .context(
            "the values are encrypted, but removing samples of the old ones failed. Run this again",
        )?;
    Ok(secrets + versions)
}

async fn encrypt_table(
    tx: &mut PgConnection,
    cipher: &SecretCipher,
    table: &'static str,
) -> anyhow::Result<usize> {
    struct PlainField {
        document_id: DocumentUuid,
        version: i32,
        key: String,
        json: String,
    }

    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT t.document_id, t.version, f.key, f.value::text AS value_json
         FROM {table} t CROSS JOIN LATERAL jsonb_each(t.data) f
         WHERE (f.value #>> '{{}}') !~ '^v1:[0-9a-f]{{16}}:[A-Za-z0-9_-]+$'
            OR jsonb_typeof(f.value) <> 'string'"
    )))
    .fetch_all(&mut *tx)
    .await?;
    let plain: Vec<PlainField> = rows
        .into_iter()
        .map(|row| -> anyhow::Result<PlainField> {
            Ok(PlainField {
                document_id: row.entity_uuid("document_id")?,
                version: row.try_get("version")?,
                key: row.try_get("key")?,
                json: row.try_get("value_json")?,
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let sealed = plain
        .iter()
        .map(|field| cipher.seal(field.document_id, &field.key, field.json.as_bytes()))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let doc_ids: Vec<DocumentUuid> = plain.iter().map(|field| field.document_id).collect();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE {table} t SET data = t.data || n.data
         FROM (SELECT document_id, version, jsonb_object_agg(key, value) AS data
               FROM unnest($1::uuid[], $2::integer[], $3::text[], $4::text[])
                 AS f(document_id, version, key, value)
               GROUP BY document_id, version) n
         WHERE t.document_id = n.document_id AND t.version = n.version"
    )))
    .bind(to_raw_uuids(&doc_ids))
    .bind(plain.iter().map(|field| field.version).collect::<Vec<_>>())
    .bind(
        plain
            .iter()
            .map(|field| field.key.as_str())
            .collect::<Vec<_>>(),
    )
    .bind(&sealed)
    .execute(&mut *tx)
    .await?;
    Ok(sealed.len())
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
                let changed = sqlx::query(
                    "UPDATE vault.files f SET is_secret = $2
                     WHERE f.id = $1 AND f.archived_at IS NULL AND f.is_secret <> $2
                       AND context.has_scope('console:full') AND context.my_document_access(f.document_id) >= 3
                       AND EXISTS (SELECT FROM context.documents i WHERE i.id = f.document_id
                                   AND i.archived_at IS NULL FOR UPDATE)
                       AND f.checksum <> ''",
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
                        let value = cipher
                            .context("no key for secret fields")?
                            .open(document, &key, &value)?;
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
                'key', coalesce(a.key_name,f.filename,'Unavailable file'), 'file_id',a.file_id, 'issuer', n.issuer, 'client_id', n.client_id,
                'connection_id', encode(sha256(convert_to(a.binding,'UTF8')),'hex'),
                'agent_id', a.agent_id,
                'access_agent_id', vault.secret_agent_id(n.user_id, jsonb_build_object(
                  'issuer',n.issuer,'subject',n.subject,'client_id',n.client_id)),
                'default_name', n.default_name, 'custom_name', n.custom_name,
                'field_id', CASE WHEN a.file_id IS NOT NULL THEN encode(sha256(uuid_send(a.file_id)),'hex') ELSE encode(sha256(convert_to(jsonb_build_array(a.user_id, a.document_id,
                    a.key_name)::text,'UTF8')),'hex') END,
                'can_remember', n.client_id <> 'external-as',
                'decision', a.decision, 'requested_at', a.requested_at,
                'granted_at', a.granted_at,
                'expires_at', CASE WHEN a.decision <> 'always' THEN a.request_until END,
                'available', (f.id IS NOT NULL OR coalesce(s.data ? a.key_name, false)) AND i.archived_at IS NULL,
                'earlier_title', CASE WHEN a.decision = 'pending' THEN nullif(past.title,i.title) END)
                || CASE WHEN a.reported_name IS NULL THEN '{}'::jsonb
                        ELSE jsonb_build_object('reported_name', a.reported_name) END,
                s.data -> a.key_name
             FROM vault.secret_approvals a
             JOIN vault.agents n ON n.user_id = a.user_id
               AND n.agent_id = a.agent_id
             LEFT JOIN context.documents i ON i.id = a.document_id
             LEFT JOIN vault.secrets s ON s.document_id = i.id AND coalesce((s.key_versions ->> a.key_name)::integer,s.version) = a.secret_version
             LEFT JOIN vault.files f ON f.document_id=i.id AND f.id=a.file_id AND f.is_secret AND f.archived_at IS NULL
             -- The first change after the secret was saved, or after this person got access, still has
             -- the title from before it. Later renames cannot hide it. The start time is a
             -- subquery so that the index skips older entries, which an agent could pile up.
             LEFT JOIN LATERAL (
               SELECT coalesce(l.old_data ->> 'title', l.new_data ->> 'title') AS title
               FROM context.audit_log l
               WHERE a.decision = 'pending' AND l.document_id = i.id AND l.table_name = 'context.documents'
                 AND l.action = 'UPDATE' AND l.changed_at > (SELECT greatest(context.my_document_added_at(i.id), f.created_at,
                   (SELECT v.changed_at FROM vault.secret_versions v
                    WHERE v.document_id = i.id AND v.version = a.secret_version)))
                 AND coalesce(l.old_data ->> 'title', l.new_data ->> 'title') IS NOT NULL
               ORDER BY l.changed_at, l.id LIMIT 1) past ON true
             WHERE (a.decision = 'always' OR a.request_until > now())
               AND ($1::uuid IS NULL OR (a.document_id = $1 AND a.decision <> 'pending'))
               AND (a.decision = 'pending' OR f.id IS NOT NULL OR s.version IS NOT NULL OR i.id IS NULL)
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
                let rows: Vec<(Json<SecretApprovalEntry>, Option<Value>)> = sqlx::query_as(APPROVALS)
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
                            cipher
                                .open(entry.document_id, &entry.key, &stored)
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
                     LEFT JOIN vault.secrets s ON s.document_id = i.id AND coalesce((s.key_versions ->> a.key_name)::integer,s.version) = a.secret_version
                     JOIN vault.secret_approvals anchor ON anchor.id = $1
                     WHERE CASE $2::text
                       WHEN 'agent' THEN a.user_id = anchor.user_id
                         AND a.agent_id = anchor.agent_id
                       WHEN 'connection' THEN a.agent_id = anchor.agent_id AND a.binding = anchor.binding
                       WHEN 'field' THEN (a.document_id, a.key_name, a.file_id) IS NOT DISTINCT FROM (anchor.document_id, anchor.key_name, anchor.file_id)
                       END
                       AND a.decision IN ('once','always') AND (a.decision = 'always' OR a.request_until > now())
                       AND (a.file_id IS NOT NULL OR s.version IS NOT NULL OR i.id IS NULL)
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
    fn secret_upsert_outcome_strings_and_serde() -> anyhow::Result<()> {
        assert_eq!(SecretUpsertOutcome::Created.as_str(), "created");
        assert_eq!(SecretUpsertOutcome::Updated.as_str(), "updated");
        assert_eq!(SecretUpsertOutcome::Unchanged.as_str(), "unchanged");
        assert_eq!(
            serde_json::to_value(SecretUpsertOutcome::Created)?,
            serde_json::json!("created")
        );
        assert_eq!(
            serde_json::from_value::<SecretUpsertOutcome>(serde_json::json!("unchanged"))?,
            SecretUpsertOutcome::Unchanged
        );
        Ok(())
    }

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
