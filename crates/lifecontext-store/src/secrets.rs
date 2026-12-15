use std::fmt;

use chrono::{DateTime, Utc};
use lifecontext_core::db::{DbPools, TxContext};
use lifecontext_core::error::{AppError, McpErrorCode};
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use crate::{has_scope, lock_active_item_for_share, require_vault_usage, vault_secret_privileges};

/// Lookup key for revealing a vault secret.
#[derive(Debug, Clone)]
pub enum SecretLookup {
    ById(Uuid),
    ByExternalKey { space: String, external_key: String },
}

/// Audited secret reveal result (custom `Debug` redacts `data`).
pub struct RevealedSecret {
    pub item_id: Uuid,
    pub space: String,
    /// Parent item title when caller also holds `context:read`; `None` for vault-only tokens.
    pub title: Option<String>,
    pub ends_on: Option<DateTime<Utc>>,
    pub version: i32,
    pub latest_version: i32,
    pub versions_available: Vec<i32>,
    pub is_historical: bool,
    pub data: Value,
    pub updated_at: DateTime<Utc>,
    pub updated_by: String,
    pub actor_app: Option<String>,
    pub change_reason: Option<String>,
    pub changed_fields: Option<Vec<String>>,
}

impl fmt::Debug for RevealedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealedSecret")
            .field("item_id", &self.item_id)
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
    pub changed_at: DateTime<Utc>,
}

/// Metadata-only secret version list for an item.
#[derive(Debug, Clone)]
pub struct SecretVersionsList {
    pub item_id: Uuid,
    pub latest_version: Option<i32>,
    pub versions: Vec<SecretVersionMeta>,
}

/// Parameters for `upsert_secret`.
pub struct UpsertSecretParams {
    pub item_id: Uuid,
    pub secret_value: Value,
    pub merge: bool,
    pub expected_version: Option<i32>,
}

impl fmt::Debug for UpsertSecretParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpsertSecretParams")
            .field("item_id", &self.item_id)
            .field("merge", &self.merge)
            .field("expected_version", &self.expected_version)
            .field("secret_value", &"[REDACTED]")
            .finish()
    }
}

/// Metadata-only outcome of `upsert_secret` (never returns secret values).
#[derive(Debug, Clone)]
pub struct UpsertSecretResult {
    pub item_id: Uuid,
    pub version: i32,
    pub outcome: &'static str,
    pub changed: bool,
    pub keys: Vec<String>,
    pub merge: bool,
    pub updated_at: DateTime<Utc>,
    pub updated_by: String,
}

/// Audited secret read across `vault.secrets` / `vault.secret_versions`.
/// Atomically invokes `vault.log_secret_read` (key names ONLY) inside the same transaction.
pub async fn reveal_secret(
    pools: &DbPools,
    ctx: &TxContext,
    lookup: SecretLookup,
    requested_version: Option<i32>,
    include_versions_available: bool,
) -> Result<RevealedSecret, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                require_vault_usage(tx, "Your account does not have vault access.").await?;

                let privs = vault_secret_privileges(tx).await?;
                if !privs.can_select_secrets
                    || (requested_version.is_some() && !privs.can_select_versions)
                {
                    return Err(AppError::tool(
                        McpErrorCode::VaultAccessDenied,
                        "Your account lacks `vault.secrets` read privilege or scope.",
                    ));
                }

                let has_context_read = has_scope(tx, "context:read").await?;

                struct LoadedSecretRow {
                    item_id: Uuid,
                    space: String,
                    title: Option<String>,
                    ends_on: Option<DateTime<Utc>>,
                    latest_version: i32,
                    data: Option<Value>,
                    updated_at: Option<DateTime<Utc>>,
                    updated_by: Option<String>,
                }

                // `ById` uses `context.vault_parent_item_meta(id, false)` so `vault:read`-only
                // tokens work without holding `context:read`.
                let loaded = match lookup {
                    SecretLookup::ById(id) => {
                        let sql = if requested_version.is_some() {
                            "SELECT m.id, m.space, s.version
                             FROM vault.secrets s
                             CROSS JOIN LATERAL context.vault_parent_item_meta(s.item_id, false) m
                             WHERE s.item_id = $1::uuid"
                        } else {
                            "SELECT m.id, m.space, s.version, s.data, s.updated_at, s.updated_by
                             FROM vault.secrets s
                             CROSS JOIN LATERAL context.vault_parent_item_meta(s.item_id, false) m
                             WHERE s.item_id = $1::uuid"
                        };
                        let row = sqlx::query(sql)
                            .bind(id)
                            .fetch_optional(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?
                            .ok_or_else(|| {
                                AppError::tool(
                                    McpErrorCode::NotFound,
                                    "Secret not found for this item.",
                                )
                            })?;

                        let (title, ends_on) = if has_context_read {
                            let ctx_row = sqlx::query(
                                "SELECT title, ends_on FROM context.items WHERE id = $1::uuid",
                            )
                            .bind(id)
                            .fetch_optional(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?;
                            match ctx_row {
                                Some(cr) => (Some(cr.get("title")), cr.get("ends_on")),
                                None => (None, None),
                            }
                        } else {
                            (None, None)
                        };

                        LoadedSecretRow {
                            item_id: row.get("id"),
                            space: row.get("space"),
                            title,
                            ends_on,
                            latest_version: row.get("version"),
                            data: if requested_version.is_none() {
                                Some(row.try_get("data").map_err(AppError::from_sqlx)?)
                            } else {
                                None
                            },
                            updated_at: if requested_version.is_none() {
                                Some(row.get("updated_at"))
                            } else {
                                None
                            },
                            updated_by: if requested_version.is_none() {
                                Some(row.get("updated_by"))
                            } else {
                                None
                            },
                        }
                    }
                    SecretLookup::ByExternalKey {
                        space,
                        external_key,
                    } => {
                        let sql = if requested_version.is_some() {
                            "SELECT i.id, i.space, i.title, i.ends_on, s.version
                             FROM context.items i
                             JOIN vault.secrets s ON s.item_id = i.id
                             WHERE i.space = $1 AND i.external_key = $2 AND i.archived_at IS NULL"
                        } else {
                            "SELECT i.id, i.space, i.title, i.ends_on, s.version, s.data, s.updated_at, s.updated_by
                             FROM context.items i
                             JOIN vault.secrets s ON s.item_id = i.id
                             WHERE i.space = $1 AND i.external_key = $2 AND i.archived_at IS NULL"
                        };
                        let row = sqlx::query(sql)
                            .bind(space)
                            .bind(external_key)
                            .fetch_optional(&mut **tx)
                            .await
                            .map_err(AppError::from_sqlx)?
                            .ok_or_else(|| {
                                AppError::tool(
                                    McpErrorCode::NotFound,
                                    "Secret not found for this item.",
                                )
                            })?;
                        LoadedSecretRow {
                            item_id: row.get("id"),
                            space: row.get("space"),
                            title: Some(row.get("title")),
                            ends_on: row.get("ends_on"),
                            latest_version: row.get("version"),
                            data: if requested_version.is_none() {
                                Some(row.try_get("data").map_err(AppError::from_sqlx)?)
                            } else {
                                None
                            },
                            updated_at: if requested_version.is_none() {
                                Some(row.get("updated_at"))
                            } else {
                                None
                            },
                            updated_by: if requested_version.is_none() {
                                Some(row.get("updated_by"))
                            } else {
                                None
                            },
                        }
                    }
                };

                let item_id = loaded.item_id;
                let title = loaded.title;
                let ends_on = loaded.ends_on;
                let latest_version = loaded.latest_version;
                let versions_available = if include_versions_available && privs.can_select_versions
                {
                    sqlx::query_scalar(
                        "SELECT version FROM vault.secret_versions
                         WHERE item_id = $1::uuid ORDER BY version ASC",
                    )
                    .bind(item_id)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                } else {
                    Vec::new()
                };

                let out = if let Some(req_ver) = requested_version {
                    let ver_row = sqlx::query(
                        "SELECT version, space, data, changed_at, changed_by, actor_app, change_reason, changed_fields
                         FROM vault.secret_versions WHERE item_id = $1::uuid AND version = $2::integer",
                    )
                    .bind(item_id)
                    .bind(req_ver)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                    .ok_or_else(|| {
                        AppError::tool(McpErrorCode::NotFound, "Requested secret version not found.")
                    })?;

                    RevealedSecret {
                        item_id,
                        space: ver_row.get("space"),
                        title,
                        ends_on,
                        version: ver_row.get("version"),
                        latest_version,
                        versions_available,
                        is_historical: true,
                        data: ver_row.try_get("data").map_err(AppError::from_sqlx)?,
                        updated_at: ver_row.get("changed_at"),
                        updated_by: ver_row.get("changed_by"),
                        actor_app: ver_row.get("actor_app"),
                        change_reason: ver_row.get("change_reason"),
                        changed_fields: Some(ver_row.get("changed_fields")),
                    }
                } else {
                    RevealedSecret {
                        item_id,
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
                .bind(out.item_id)
                .bind(out.version)
                .bind(&out.space)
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
    item_id: Uuid,
    limit: i64,
) -> Result<SecretVersionsList, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                require_vault_usage(tx, "Your account does not have vault access.").await?;

                let privs = vault_secret_privileges(tx).await?;
                if !privs.can_select_versions || !privs.can_select_secrets {
                    return Err(AppError::tool(
                        McpErrorCode::VaultAccessDenied,
                        "Your account lacks vault secret read privilege.",
                    ));
                }

                let exists: Option<i32> = sqlx::query_scalar(
                    "SELECT 1 FROM context.vault_parent_item_meta($1::uuid, false)",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;
                if exists.is_none() {
                    return Err(AppError::tool(McpErrorCode::NotFound, "Item not found."));
                }

                let latest_version: Option<i32> = sqlx::query_scalar(
                    "SELECT version FROM vault.secrets WHERE item_id = $1::uuid",
                )
                .bind(item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                let versions = sqlx::query(
                    "SELECT version, changed_by, changed_at
                     FROM vault.secret_versions
                     WHERE item_id = $1::uuid ORDER BY version DESC LIMIT $2",
                )
                .bind(item_id)
                .bind(limit)
                .fetch_all(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?
                .into_iter()
                .map(|r| SecretVersionMeta {
                    version: r.get("version"),
                    changed_by: r.get("changed_by"),
                    changed_at: r.get("changed_at"),
                })
                .collect();

                Ok(SecretVersionsList {
                    item_id,
                    latest_version,
                    versions,
                })
            })
        })
        .await
}

/// Create or update an item's vault secret with write-access check, `FOR SHARE` parent lock,
/// optional optimistic version check (supporting `expected_version == Some(0)` for create-only),
/// and metadata-only return value.
pub async fn upsert_secret(
    pools: &DbPools,
    ctx: &TxContext,
    params: UpsertSecretParams,
) -> Result<UpsertSecretResult, AppError> {
    pools
        .with_user_tx(ctx, move |tx| {
            Box::pin(async move {
                require_vault_usage(tx, "Your account does not have vault access.").await?;

                let privs = vault_secret_privileges(tx).await?;
                if !privs.can_write_secrets {
                    return Err(AppError::tool(
                        McpErrorCode::VaultAccessDenied,
                        "Your account lacks required `vault.secrets` write privileges or scope.",
                    ));
                }

                let has_context_write = has_scope(tx, "context:write").await?;

                // Verify parent item write access & active status via `context.vault_parent_item_meta`
                // so `vault:read` + `vault:write` tokens work without `context:read`.
                let item_row = sqlx::query(
                    "SELECT archived_at IS NOT NULL AS is_archived
                     FROM context.vault_parent_item_meta($1::uuid, true)",
                )
                .bind(params.item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

                match item_row {
                    None => {
                        let readable = sqlx::query(
                            "SELECT 1 FROM context.vault_parent_item_meta($1::uuid, false)",
                        )
                        .bind(params.item_id)
                        .fetch_optional(&mut **tx)
                        .await
                        .map_err(AppError::from_sqlx)?;
                        if readable.is_some() {
                            return Err(AppError::tool(
                                McpErrorCode::WriteAccessDenied,
                                "You only have read access to this item and cannot modify its vault secret.",
                            ));
                        }
                        return Err(AppError::tool(McpErrorCode::NotFound, "Item not found."));
                    }
                    Some(row) => {
                        if row.get::<bool, _>("is_archived") {
                            return Err(AppError::tool(
                                McpErrorCode::ItemArchived,
                                "Cannot modify secrets on an archived item.",
                            ));
                        }
                    }
                }

                // When `context:write` is also held, lock parent item FOR SHARE against concurrent
                // archive or space move (PostgreSQL evaluates FOR UPDATE RLS policies on FOR SHARE).
                if has_context_write {
                    lock_active_item_for_share(
                        tx,
                        params.item_id,
                        "Cannot modify secrets on an archived item.",
                    )
                    .await?;
                }

                let existing_version: Option<i32> = sqlx::query_scalar(
                    "SELECT version FROM vault.secrets WHERE item_id = $1::uuid FOR UPDATE",
                )
                .bind(params.item_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(AppError::from_sqlx)?;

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
                            McpErrorCode::VersionConflict,
                            msg,
                            json!({
                                "expected_version": expected,
                                "current_version": current,
                            }),
                        ));
                    }
                }

                macro_rules! secret_upsert_sql {
                    ($conflict:literal) => {
                        concat!(
                            "INSERT INTO vault.secrets (item_id, data) VALUES ($1::uuid, $2::jsonb)",
                            $conflict,
                            " RETURNING version, updated_at, updated_by,
                               ARRAY(SELECT k FROM jsonb_object_keys(data) AS k ORDER BY k) AS keys"
                        )
                    };
                }

                let row = if params.expected_version == Some(0) {
                    sqlx::query(secret_upsert_sql!(""))
                        .bind(params.item_id)
                        .bind(params.secret_value)
                        .fetch_one(&mut **tx)
                        .await
                        .map_err(|e| {
                            if let sqlx::Error::Database(ref db_err) = e
                                && db_err.code().as_deref() == Some("23505")
                            {
                                return AppError::tool(
                                    McpErrorCode::VersionConflict,
                                    "Secret was modified concurrently; refresh and try again.",
                                );
                            }
                            AppError::from_sqlx(e)
                        })?
                } else {
                    sqlx::query(secret_upsert_sql!(
                        " ON CONFLICT (item_id) DO UPDATE SET data = CASE WHEN $3 THEN vault.secrets.data || EXCLUDED.data ELSE EXCLUDED.data END"
                    ))
                    .bind(params.item_id)
                    .bind(params.secret_value)
                    .bind(params.merge)
                    .fetch_one(&mut **tx)
                    .await
                    .map_err(AppError::from_sqlx)?
                };

                let new_version: i32 = row.get("version");
                let (outcome, changed) = match existing_version {
                    None => ("created", true),
                    Some(prev) if new_version > prev => ("updated", true),
                    Some(_) => ("unchanged", false),
                };

                Ok(UpsertSecretResult {
                    item_id: params.item_id,
                    version: new_version,
                    outcome,
                    changed,
                    keys: row.get("keys"),
                    merge: params.merge,
                    updated_at: row.get("updated_at"),
                    updated_by: row.get("updated_by"),
                })
            })
        })
        .await
}
