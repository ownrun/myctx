mod cipher;

use std::collections::HashMap;
use std::fmt;

use anyhow::Context as _;
pub use cipher::SecretCipher;
use jiff::Timestamp;
use myctx_core::db::{DbPools, TxContext};
use myctx_core::error::{AppError, ErrorCode};
use myctx_core::{RowEntityUuid, RowTimestamp, RowValidated, to_raw_uuids};
use myctx_types::{
    AUDIT_ACTOR_UI, DocumentUuid, EncryptedValue, FieldVersionUuid, FileUuid, SecretFieldKey,
    SecretUpsertOutcome,
};
use serde_json::Value;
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
