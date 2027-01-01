//! What was imported from a connected account.

use std::collections::HashMap;

use jiff::Timestamp;
use myctx_caller::{AuthUser, ServiceError};
use myctx_database::{RowEntityUuid as _, RowTimestamp as _, RowValidated as _, from_sqlx};
use myctx_types::{AuthScope, ConnectedAccountUuid, RecordUuid, SpaceName};
use serde::Serialize;
use sqlx::Row as _;

use crate::Connections;

/// Summary of one recently imported email returned by [`import_stats`].
#[derive(Debug, Clone, Serialize)]
pub struct ConnectedAccountImportedEmailSummary {
    pub id: RecordUuid,
    pub title: String,
    pub space: SpaceName,
    pub updated_at: Timestamp,
    pub link_count: i64,
}

/// Per-connected-account import counts and recent documents returned by [`import_stats`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct ConnectedAccountImportStats {
    pub imported_count: i64,
    pub recent_imported: Vec<ConnectedAccountImportedEmailSummary>,
}

/// Query imported-document counts and up to 5 most recent active imported documents per connected account
/// across all caller-visible spaces, respecting full RLS. `key_prefixes` are how import keys of connected accounts begin.
pub async fn import_stats(
    Connections { pools, .. }: &Connections,
    auth: &AuthUser,
    connected_account_ids: &[ConnectedAccountUuid],
    key_prefixes: &[&str],
) -> Result<HashMap<ConnectedAccountUuid, ConnectedAccountImportStats>, ServiceError> {
    if connected_account_ids.is_empty() || !auth.caller.scopes().has(AuthScope::ContextRead) {
        return Ok(HashMap::new());
    }

    let mut prefix_to_id: HashMap<String, ConnectedAccountUuid> =
        HashMap::with_capacity(connected_account_ids.len());
    let mut patterns: Vec<String> = Vec::new();
    connected_account_ids.iter().for_each(|&id| {
        let src32 = id.as_uuid().simple().to_string();
        if prefix_to_id.insert(src32.clone(), id).is_none() {
            patterns.extend(
                key_prefixes
                    .iter()
                    .map(|prefix| format!("{prefix}:{src32}:%")),
            );
        }
    });

    let (counts, recents) = pools
        .with_read_tx(&auth.caller, move |tx| {
            Box::pin(async move {
                let count_rows = sqlx::query(
                    "SELECT split_part(external_key, ':', 2) AS src32, COUNT(*)::BIGINT AS cnt
                     FROM context.active_documents
                     WHERE external_key LIKE ANY($1)
                     GROUP BY 1",
                )
                .bind(&patterns)
                .fetch_all(&mut **tx)
                .await
                .map_err(from_sqlx)?;

                let mut counts: HashMap<String, i64> = HashMap::with_capacity(count_rows.len());
                count_rows.into_iter().for_each(|row| {
                    let src32: String = row.get("src32");
                    let cnt: i64 = row.get("cnt");
                    counts.insert(src32, cnt);
                });

                let recent_rows = sqlx::query(
                    "WITH ranked AS (
                       SELECT
                         split_part(i.external_key, ':', 2) AS src32,
                         i.id,
                         i.title,
                         i.space,
                         i.updated_at,
                         (
                           SELECT COUNT(*)::BIGINT
                           FROM context.record_links l
                           WHERE (l.from_id = i.id OR l.to_id = i.id) AND l.relation <> 'attachment'
                         ) AS link_count,
                         ROW_NUMBER() OVER (
                           PARTITION BY split_part(i.external_key, ':', 2)
                           ORDER BY i.updated_at DESC
                         ) AS rn
                       FROM context.active_documents i
                       WHERE i.external_key LIKE ANY($1)
                     )
                     SELECT src32, id, title, space, updated_at, link_count
                     FROM ranked
                     WHERE rn <= 5
                     ORDER BY src32, rn",
                )
                .bind(&patterns)
                .fetch_all(&mut **tx)
                .await
                .map_err(from_sqlx)?;

                let mut recents: HashMap<String, Vec<ConnectedAccountImportedEmailSummary>> =
                    HashMap::new();
                recent_rows
                    .into_iter()
                    .try_for_each(|row| -> Result<(), ServiceError> {
                        let src32: String = row.get("src32");
                        recents.entry(src32).or_default().push(
                            ConnectedAccountImportedEmailSummary {
                                id: row.entity_uuid("id")?,
                                title: row.get("title"),
                                space: row.validated("space")?,
                                updated_at: row.timestamp("updated_at"),
                                link_count: row.get("link_count"),
                            },
                        );
                        Ok(())
                    })?;

                Ok((counts, recents))
            })
        })
        .await?;

    let mut out: HashMap<ConnectedAccountUuid, ConnectedAccountImportStats> =
        HashMap::with_capacity(prefix_to_id.len());
    prefix_to_id.into_iter().for_each(|(src32, id)| {
        let imported_count = counts.get(&src32).copied().unwrap_or(0);
        let recent_imported = recents.get(&src32).cloned().unwrap_or_default();
        out.insert(
            id,
            ConnectedAccountImportStats {
                imported_count,
                recent_imported,
            },
        );
    });
    Ok(out)
}
