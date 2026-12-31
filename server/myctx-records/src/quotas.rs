//! What a person may still add: an upload is refused before its bytes arrive, and embeddings before they are made.
use std::collections::HashMap;

use myctx_caller::{Caller, ErrorCode, ServiceError};
use myctx_db::db::DbPools;
use myctx_db::from_sqlx;
use myctx_types::{QuotaResource, RecordTitle, RecordUuid};
use serde::Deserialize;

use crate::Records;
use crate::files::place::UploadPlace;

/// What `myctx.quotas` limits. PostgreSQL reads the same text and enforces it. This only saves it a question.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Quotas {
    server: Limits,
    per_user: Limits,
    users: HashMap<String, Limits>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Limits {
    file_bytes: Option<u64>,
    embedding_bytes: Option<u64>,
}

/// Whether the server or anybody has this limit.
fn any_limit(quotas: &str, limit: impl Fn(&Limits) -> Option<u64>) -> Result<bool, ServiceError> {
    if quotas.is_empty() {
        return Ok(false);
    }
    let Quotas {
        server,
        per_user,
        users,
    } = serde_json::from_str(quotas).map_err(|err| ServiceError::Internal(err.into()))?;
    Ok([&server, &per_user]
        .into_iter()
        .chain(users.values())
        .any(|limits| limit(limits).is_some()))
}

/// What an upload will publish.
#[derive(Clone, Copy)]
pub enum UploadTarget {
    NewDocument,
    /// It counts like a new document, and with its contents, attached or not.
    NewFile,
    /// New contents for a file. Only these count.
    NewVersion,
    Edit(RecordUuid),
}

impl From<&UploadPlace> for UploadTarget {
    fn from(place: &UploadPlace) -> Self {
        match place {
            UploadPlace::New { .. } => Self::NewFile,
            UploadPlace::Replace { .. } => Self::NewVersion,
        }
    }
}

/// Snapshot for early rejection. Publication rechecks the actual deltas in SQL.
#[derive(Clone, Copy, Default)]
pub struct UploadBudget {
    file_bytes: Option<i64>,
    content_bytes: Option<i64>,
}

impl UploadBudget {
    pub const fn with_limits(file_bytes: Option<i64>, content_bytes: Option<i64>) -> Self {
        Self {
            file_bytes,
            content_bytes,
        }
    }

    pub fn check_content(&self, title: &str, body: &str) -> Result<(), ServiceError> {
        if self
            .content_bytes
            .is_some_and(|limit| title.trim_matches(' ').len() + body.len() > limit as usize)
        {
            return Err(ServiceError::quota_exceeded(QuotaResource::ContentBytes));
        }
        Ok(())
    }

    pub fn file_limit(&self, maximum: u64) -> u64 {
        self.file_bytes
            .map_or(maximum, |cap| maximum.min(cap as u64))
    }

    pub fn check_size(&self, bytes: u64) -> Result<(), ServiceError> {
        if self.file_limit(bytes) < bytes {
            return Err(ServiceError::quota_exceeded(QuotaResource::FileBytes));
        }
        Ok(())
    }
}

/// Reserve the whole input before the first request to the provider. False if the quota does not allow it. A failure
/// or timeout does not establish that the provider did no work, so nothing is given back.
pub async fn reserve_embedding_bytes(
    pools: &DbPools,
    caller: &Caller,
    record: Option<RecordUuid>,
    bytes: usize,
) -> Result<bool, ServiceError> {
    if !any_limit(pools.quotas(), |limits| limits.embedding_bytes)? {
        return Ok(true);
    }
    let bytes = i64::try_from(bytes)
        .map_err(|_out_of_range| ServiceError::Invalid("Invalid embedding size.".into()))?;
    let result = pools
        .with_write_tx(caller, move |tx| {
            Box::pin(async move {
                sqlx::query("SELECT context.reserve_embedding_bytes($1, $2)")
                    .bind(bytes)
                    .bind(record.map(RecordUuid::into_uuid))
                    .execute(&mut **tx)
                    .await
                    .map_err(from_sqlx)?;
                Ok(true)
            })
        })
        .await;
    match result {
        Err(ServiceError::Tool {
            code: ErrorCode::QuotaExceeded,
            ..
        }) => Ok(false),
        other => other,
    }
}

pub async fn upload_budget(
    Records { pools, .. }: &Records,
    caller: &Caller,
    target: UploadTarget,
) -> Result<UploadBudget, ServiceError> {
    let quotas = pools.quotas();
    if quotas.is_empty()
        || (matches!(target, UploadTarget::NewVersion)
            && !any_limit(quotas, |limits| limits.file_bytes)?)
    {
        return Ok(UploadBudget::default());
    }
    let edited = match target {
        UploadTarget::Edit(id) => Some(id.into_uuid()),
        _ => None,
    };
    pools
        .with_read_tx(caller, move |tx| {
            Box::pin(async move {
                let (file_bytes, content_bytes) = sqlx::query_as(
                    "SELECT file_bytes, content_bytes FROM context.upload_budget($1, $2)",
                )
                .bind(matches!(
                    target,
                    UploadTarget::NewDocument | UploadTarget::NewFile
                ))
                .bind(edited)
                .fetch_one(&mut **tx)
                .await
                .map_err(from_sqlx)?;
                if file_bytes == Some(0) {
                    return Err(ServiceError::quota_exceeded(QuotaResource::FileBytes));
                }
                Ok(UploadBudget {
                    file_bytes,
                    content_bytes,
                })
            })
        })
        .await
}

/// Check an upload of which everything but the contents is known.
pub async fn check_upload(
    records: &Records,
    caller: &Caller,
    place: &UploadPlace,
    filename: &str,
    description: &str,
    bytes: u64,
) -> Result<(), ServiceError> {
    let budget = upload_budget(records, caller, place.into()).await?;
    budget.check_size(bytes)?;
    match place {
        UploadPlace::New { details, .. } => {
            let title = details.title.as_ref().map_or(filename, RecordTitle::as_str);
            budget.check_content(title, description)
        }
        UploadPlace::Replace { .. } => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_limit_for_anybody_counts() -> anyhow::Result<()> {
        for (quotas, embeddings, files) in [
            ("", false, false),
            (r#"{"per_user":{"embedding_bytes":0}}"#, true, false),
            (r#"{"users":{"alice":{"file_bytes":0}}}"#, false, true),
            (
                r#"{"period":"day","server":{"documents":1,"file_bytes":null}}"#,
                false,
                false,
            ),
        ] {
            assert_eq!(any_limit(quotas, |l| l.embedding_bytes)?, embeddings);
            assert_eq!(any_limit(quotas, |l| l.file_bytes)?, files);
        }
        Ok(())
    }
}
