//! What a person may still add: an upload is refused before its bytes arrive, and embeddings before they are made.
use myctx_types::{RecordTitle, RecordUuid};
use strum::{EnumString, IntoStaticStr};

use crate::db::DbPools;
use crate::from_sqlx;
use crate::records::files::place::UploadPlace;
use crate::{Caller, Database, ErrorCode, ServiceError};

/// What a quota limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, IntoStaticStr, EnumString)]
#[strum(serialize_all = "snake_case")]
pub enum QuotaResource {
    Documents,
    ContentBytes,
    FileBytes,
    EmbeddingBytes,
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
/// `limits_embeddings` in the options of search says whether anybody has such a limit. Without one, nobody has to ask.
pub async fn reserve_embedding_bytes(
    pools: &DbPools,
    caller: &Caller,
    record: Option<RecordUuid>,
    bytes: usize,
) -> Result<bool, ServiceError> {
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
    Database { pools, .. }: &Database,
    caller: &Caller,
    target: UploadTarget,
) -> Result<UploadBudget, ServiceError> {
    if !pools.has_quotas() {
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
    database: &Database,
    caller: &Caller,
    place: &UploadPlace,
    filename: &str,
    description: &str,
    bytes: u64,
) -> Result<(), ServiceError> {
    let budget = upload_budget(database, caller, place.into()).await?;
    budget.check_size(bytes)?;
    match place {
        UploadPlace::New { details, .. } => {
            let title = details.title.as_ref().map_or(filename, RecordTitle::as_str);
            budget.check_content(title, description)
        }
        UploadPlace::Replace { .. } => Ok(()),
    }
}
