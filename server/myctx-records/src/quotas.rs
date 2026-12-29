//! What a person may still add, to refuse an upload before its bytes arrive.
use myctx_caller::{Caller, ServiceError};
use myctx_db::from_sqlx;
use myctx_types::{QuotaResource, RecordTitle, RecordUuid};

use crate::Records;
use crate::files::place::UploadPlace;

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

pub async fn upload_budget(
    Records { pools }: &Records,
    caller: &Caller,
    target: UploadTarget,
) -> Result<UploadBudget, ServiceError> {
    if !pools.has_quotas() || (!pools.limits_files() && matches!(target, UploadTarget::NewVersion))
    {
        return Ok(UploadBudget::default());
    }
    let edited = match target {
        UploadTarget::Edit(id) => Some(id.into_uuid()),
        _ => None,
    };
    pools
        .with_quota_read_tx(caller, move |tx| {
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
