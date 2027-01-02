//! Paperless-ngx moves a document to its trash on DELETE. Older servers without a trash can destroy it instead.
//! Only GET the trash. A POST there can empty it permanently.
use std::time::Duration;

use jiff::Timestamp;
use myctx_connector_api::{Connection, ConnectorError, FileSnapshot, ItemRef, Reason, TrashCheck};
use myctx_types::FileChangeState;
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Deserializer, Serialize};
use tokio::time::timeout;

use crate::connector::open;
use crate::doc_id::{PaperlessDocId, PaperlessDocumentRef};
use crate::documents::date;
use crate::server::{Server, refused};

pub(crate) async fn check(
    connection: &Connection<'_>,
    items: &[ItemRef],
    time: Duration,
) -> Result<TrashCheck, ConnectorError> {
    timeout(time, async {
        let (_, server) = open(connection).await?;
        let documents = items
            .iter()
            .map(ItemRef::read)
            .collect::<Result<Vec<_>, _>>()?;
        server.check_trash(&documents).await
    })
    .await
    .map_err(|_elapsed| {
        ConnectorError::unavailable(Reason::TimedOut, "Checking the trash timed out.")
    })?
}

pub(crate) async fn move_one(
    connection: &Connection<'_>,
    file: &FileSnapshot,
    time: Duration,
) -> FileChangeState {
    timeout(time, async {
        let Ok((_, server)) = open(connection).await else {
            return FileChangeState::Failed;
        };
        server.move_one(file).await
    })
    .await
    .unwrap_or(FileChangeState::Unknown)
}

#[derive(Deserialize)]
struct TrashPage {
    count: u64,
    results: Vec<Trashed>,
}

#[derive(Deserialize)]
struct Trashed {
    #[serde(rename = "deleted_at")]
    _deleted_at: Timestamp,
}

#[derive(Deserialize)]
struct Detail {
    id: PaperlessDocId,
    title: String,
    original_file_name: Option<String>,
    created: Option<String>,
    created_date: Option<String>,
    added: Timestamp,
    modified: Timestamp,
    root_document: Option<PaperlessDocId>,
    #[serde(default)]
    versions: Vec<Version>,
    // Only an explicit null means that this document supports the trash and is not already there.
    #[serde(default, rename = "deleted_at", deserialize_with = "active")]
    active: bool,
}

fn active<'de, D: Deserializer<'de>>(value: D) -> Result<bool, D::Error> {
    Ok(Option::<Timestamp>::deserialize(value)?.is_none())
}

#[derive(Deserialize, Serialize)]
struct Version {
    id: PaperlessDocId,
    added: Timestamp,
    checksum: String,
}

impl Server {
    async fn has_trash(&self) -> Result<bool, ConnectorError> {
        let page = match self.json("trash/", &[("page_size", "1".to_owned())]).await {
            Ok(page) => page,
            Err(
                ConnectorError::NotFound | ConnectorError::Refused(_) | ConnectorError::TooLarge(_),
            ) => {
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        let Ok(page) = serde_json::from_slice::<TrashPage>(&page) else {
            return Ok(false);
        };
        Ok(match page.results.as_slice() {
            [] => page.count == 0,
            [_] => page.count > 0,
            _ => false,
        })
    }

    async fn check_trash(
        &self,
        documents: &[PaperlessDocumentRef],
    ) -> Result<TrashCheck, ConnectorError> {
        let manual =
            || TrashCheck::Manual(documents.iter().map(|doc| self.link(doc.doc_id)).collect());
        if !self.has_trash().await? {
            return Ok(manual());
        }
        let mut files = Vec::with_capacity(documents.len());
        for document in documents {
            let path = format!("documents/{}/", document.doc_id);
            let answer = self
                .json(&path, &[("truncate_content", "true".into())])
                .await?;
            let Ok(detail) = serde_json::from_slice::<Detail>(&answer) else {
                return Ok(manual());
            };
            if detail.id != document.doc_id || detail.root_document.is_some() {
                return Err(ConnectorError::NotFound);
            }
            if !detail.active {
                return Ok(manual());
            }
            files.push(FileSnapshot {
                item: ItemRef::of(document)?,
                version: ItemRef::of(&(detail.added, detail.modified, detail.versions))?,
                title: detail.title,
                filename: detail.original_file_name,
                date: detail
                    .created_date
                    .as_deref()
                    .and_then(date)
                    .or_else(|| detail.created.as_deref().and_then(date)),
                link: self.link(detail.id),
            });
        }
        Ok(TrashCheck::Ready(files))
    }

    async fn move_one(&self, file: &FileSnapshot) -> FileChangeState {
        let Ok(document) = file.item.read::<PaperlessDocumentRef>() else {
            return FileChangeState::Failed;
        };
        let Ok(TrashCheck::Ready(fresh)) = self.check_trash(&[document]).await else {
            return FileChangeState::Failed;
        };
        if fresh.first() != Some(file) {
            return FileChangeState::Failed;
        }
        let path = format!("documents/{}/", document.doc_id);
        match self.change(Method::DELETE, &path).send().await {
            Ok(response) if response.status() == StatusCode::NO_CONTENT => FileChangeState::Done,
            Ok(response) if refused(response.status()) => FileChangeState::Failed,
            _ => FileChangeState::Unknown,
        }
    }
}

#[cfg(test)]
mod tests;
