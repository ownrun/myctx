//! Submit one new document. The receipt identifies a task, not a saved document.
use std::time::Duration;

use myctx_connector_api::{Connection, ConnectorError, FileChanges, Upload};
use myctx_types::{BoxFuture, FileChangeState, UploadFilename};
use reqwest::header::CONTENT_TYPE;
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use tokio::time::{sleep, timeout};
use uuid::Uuid;

use crate::PaperlessConnector;
use crate::connector::open;
use crate::doc_id::PaperlessDocId;
use crate::server::{Server, read_body, refused};

impl FileChanges for PaperlessConnector {
    fn upload<'a>(
        &'a self,
        connection: &'a Connection<'a>,
        upload: Upload,
        time: Duration,
    ) -> BoxFuture<'a, Result<FileChangeState, ConnectorError>> {
        Box::pin(async move {
            timeout(time, async {
                let (content_type, body) = form(&upload, connection.limits.max_file_bytes)?;
                let (_, server) = open(connection).await?;
                Ok(server.upload(content_type, body).await)
            })
            .await
            .unwrap_or(Ok(FileChangeState::Unknown))
        })
    }
}

fn form(upload: &Upload, limit: u64) -> Result<(String, Vec<u8>), ConnectorError> {
    let (name, mime, bytes) = match upload {
        Upload::Text { title, text } => (
            format!("{title}.txt"),
            "text/plain",
            text.as_ref().expose().as_bytes(),
        ),
        Upload::File { name, mime, bytes } => (name.to_string(), mime.as_str(), bytes.as_slice()),
    };
    if bytes.len() as u64 > limit {
        return Err(ConnectorError::TooLarge(format!(
            "The upload limit is {limit} bytes. This file has {} bytes.",
            bytes.len()
        )));
    }
    let name = UploadFilename::for_download(&name)
        .ok_or_else(|| ConnectorError::Invalid("The file needs a name.".to_owned()))?
        .replace('"', "_");
    let boundary = Uuid::now_v7().simple().to_string();
    let mut body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; filename=\"{name}\"\r\nContent-Type: {mime}\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    Ok((format!("multipart/form-data; boundary={boundary}"), body))
}

impl Server {
    async fn upload(&self, content_type: String, body: Vec<u8>) -> FileChangeState {
        let response = self
            .change(Method::POST, "documents/post_document/")
            .header(CONTENT_TYPE, content_type)
            .body(body)
            .send()
            .await;
        let Ok(response) = response else {
            return FileChangeState::Unknown;
        };
        if refused(response.status()) {
            return FileChangeState::Failed;
        }
        if response.status() != StatusCode::OK {
            return FileChangeState::Unknown;
        }
        let Ok(Some(receipt)) = read_body(response, 128).await else {
            return FileChangeState::Unknown;
        };
        let Ok(id) = serde_json::from_slice::<Uuid>(&receipt) else {
            return FileChangeState::Unknown;
        };
        if id.is_nil() {
            return FileChangeState::Unknown;
        }
        // Only observe the one task. Never repeat the POST, even if the task is missing.
        let query = [("task_id", id.to_string())];
        loop {
            let Ok(answer) = self.json("tasks/", &query).await else {
                return FileChangeState::Unknown;
            };
            if let Some(state) = task_result(id, &answer) {
                return state;
            }
            sleep(Duration::from_secs(1)).await;
        }
    }
}

/// Through API v9 the list is unpaginated and a document number can be a string.
#[derive(Deserialize)]
#[serde(untagged)]
enum Tasks {
    List(Vec<Task>),
    Page { results: Vec<Task>, count: usize },
}

#[derive(Deserialize)]
struct Task {
    task_id: Uuid,
    status: String,
    related_document: Option<serde_json::Value>,
    related_document_ids: Option<Vec<PaperlessDocId>>,
}

impl Task {
    fn has_document(&self) -> bool {
        if let Some(ids) = &self.related_document_ids {
            return !ids.is_empty();
        }
        self.related_document
            .as_ref()
            .and_then(|id| id.as_u64().or_else(|| id.as_str()?.parse().ok()))
            .is_some_and(|id| PaperlessDocId::try_new(id).is_ok())
    }
}

/// None while the server is still processing this upload or has yet to list it.
fn task_result(id: Uuid, answer: &[u8]) -> Option<FileChangeState> {
    let tasks = match serde_json::from_slice(answer) {
        Ok(Tasks::List(list)) => list,
        Ok(Tasks::Page { results, count }) if count == results.len() => results,
        _ => return Some(FileChangeState::Unknown),
    };
    let task = match tasks.as_slice() {
        [] => return None,
        [one] if one.task_id == id => one,
        _ => return Some(FileChangeState::Unknown),
    };
    match task.status.to_ascii_uppercase().as_str() {
        "PENDING" | "STARTED" => None,
        "SUCCESS" if task.has_document() => Some(FileChangeState::Done),
        "FAILURE" | "REVOKED" => Some(FileChangeState::Failed),
        _ => Some(FileChangeState::Unknown),
    }
}

#[cfg(test)]
mod tests;
