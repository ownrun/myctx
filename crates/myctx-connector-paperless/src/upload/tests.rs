use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use myctx_types::{DocumentTitle, MimeType, RecordText};
use rstest::rstest;
use serde_json::json;

use super::*;
use crate::fake_server::{TOKEN, login, requests};

const ID: &str = "01a2d000-0000-7000-8000-000000000051";

#[test]
fn text_is_a_single_plain_text_file_and_is_not_cut() -> anyhow::Result<()> {
    let upload = || {
        anyhow::Ok(Upload::Text {
            title: DocumentTitle::try_new("Notes")?,
            text: RecordText::try_entered("Café")?,
        })
    };
    assert!(matches!(
        form(&upload()?, 4),
        Err(ConnectorError::TooLarge(_))
    ));
    let (_, body) = form(&upload()?, 5)?;
    let body = String::from_utf8(body)?;
    assert!(body.contains("filename=\"Notes.txt\"\r\nContent-Type: text/plain\r\n\r\nCafé\r\n"));
    Ok(())
}

#[tokio::test]
async fn a_receipt_is_not_success_and_only_the_task_is_polled() -> anyhow::Result<()> {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let address = requests(move |method, path, headers, body| {
        match seen.fetch_add(1, Ordering::SeqCst) {
            0 => {
                assert_eq!(method, "POST");
                assert_eq!(path, "/scans/api/documents/post_document/");
                let boundary = headers
                    .lines()
                    .find_map(|line| line.split_once("multipart/form-data; boundary="))
                    .map(|(_, boundary)| boundary)
                    .unwrap_or_default();
                let mut expected = format!(
                    "--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; filename=\"April_.pdf\"\r\nContent-Type: application/pdf\r\n\r\n"
                )
                .into_bytes();
                expected.extend_from_slice(b"%PDF-1.7\0\xff");
                expected.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
                assert_eq!(body, expected);
                (200, json!(ID).to_string().into_bytes())
            }
            call => {
                assert_eq!(method, "GET");
                assert_eq!(path, format!("/scans/api/tasks/?task_id={ID}"));
                let status = if call == 1 { "STARTED" } else { "SUCCESS" };
                let task = json!([{"task_id":ID,"status":status,"related_document":"418"}]);
                (200, task.to_string().into_bytes())
            }
        }
    })
    .await?;
    let server = Server::connect(
        &format!("{address}/scans"),
        &login(TOKEN),
        &["127.0.0.1".parse()?],
    )
    .await?;
    let upload = Upload::File {
        name: UploadFilename::try_new("private/April\".pdf")?,
        mime: MimeType::try_new("application/pdf")?,
        bytes: b"%PDF-1.7\0\xff".to_vec(),
    };
    let (kind, body) = form(&upload, 1024)?;
    let state = timeout(Duration::from_secs(5), server.upload(kind, body)).await?;
    assert_eq!(state, FileChangeState::Done);
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    Ok(())
}

#[rstest]
#[case(200, FileChangeState::Unknown)]
#[case(302, FileChangeState::Unknown)]
#[case(400, FileChangeState::Failed)]
#[case(403, FileChangeState::Failed)]
#[case(504, FileChangeState::Unknown)]
#[tokio::test]
async fn no_second_post_or_response_text(
    #[case] status: u16,
    #[case] expected: FileChangeState,
) -> anyhow::Result<()> {
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let server = crate::fake_server::connect(move |_| {
        seen.fetch_add(1, Ordering::SeqCst);
        (status, br#""not-a-task-or-a-secret""#.to_vec())
    })
    .await?;
    assert_eq!(server.upload(String::new(), vec![]).await, expected);
    assert_eq!(count.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn only_a_matching_completed_task_with_a_document_counts() -> anyhow::Result<()> {
    let result = |tasks: serde_json::Value| {
        anyhow::Ok(task_result(ID.parse()?, &serde_json::to_vec(&tasks)?))
    };
    let done = json!({"task_id": ID, "status": "success", "related_document_ids": [418]});
    assert_eq!(
        result(json!({"results":[done], "count":1}))?,
        Some(FileChangeState::Done)
    );
    assert_eq!(result(json!([]))?, None);
    assert_eq!(
        result(json!([{"task_id":ID, "status":"FAILURE"}]))?,
        Some(FileChangeState::Failed)
    );
    [
        json!([done, done]),
        json!({"results":[done], "count":2}),
        json!([{"task_id":ID,"status":"SUCCESS"}]),
        json!([{"task_id":ID,"status":"SUCCESS","related_document":0}]),
        json!([{"task_id":Uuid::now_v7(),"status":"SUCCESS","related_document":5}]),
    ]
    .into_iter()
    .try_for_each(|tasks| {
        assert_eq!(result(tasks)?, Some(FileChangeState::Unknown));
        Ok(())
    })
}
