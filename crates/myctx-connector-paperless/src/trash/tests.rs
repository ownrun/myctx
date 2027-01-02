use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rstest::rstest;
use serde_json::json;

use super::*;
use crate::fake_server::{TOKEN, login, requests};

const TRASH: &str = "/scans/api/trash/?page_size=1";
const DETAIL: &str = "/scans/api/documents/418/?truncate_content=true";

fn document() -> anyhow::Result<PaperlessDocumentRef> {
    Ok(PaperlessDocumentRef {
        doc_id: PaperlessDocId::try_new(418)?,
    })
}

fn detail() -> serde_json::Value {
    json!({
        "id":418, "title":"Trip", "added":"2026-01-01T00:00:00Z",
        "modified":"2026-01-02T00:00:00Z", "deleted_at":null,
        "content":"never saved", "original_file_name":"receipt.pdf"
    })
}

async fn mock(
    answer: impl Fn(&str, &str) -> (u16, serde_json::Value) + Send + Sync + 'static,
) -> anyhow::Result<Server> {
    let address = requests(move |method, path, _, body| {
        assert!(body.is_empty());
        let (status, value) = answer(method, path);
        let bytes = if status == 204 {
            Vec::new()
        } else {
            value.to_string().into_bytes()
        };
        (status, bytes)
    })
    .await?;
    Ok(Server::connect(
        &format!("{address}/scans"),
        &login(TOKEN),
        &["127.0.0.1".parse()?],
    )
    .await?)
}

#[rstest]
#[case(404, json!({}))]
#[case(403, json!({}))]
#[case(200, json!({"count": 1, "results":[{"id":418}]}))]
#[case(200, json!({"results":[]}))]
#[tokio::test]
async fn without_a_trash_there_is_only_a_link(
    #[case] status: u16,
    #[case] body: serde_json::Value,
) -> anyhow::Result<()> {
    let server = mock(move |method, path| {
        assert_eq!((method, path), ("GET", TRASH));
        (status, body.clone())
    })
    .await?;
    let TrashCheck::Manual(links) = server.check_trash(&[document()?]).await? else {
        anyhow::bail!("the server did not confirm a trash");
    };
    assert_eq!(links.len(), 1);
    assert!(links[0].ends_with("/scans/documents/418"));
    Ok(())
}

#[rstest]
#[case("missing")]
#[case("deleted")]
#[case("modified")]
#[case("trash gone")]
#[case("versions")]
#[tokio::test]
async fn a_click_rechecks_the_trash_and_the_file(#[case] change: &str) -> anyhow::Result<()> {
    let change = change.to_owned();
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let server = mock(move |method, path| {
        let n = seen.fetch_add(1, Ordering::SeqCst);
        assert_eq!(method, "GET");
        if path == TRASH {
            if n > 0 && change == "trash gone" {
                return (404, json!({}));
            }
            return (200, json!({"count":0,"results":[]}));
        }
        assert_eq!(path, DETAIL);
        let mut answer = detail();
        if n > 1 {
            match change.as_str() {
                "missing" => {
                    if let Some(fields) = answer.as_object_mut() {
                        fields.remove("deleted_at");
                    }
                }
                "deleted" => answer["deleted_at"] = json!("2026-02-01T00:00:00Z"),
                "modified" => answer["modified"] = json!("2026-02-01T00:00:00Z"),
                "versions" => {
                    answer["versions"] = json!([{
                        "id":419, "added":"2026-02-01T00:00:00Z", "checksum":"new"
                    }])
                }
                _ => assert_eq!(change, "trash gone"),
            }
        }
        (200, answer)
    })
    .await?;
    let TrashCheck::Ready(files) = server.check_trash(&[document()?]).await? else {
        anyhow::bail!("missing snapshot");
    };
    assert_eq!(server.move_one(&files[0]).await, FileChangeState::Failed);
    assert!(calls.load(Ordering::SeqCst) <= 4);
    Ok(())
}

#[rstest]
#[case(204, FileChangeState::Done)]
#[case(403, FileChangeState::Failed)]
#[case(302, FileChangeState::Unknown)]
#[case(502, FileChangeState::Unknown)]
#[tokio::test]
async fn one_delete_of_only_the_checked_id(
    #[case] status: u16,
    #[case] expected: FileChangeState,
) -> anyhow::Result<()> {
    let sent = Arc::new(AtomicUsize::new(0));
    let count = sent.clone();
    let server = mock(move |method, path| match (method, path) {
        ("GET", TRASH) => (200, json!({"count":0,"results":[]})),
        ("GET", DETAIL) => (200, detail()),
        _ => {
            count.fetch_add(1, Ordering::SeqCst);
            assert_eq!((method, path), ("DELETE", "/scans/api/documents/418/"));
            (status, json!({}))
        }
    })
    .await?;
    let TrashCheck::Ready(files) = server.check_trash(&[document()?]).await? else {
        anyhow::bail!("missing snapshot");
    };
    assert!(!serde_json::to_string(&files)?.contains("never saved"));
    assert_eq!(sent.load(Ordering::SeqCst), 0);
    assert_eq!(server.move_one(&files[0]).await, expected);
    assert_eq!(sent.load(Ordering::SeqCst), 1);
    Ok(())
}
