use std::time::Duration;

use anyhow::{Context, Result};
use myctx_e2e_tests::agent::{ALEX, Agent, DEMO, MCP_URL, OUTSIDER, Person, sign_in};
use myctx_e2e_tests::stack::Stack;
use reqwest::{Client, StatusCode, header};
use rstest::{fixture, rstest};
use serde_json::{Value, json};

#[fixture]
async fn stack() -> Result<Stack> {
    Stack::start().await
}

#[rstest]
#[tokio::test]
async fn a_note_from_one_chat_is_found_in_another(#[future] stack: Result<Stack>) -> Result<()> {
    let _stack = stack.await?;
    let body = "After 6 pm, use the courtyard entrance.";
    let saved = save(&Agent::connect(DEMO, &[]).await?, "Studio access", body).await?;

    let agent = Agent::connect(DEMO, &[]).await?;
    assert_eq!(
        search(&agent, "courtyard").await?,
        std::slice::from_ref(&saved)
    );
    let read = agent.call("get_document", json!({"id": saved})).await?;
    assert_eq!(read["body"], body);
    Ok(())
}

#[rstest]
#[tokio::test]
async fn another_person_finds_a_note_only_while_it_is_shared(
    #[future] stack: Result<Stack>,
) -> Result<()> {
    let _stack = stack.await?;
    let demo = Agent::connect(DEMO, &["sharing:write"]).await?;
    let alex = Agent::connect(ALEX, &[]).await?;
    let id = save(&demo, "Tent", "The poles are in the attic.").await?;
    let access = async |change: Value| {
        let mut arguments = json!({"id": id, "member": "alex", "reason": "test"});
        arguments
            .as_object_mut()
            .context("arguments")?
            .extend(change.as_object().cloned().context("change")?);
        demo.call("manage_document_access", arguments).await
    };

    assert_eq!(search(&alex, "attic").await?, [] as [Value; 0]);
    access(json!({"action": "add_member", "role": "read"})).await?;
    assert_eq!(search(&alex, "attic").await?, std::slice::from_ref(&id));
    access(json!({"action": "remove_member"})).await?;
    assert_eq!(search(&alex, "attic").await?, [] as [Value; 0]);
    Ok(())
}

#[rstest]
#[tokio::test]
async fn an_agent_cannot_share_unless_the_person_allowed_it(
    #[future] stack: Result<Stack>,
) -> Result<()> {
    let _stack = stack.await?;
    let agent = Agent::connect(DEMO, &[]).await?;
    let id = save(&agent, "Boat", "The key is under the bench.").await?;
    let share = json!({
        "id": id, "action": "add_member", "member": "alex", "role": "read", "reason": "test"
    });
    let refusal = agent.call_refused("manage_document_access", share).await?;
    assert_eq!(refusal, "INSUFFICIENT_SCOPE");
    Ok(())
}

#[rstest]
#[tokio::test]
async fn an_uploaded_file_can_be_searched_and_downloaded(
    #[future] stack: Result<Stack>,
) -> Result<()> {
    let _stack = stack.await?;
    let agent = Agent::connect(DEMO, &["vault:read", "vault:write"]).await?;
    let id = save(&agent, "Packing", "See the attached list.").await?;
    let contents = "Lee brings the spare lantern.";
    let link = json!({"document_id": id, "reason": "test"});
    let link = agent.call("create_upload_link", link).await?;
    let http = Client::new();
    http.put(text(&link, "raw_upload_url")?)
        .header("x-filename", "packing.txt")
        .header(header::CONTENT_TYPE, "text/plain")
        .body(contents)
        .send()
        .await?
        .error_for_status()?;

    // The background worker reads new files every 30 seconds.
    let indexed = async {
        while search(&agent, "lantern").await? != [id.clone()] {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        anyhow::Ok(())
    };
    tokio::time::timeout(Duration::from_secs(60), indexed)
        .await
        .context("the text of the file is not searchable")??;

    let found = agent
        .call("search_files", json!({"query": "packing"}))
        .await?;
    let file = json!({"file_id": found["files"][0]["file_id"]});
    let file = agent.call("get_file", file).await?;
    let (name, value) = text(&file, "raw_download_header")?
        .split_once(": ")
        .context("header")?;
    let download = http
        .get(text(&file, "raw_download_url")?)
        .header(name, value);
    let download = download.send().await?.error_for_status()?;
    assert_eq!(download.text().await?, contents);
    Ok(())
}

#[rstest]
#[case::without_signing_in(None, StatusCode::UNAUTHORIZED)]
#[case::with_an_account_outside_the_group(Some(OUTSIDER), StatusCode::FORBIDDEN)]
#[tokio::test]
async fn nobody_else_gets_in(
    #[future] stack: Result<Stack>,
    #[case] person: Option<Person>,
    #[case] expected: StatusCode,
) -> Result<()> {
    let _stack = stack.await?;
    let mut request = Client::new()
        .post(MCP_URL)
        .header(header::ACCEPT, "application/json, text/event-stream")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}));
    if let Some(person) = person {
        let token = sign_in(person, &[]).await?.get_access_token().await?;
        request = request.bearer_auth(token);
    }
    assert_eq!(request.send().await?.status(), expected);
    Ok(())
}

/// Save a private note. Returns its ID.
async fn save(agent: &Agent, title: &str, body: &str) -> Result<Value> {
    let note = json!({"space": "demo", "title": title, "body": body, "reason": "test"});
    Ok(agent.call("save_document", note).await?["id"].take())
}

/// The IDs of the documents that the agent finds.
async fn search(agent: &Agent, query: &str) -> Result<Vec<Value>> {
    let found = agent
        .call("search_documents", json!({"query": query}))
        .await?;
    let documents = found["documents"].as_array().context("no documents")?;
    Ok(documents.iter().map(|found| found["id"].clone()).collect())
}

fn text<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value[name].as_str().with_context(|| format!("no {name}"))
}
