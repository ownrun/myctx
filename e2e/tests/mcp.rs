use std::time::Duration;

use anyhow::{Context, Result};
use myctx_e2e_tests::agent::{ALICE, Agent, BOB, HARVEY, MCP_URL, Person, sign_in};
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
    let saved = save(&Agent::connect(ALICE, &[]).await?, "Studio access", body).await?;

    let agent = Agent::connect(ALICE, &[]).await?;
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
    let alice = Agent::connect(ALICE, &["sharing:write"]).await?;
    let bob = Agent::connect(BOB, &[]).await?;
    let id = save(&alice, "Tent", "The poles are in the attic.").await?;
    let access = async |change: Value| {
        let mut arguments = json!({"id": id, "member": "bob", "reason": "test"});
        arguments
            .as_object_mut()
            .context("arguments")?
            .extend(change.as_object().cloned().context("change")?);
        alice.call("manage_document_access", arguments).await
    };

    assert_eq!(search(&bob, "attic").await?, [] as [Value; 0]);
    access(json!({"action": "add_member", "role": "read"})).await?;
    assert_eq!(search(&bob, "attic").await?, std::slice::from_ref(&id));
    access(json!({"action": "remove_member"})).await?;
    assert_eq!(search(&bob, "attic").await?, [] as [Value; 0]);
    Ok(())
}

#[rstest]
#[tokio::test]
async fn an_agent_cannot_share_unless_the_person_allowed_it(
    #[future] stack: Result<Stack>,
) -> Result<()> {
    let _stack = stack.await?;
    let agent = Agent::connect(ALICE, &[]).await?;
    let id = save(&agent, "Boat", "The key is under the bench.").await?;
    let share = json!({
        "id": id, "action": "add_member", "member": "bob", "role": "read", "reason": "test"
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
    let agent = Agent::connect(ALICE, &["vault:read", "vault:write"]).await?;
    let id = save(&agent, "Packing", "See the attached list.").await?;
    let contents = "Lee brings the spare lantern.";
    let file = upload(&agent, &id, "packing.txt", contents).await?;

    // The background worker reads new files every 30 seconds.
    let indexed = async {
        while search(&agent, "lantern").await? != [file.clone()] {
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
    assert_eq!(found["files"][0]["file_id"], file);
    assert_eq!(found["files"][0]["attached_to"][0]["document_id"], id);
    assert_eq!(download(&agent, &file).await?, contents);
    Ok(())
}

#[rstest]
#[tokio::test]
async fn a_file_on_a_shared_document_stays_private_until_it_is_shared_too(
    #[future] stack: Result<Stack>,
) -> Result<()> {
    let _stack = stack.await?;
    let alice = Agent::connect(ALICE, &["vault:read", "vault:write", "sharing:write"]).await?;
    let bob = Agent::connect(BOB, &["vault:read"]).await?;
    let id = save(&alice, "Route", "See the attached map.").await?;
    let contents = "Turn left at the lighthouse.";
    let file = upload(&alice, &id, "map.txt", contents).await?;
    let share = |id: &Value| {
        json!({"id": id, "action": "add_member", "member": "bob", "role": "read", "reason": "test"})
    };

    let shared = alice
        .call("manage_document_access", share(&id))
        .await?;
    assert_eq!(shared["files_not_shared"]["files"][0]["id"], file);
    let seen = bob.call("get_document", json!({"id": id})).await?;
    assert_eq!(seen["files"], json!([]));
    assert!(!seen.to_string().contains("map.txt"), "{seen}");
    let refusal = bob.call_refused("get_file", json!({"file_id": file})).await?;
    assert_eq!(refusal, "NOT_FOUND");

    alice
        .call("manage_document_access", share(&file))
        .await?;
    assert_eq!(download(&bob, &file).await?, contents);
    Ok(())
}

#[rstest]
#[case::without_signing_in(None, StatusCode::UNAUTHORIZED)]
#[case::with_an_account_outside_the_group(Some(HARVEY), StatusCode::FORBIDDEN)]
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
    let note = json!({"space": "alice", "title": title, "body": body, "reason": "test"});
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

/// Upload a text file through a link and attach it to the document. Returns the ID of the file.
async fn upload(agent: &Agent, document: &Value, name: &str, contents: &str) -> Result<Value> {
    let link = json!({"document_id": document, "reason": "test"});
    let link = agent.call("create_upload_link", link).await?;
    let request = Client::new()
        .put(text(&link, "raw_upload_url")?)
        .header("x-filename", name)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(contents.to_owned());
    let mut uploaded: Value = request.send().await?.error_for_status()?.json().await?;
    Ok(uploaded["file_id"].take())
}

/// What the agent gets when it opens the download link of a file.
async fn download(agent: &Agent, file: &Value) -> Result<String> {
    let file = agent.call("get_file", json!({"file_id": file})).await?;
    let (name, value) = text(&file, "raw_download_header")?
        .split_once(": ")
        .context("header")?;
    let request = Client::new()
        .get(text(&file, "raw_download_url")?)
        .header(name, value);
    Ok(request.send().await?.error_for_status()?.text().await?)
}

fn text<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value[name].as_str().with_context(|| format!("no {name}"))
}
