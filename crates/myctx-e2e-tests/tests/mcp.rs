use std::time::Duration;

use anyhow::{Context, Result};
use myctx_e2e_tests::agent::{ALICE, Agent, BOB, HARVEY, MCP_URL, Person, sign_in, text, upload};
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
    let read = agent.call("get_record", json!({"id": saved})).await?;
    assert_eq!(read["text"], body);
    Ok(())
}

#[rstest]
#[tokio::test]
async fn another_person_finds_and_reads_a_note_only_while_it_is_shared(
    #[future] stack: Result<Stack>,
) -> Result<()> {
    let _stack = stack.await?;
    let alice = Agent::connect(ALICE, &["sharing:write"]).await?;
    let bob = Agent::connect(BOB, &[]).await?;
    let body = "The poles are in the attic.";
    let id = save(&alice, "Tent", body).await?;
    let access = async |change: Value| {
        let mut arguments = json!({"ids": [id], "member": "bob", "reason": "test"});
        arguments
            .as_object_mut()
            .context("arguments")?
            .extend(change.as_object().cloned().context("change")?);
        alice.call("manage_record_access", arguments).await
    };

    let hidden_from_bob = async || {
        assert_eq!(search(&bob, "attic").await?, [] as [Value; 0]);
        let refusal = bob.call_refused("get_record", json!({"id": id})).await?;
        assert_eq!(refusal, "NOT_FOUND");
        anyhow::Ok(())
    };

    hidden_from_bob().await?;
    access(json!({"action": "share", "role": "read"})).await?;
    assert_eq!(search(&bob, "attic").await?, std::slice::from_ref(&id));
    let note = bob.call("get_record", json!({"id": id})).await?;
    assert_eq!(note["text"], body);

    access(json!({"action": "unshare"})).await?;
    hidden_from_bob().await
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
        "ids": [id], "action": "share", "member": "bob", "role": "read", "reason": "test"
    });
    let refusal = agent.call_refused("manage_record_access", share).await?;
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

    // The background worker looks for new files by itself.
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
        .call("search", json!({"query": "packing", "kind": "file"}))
        .await?;
    let found = &found["groups"][0]["hits"][0];
    assert_eq!(found["id"], file);
    assert_eq!(found["attached_to"][0]["id"], id);
    assert_eq!(download(&agent, &file).await?, contents);
    Ok(())
}

#[rstest]
#[tokio::test]
async fn an_agent_can_send_and_replace_a_small_file(#[future] stack: Result<Stack>) -> Result<()> {
    let _stack = stack.await?;
    let agent = Agent::connect(ALICE, &["vault:read", "vault:write"]).await?;
    let incomplete = json!({"filename": "list.txt", "reason": "test"});
    assert_eq!(
        agent.call_refused("upload_file", incomplete).await?,
        "INVALID_INPUT"
    );
    let first = json!({"filename": "list.txt", "content_text": "Rope", "reason": "test"});
    let saved = agent.call("upload_file", first).await?;
    let file = &saved["id"];
    assert_eq!(download(&agent, file).await?, "Rope");

    let next = json!({
        "filename": "list.txt", "content_text": "Rope and twine", "reason": "test",
        "replace_file_id": file, "expected_revision": saved["revision"]
    });
    let replaced = agent.call("upload_file", next.clone()).await?;
    assert_eq!(replaced["id"], *file);
    assert_eq!(replaced["version"], 2);
    assert_eq!(
        agent.call_refused("upload_file", next).await?,
        "VERSION_CONFLICT"
    );
    assert_eq!(download(&agent, file).await?, "Rope and twine");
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
    let share = |id: &Value| json!({"ids": [id], "action": "share", "member": "bob", "role": "read", "reason": "test"});

    let shared = alice.call("manage_record_access", share(&id)).await?;
    assert_eq!(shared["files_left_out"][0]["id"], file);
    let seen = bob.call("get_record", json!({"id": id})).await?;
    assert_eq!(seen["files"], json!([]));
    assert!(!seen.to_string().contains("map.txt"), "{seen}");
    let refusal = bob.call_refused("get_record", json!({"id": file})).await?;
    assert_eq!(refusal, "NOT_FOUND");

    alice.call("manage_record_access", share(&file)).await?;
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

#[rstest]
#[tokio::test]
async fn an_agent_edits_two_pieces_of_the_revision_it_read(
    #[future] stack: Result<Stack>,
) -> Result<()> {
    let _stack = stack.await?;
    let agent = Agent::connect(ALICE, &[]).await?;
    let id = save(&agent, "Packing", "Tent, stove, torch, map").await?;
    let read = async || agent.call("get_record", json!({"id": id})).await;
    let before = read().await?;
    let change = json!({
        "id": id, "expected_revision": before["revision"],
        "edits": [{"old_text": "torch", "new_text": "lamp"}, {"old_text": "Tent, ", "new_text": ""}],
        "reason": "Pack a lamp and leave the tent at home"
    });
    let saved = agent.call("save_record", change.clone()).await?;
    assert_eq!(saved["version"], 2);
    let repeated = agent.call_refused("save_record", change).await?;
    assert_eq!(repeated, "VERSION_CONFLICT");
    let after = read().await?;
    assert_eq!(after["text"], "stove, lamp, map");
    assert_eq!(after["revision"], saved["revision"]);
    Ok(())
}

/// Save a private note. Returns its ID.
async fn save(agent: &Agent, title: &str, body: &str) -> Result<Value> {
    let note = json!({"space": "alice", "title": title, "text": body, "reason": "test"});
    Ok(agent.call("save_record", note).await?["id"].take())
}

/// The IDs of the documents that the agent finds.
async fn search(agent: &Agent, query: &str) -> Result<Vec<Value>> {
    let found = agent.call("search", json!({"query": query})).await?;
    let documents = found["groups"][0]["hits"]
        .as_array()
        .context("no documents")?;
    Ok(documents.iter().map(|found| found["id"].clone()).collect())
}

/// What the agent gets when it opens the download link of a file.
async fn download(agent: &Agent, file: &Value) -> Result<String> {
    let file = agent
        .call("get_record", json!({"id": file, "file_as": "download"}))
        .await?;
    let (name, value) = text(&file, "raw_download_header")?
        .split_once(": ")
        .context("header")?;
    let request = Client::new()
        .get(text(&file, "raw_download_url")?)
        .header(name, value);
    Ok(request.send().await?.error_for_status()?.text().await?)
}
