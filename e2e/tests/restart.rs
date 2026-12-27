//! In a file of its own, because Cargo runs these one after the other.

use anyhow::Result;
use myctx_e2e_tests::agent::{ALICE, Agent};
use myctx_e2e_tests::stack::Stack;
use serde_json::json;

#[tokio::test]
async fn a_connected_agent_goes_on_after_a_restart() -> Result<()> {
    let stack = Stack::start().await?;
    let agent = Agent::connect(ALICE, &[]).await?;
    let body = "The spare fuse is in the drawer.";
    let note = json!({"space": "alice", "title": "Fuse", "body": body, "reason": "test"});
    let saved = agent.call("save_document", note).await?;

    stack.restart().await?;
    let read = agent.call("get_document", json!({"id": saved["id"]}));
    assert_eq!(read.await?["body"], body);
    Agent::connect(ALICE, &[]).await?;
    Ok(())
}
