use super::*;

#[test]
fn agent_ids_are_checked() -> anyhow::Result<()> {
    let id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert_eq!(parse_agent_id(id.into()).ok(), Some(AgentId::try_new(id)?));
    assert!(parse_agent_id("not-an-agent-id".into()).is_err());
    Ok(())
}
