//! Which names of tools, actions and inputs changed? A call with an old one is refused and says the new one, so that
//! nobody takes it for done.
use rmcp::model::{CallToolRequestParams, JsonObject};
use serde_json::Value;

/// The tool, the old name and what to use now.
type OldName = (&'static str, &'static str, &'static str);

const TOOLS: &[(&str, &str)] = &[
    ("search_documents", "search_records"),
    ("search_files", "search_records"),
    ("get_document", "get_record"),
    ("get_file", "get_record"),
    ("save_document", "save_record"),
    ("manage_document", "manage_record"),
    ("manage_document_access", "manage_record_access"),
    ("manage_document_links", "manage_record_links"),
    ("search_sources", "search_plugin_items"),
    ("get_source_document", "get_plugin_item"),
    ("import_source_document", "import_plugin_items"),
    ("manage_source", "manage_plugin"),
];

const ACTIONS: &[OldName] = &[
    ("manage_record", "move_space", MOVE),
    ("manage_circle", "set_member_role", "`set_role`"),
    ("manage_record_access", "add_member", SHARE),
    ("manage_record_access", "link_circle", SHARE),
    ("manage_record_access", "set_member_role", SET_ROLE),
    ("manage_record_access", "set_circle_access", SET_ROLE),
    ("manage_record_access", "remove_member", UNSHARE),
    ("manage_record_access", "unlink_circle", UNSHARE),
];

const MOVE: &str = "`manage_record_access` with `action: move`, `ids` and `space`";
const SHARE: &str = "`share` with `ids`, `role`, and `member` or `circle`";
const SHARE_NEW: &str = "`manage_record_access` with `action: share` after you saved it";
const SET_ROLE: &str = "`set_role` with `ids`, `role`, and `member` or `circle`";
const UNSHARE: &str = "`unshare` with `ids`, and `member` or `circle`";

const INPUTS: &[OldName] = &[
    ("search_records", "include_archived", "`archived`"),
    (
        "search_records",
        "offset",
        "`cursor` with the `next_cursor` of the page before",
    ),
    ("get_record", "body_offset", "`text_offset`"),
    ("get_record", "max_body_chars", "`max_text_chars`"),
    ("get_record", "inline_image", "`file_as: image`"),
    ("save_record", "co_owners", SHARE_NEW),
    ("save_record", "circles", SHARE_NEW),
    ("manage_record", "target_space", MOVE),
    ("manage_record", "file_ids", "`ids`"),
    ("manage_circle", "auto_co_own", "`joint_ownership`"),
    ("manage_record_access", "id", "`ids`"),
    ("manage_record_access", "access", "`role`"),
];

/// What is wrong with a call that uses an old name.
pub(crate) fn refuse(call: &CallToolRequestParams) -> Option<String> {
    let tool = &*call.name;
    if let Some((old, new)) = TOOLS.iter().find(|(old, _)| *old == tool) {
        return Some(gone(old, &format!("`{new}`")));
    }
    let inputs = call.arguments.as_ref()?;
    let of_this_tool = |names: &'static [OldName]| names.iter().filter(move |name| name.0 == tool);
    of_this_tool(ACTIONS)
        .find(|(_, old, _)| action(inputs) == Some(old))
        .or_else(|| of_this_tool(INPUTS).find(|(_, old, _)| inputs.contains_key(*old)))
        .map(|(_, old, new)| gone(old, new))
}

fn action(inputs: &JsonObject) -> Option<&str> {
    inputs.get("action").and_then(Value::as_str)
}

fn gone(old: &str, new: &str) -> String {
    format!("Nothing happened, because `{old}` is gone. Use {new}. Load the list of tools again.")
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;
    use rstest::rstest;
    use serde_json::json;

    use super::*;
    use crate::MyctxMcpServer;

    fn call(tool: &str, arguments: &Value) -> anyhow::Result<CallToolRequestParams> {
        Ok(serde_json::from_value(
            json!({ "name": tool, "arguments": arguments }),
        )?)
    }

    #[rstest]
    #[case::tool("get_file", json!({ "file_id": "1" }), "`get_record`")]
    #[case::action("manage_record", json!({ "action": "move_space" }), "`action: move`")]
    #[case::input("manage_record_access", json!({ "action": "share", "access": "read" }), "`role`")]
    #[case::without_arguments("search_files", Value::Null, "`search_records`")]
    fn an_old_name_is_refused_with_the_new_one(
        #[case] tool: &str,
        #[case] arguments: Value,
        #[case] new: &str,
    ) -> anyhow::Result<()> {
        let mut old = call(tool, &json!({}))?;
        old.arguments = serde_json::from_value(arguments)?;
        let refused = refuse(&old).context("refused")?;
        assert!(refused.contains(new), "{refused}");
        Ok(())
    }

    /// Otherwise the table would refuse calls that work.
    #[test]
    fn no_old_name_is_in_use() -> anyhow::Result<()> {
        let tools = MyctxMcpServer::tools().list_all();
        let find = |name: &str| tools.iter().find(|tool| tool.name == name);
        TOOLS.iter().try_for_each(|(old, new)| {
            assert!(find(old).is_none(), "{old}");
            find(new).map(|_| ()).with_context(|| new.to_string())
        })?;
        INPUTS.iter().try_for_each(|(tool, old, _)| {
            let schema = &find(tool).context("tool")?.input_schema;
            assert!(schema["properties"].get(old).is_none(), "{tool}: {old}");
            anyhow::Ok(())
        })?;
        ACTIONS.iter().try_for_each(|(tool, old, _)| {
            let schema = &find(tool).context("tool")?.input_schema;
            let actions = &schema["properties"]["action"]["enum"];
            let actions = actions.as_array().context("actions")?;
            assert!(!actions.contains(&json!(old)), "{tool}: {old}");
            anyhow::Ok(())
        })
    }
}
