//! Which names of tools, actions and inputs changed since the release before? A call with an old one is refused and says the new one, so that
//! nobody takes it for done.
use rmcp::model::{CallToolRequestParams, JsonObject};
use serde_json::Value;

/// The tool, the old name and what to use now.
type OldName = (&'static str, &'static str, &'static str);

const TOOLS: &[(&str, &str)] = &[
    ("search_documents", "search"),
    ("search_files", "search"),
    ("search_records", "search"),
    ("get_document", "get_record"),
    ("get_file", "get_record"),
    ("create_upload_link", "upload_file"),
    ("save_document", "save_record"),
    ("manage_document", "manage_record"),
    ("manage_document_access", "manage_record_access"),
    ("manage_document_links", "manage_record_links"),
    ("search_sources", "search"),
    ("get_source_document", "get_connected_item"),
    ("import_source_document", "import_connected_items"),
    ("manage_source", "manage_connected_account"),
    ("search_plugin_items", "search"),
    ("get_plugin_item", "get_connected_item"),
    ("import_plugin_items", "import_connected_items"),
    ("manage_plugin", "manage_connected_account"),
    ("search_account_items", "search"),
    ("get_account_item", "get_connected_item"),
    ("import_account_items", "import_connected_items"),
];

const ACTIONS: &[OldName] = &[
    ("manage_record", "move_space", MOVE),
    ("manage_circle", "list", ORIENT),
    ("manage_circle", "invite", "`add_member`"),
    ("manage_circle", "remove", "`remove_member`"),
    ("manage_record_access", "add_member", SHARE),
    ("manage_record_access", "link_circle", SHARE),
    ("manage_record_access", "set_member_role", SET_ROLE),
    ("manage_record_access", "set_circle_access", SET_ROLE),
    ("manage_record_access", "remove_member", UNSHARE),
    ("manage_record_access", "unlink_circle", UNSHARE),
    (
        "manage_connected_account",
        "update",
        "the page `connected_accounts` of `orient.console_pages`, where the person changes it",
    ),
];

const MOVE: &str = "`manage_record_access` with `action: move`, `ids` and `space`";
const SHARE: &str = "`share` with `ids`, `role`, and `member` or `circle`";
const SHARE_NEW: &str = "`manage_record_access` with `action: share` after you saved it";
const SET_ROLE: &str = "`set_role` with `ids`, `role`, and `member` or `circle`";
const UNSHARE: &str = "`unshare` with `ids`, and `member` or `circle`";
const ORIENT: &str = "`orient`, which lists the circles and the names of the archived ones";
const LISTS: &str = "`search`, which has a `limit` and pages";
const EXPIRING: &str = "`expiring_within_days` of `search`, which includes what is overdue";
const USE_ACCOUNT: &str = "`use_account` with the ID of one account of `connected_accounts` in `orient`, to ask for it. Only the person can take an account away, on its page";
const ITEM: &str = "`item` from `search`";
const ITEMS: &str = "`items` from `search`";
const ACCOUNT_OR_ITEMS: &str = "`account_id`, but for `dismiss` and `undismiss` only `items` from `search` and an optional `reason`";

const INPUTS: &[OldName] = &[
    ("orient", "recent_limit", LISTS),
    (
        "orient",
        "catalog_limit",
        "`orient` without it. The lists of tags and prefixes have a fixed length now",
    ),
    ("orient", "expiring_days", EXPIRING),
    ("search", "include_overdue", EXPIRING),
    ("search", "include_archived", "`archived`"),
    ("get_record", "file_id", "`id`"),
    (
        "get_record",
        "include_archived",
        "`id` alone, which also opens an archived record",
    ),
    ("get_record", "body_offset", "`text_offset`"),
    ("get_record", "max_body_chars", "`max_text_chars`"),
    ("get_record", "inline_image", "`file_as: image`"),
    ("save_record", "body", "`text`"),
    ("save_record", "co_owners", SHARE_NEW),
    ("save_record", "circles", SHARE_NEW),
    ("manage_record", "target_space", MOVE),
    ("upload_file", "description", "`text`"),
    ("manage_circle", "include_archived", ORIENT),
    ("manage_circle", "auto_co_own", "`joint_ownership`"),
    ("manage_record_access", "id", "`ids`"),
    ("manage_record_access", "access", "`role`"),
    ("search", "source_id", "`account_id`"),
    ("search", "plugin_id", "`account_id`"),
    ("get_connected_item", "source_id", ITEM),
    ("get_connected_item", "paperless_document_id", ITEM),
    ("get_connected_item", "folder", ITEM),
    ("get_connected_item", "uid", ITEM),
    ("get_connected_item", "uidvalidity", ITEM),
    ("get_connected_item", "max_body_chars", "`max_text_chars`"),
    ("import_connected_items", "source_id", ITEMS),
    ("import_connected_items", "paperless_document_id", ITEMS),
    ("import_connected_items", "folder", ITEMS),
    ("import_connected_items", "uid", ITEMS),
    ("import_connected_items", "uidvalidity", ITEMS),
    ("import_connected_items", "thread_messages", ITEMS),
    ("import_connected_items", "save_attachments", "`save_files`"),
    ("manage_connected_account", "source_id", ACCOUNT_OR_ITEMS),
    ("manage_connected_account", "plugin_id", ACCOUNT_OR_ITEMS),
    ("manage_connected_account", "external_key", ITEMS),
    ("get_password", "plugin_id", "`account_id`"),
    ("manage_assistant", "use_plugins", USE_ACCOUNT),
    ("manage_assistant", "use_connected_accounts", USE_ACCOUNT),
    ("manage_assistant", "use_passwords", USE_ACCOUNT),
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
    #[case::plugin_tool("manage_plugin", json!({ "action": "sync" }), "`manage_connected_account`")]
    #[case::source_tool("search_sources", json!({ "query": "x" }), "`search`")]
    #[case::two_searches("search_account_items", json!({ "kind": "imap" }), "`search`")]
    #[case::renamed("get_account_item", json!({ "item": "x" }), "`get_connected_item`")]
    #[case::plugin("get_password", json!({ "plugin_id": "1" }), "`account_id`")]
    #[case::switch("manage_assistant", json!({ "use_passwords": true }), "`use_account`")]
    #[case::action("manage_record", json!({ "action": "move_space" }), "`action: move`")]
    #[case::input("manage_record_access", json!({ "action": "share", "access": "read" }), "`role`")]
    #[case::text("save_record", json!({ "body": "x" }), "`text`")]
    #[case::member("manage_circle", json!({ "action": "invite" }), "`add_member`")]
    #[case::dismiss("manage_connected_account", json!({ "action": "dismiss", "source_id": "1", "external_key": "x" }), "`undismiss` only `items`")]
    #[case::plugin_dismiss("manage_connected_account", json!({ "action": "dismiss", "plugin_id": "1" }), "`undismiss` only `items`")]
    #[case::key("manage_connected_account", json!({ "action": "undismiss", "external_key": "x" }), "`items`")]
    #[case::item("import_connected_items", json!({ "uid": 1 }), "`items`")]
    #[case::without_arguments("search_files", Value::Null, "`search`")]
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
