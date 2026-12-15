# MCP Tool Naming & Design Guide

Contributor conventions for adding or evolving MCP tools in `crates/lifecontext-mcp/src/`.

## 1. Tool Naming (`<verb>_<noun>`, lowercase `snake_case`)

Every tool name uses a short lowercase `snake_case` verb-noun pair so models pick the right tool on the first try:

| Pattern | When to use | Live examples |
| --- | --- | --- |
| `orient` | Single session-bootstrap call. Fold small read-only summaries (like `sources`) here instead of adding `list_*` tools. | `orient` |
| `search_<domain>` | Query or browse collections read-only. | `search_items`, `search_sources` |
| `get_<entity>` | Fetch one item, file link, secret, or external source preview. | `get_item`, `get_file`, `get_secret`, `get_source_item` |
| `save_<entity>` / `set_<entity>` | Create, idempotent upsert, or update state. | `save_item`, `set_secret` |
| `upload_<entity>` / `import_<entity>` | Ingest bytes or external items into the vault. | `upload_file`, `import_source_item` |
| `manage_<domain>` | Consolidate lifecycle or admin verbs behind an `action` enum instead of adding separate `archive_*` / `restore_*` / `move_*` / `dismiss_*` tools. | `manage_item`, `manage_item_links`, `manage_circle`, `manage_item_access`, `manage_source` |
| `create_<kind>_link` | Mint short-lived out-of-band browser/streaming links (or expose `setup_link` under `manage_<domain>`). | `create_upload_link`, `manage_source(action: "setup_link")` |

## 2. Schema & Token-Budget Rules

- **Respect the CI token budget:** Full serialized `tools/list` JSON must stay under **`18,000` bytes**, and `SERVER_INSTRUCTIONS` must stay under **`1,600` bytes** (enforced by unit tests in `crates/lifecontext-mcp/src/lib.rs`).
- **Keep schemas flat:** Use flat JSON objects with primitive fields and inline string enums (`#[schemars(inline)]`). Avoid deeply nested polymorphic `oneOf`/`anyOf` wrappers that break mobile and web MCP clients.
- **Write outcome-first parameter descriptions:** State what happens to user data and call out safe defaults explicitly (for example, `sync_mode` defaults to `manual` triage in Feed; only pass `auto` when the user explicitly asks).
- **Gate optional families by config:** Hide optional tools behind feature flags (`[server] allow_secrets`, `[sources] enabled`) so disabled features add zero tokens to `tools/list`.

## 3. Security & UX Invariants

- **Never accept external credentials as tool arguments:** Tools must never take IMAP passwords or Paperless API tokens; mint a single-use Web Console `setup_link` instead.
- **Never leak raw vault secrets in browse/read outputs:** `search_items` and `get_item` return only `has_secret: bool`. Raw values require an explicit `get_secret` call, which records a `READ` audit entry.
- **Require optimistic locking and explicit confirmation:** Enforce `expected_version` on single-item mutations (and reject it on bulk `ids` or `file_id` operations), and require `confirm_share_secret: true` before sharing or moving an item that holds a secret.
- **Enforce all authorization in PostgreSQL RLS:** Application checks are defense-in-depth only; every read and write must run inside `with_user_tx` under `lifecontext_user` or `lifecontext_vault`.
