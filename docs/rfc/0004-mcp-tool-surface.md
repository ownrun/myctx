# RFC 0004: MCP Tool Surface, Naming & Security Rules

- **RFC:** 0004
- **Status:** Implemented
- **Date:** 2026-12-14
- **Applies to:** `crates/lifecontext-mcp/src/{lib,schema,tools}.rs`, `InitializeResult.instructions`

---

## 1. Motivation

Early iterations of `/mcp` grew organically to 21 tools (~30.8 KB / ~7.7K tokens in `tools/list`), splitting single-verb actions (`archive_item`, `restore_item`, `move_item_space`) and IMAP-only tools (`list_sources`, `search_emails`, `get_email`, `import_email`, `sync_source`, `create_source_setup_link`) into separate tool definitions. Mobile and web AI clients pay that schema cost on every turn, and verb sprawl degrades tool selection accuracy.

This RFC codifies the consolidated 17-tool surface (~16.8 KB, -45.6%) and the naming, schema-budget, and security rules that all future MCP tool changes must follow.

## 2. Tool Inventory (17 Tools)

| Category | Visibility | Tools |
| --- | --- | --- |
| Discovery & Read | Always | `orient`, `search_items`, `get_item` |
| Write & Lifecycle | Always | `save_item`, `manage_item` (`archive`, `restore`, `move_space`), `manage_item_links` (`link`, `unlink`) |
| Circles & Access | Always | `manage_circle` (`list`, `create`, `update`, `archive`, `restore`, `invite`, `set_role`, `remove`, `leave`), `manage_item_access` (`add_member`, `set_member_role`, `remove_member`, `leave`, `link_circle`, `set_circle_access`, `unlink_circle`) |
| Files | Always | `get_file`, `upload_file` (`<= 1 MiB`), `create_upload_link` |
| Vault Secrets | `[server] allow_secrets = true` | `get_secret`, `set_secret` |
| External Sources (IMAP & Paperless-ngx) | `[sources] enabled = true` | `search_sources`, `get_source_item`, `import_source_item`, `manage_source` (`setup_link`, `sync`, `update`, `dismiss`, `undismiss`) |

## 3. Naming Rules (`<verb>_<noun>`, lowercase `snake_case`)

| Pattern | Rule | Examples |
| --- | --- | --- |
| `orient` | Single session-bootstrap call. Fold small read-only summaries (such as configured `sources`) here instead of adding `list_*` tools. | `orient` |
| `search_<domain>` | Read-only query or browse over a collection. | `search_items`, `search_sources` |
| `get_<entity>` | Fetch a single item, file capability link, secret, or external source preview. | `get_item`, `get_file`, `get_secret`, `get_source_item` |
| `save_<entity>` / `set_<entity>` | Create, idempotent upsert, or update state. | `save_item`, `set_secret` |
| `upload_<entity>` / `import_<entity>` | Ingest bytes or external items into the database/blob store. | `upload_file`, `import_source_item` |
| `manage_<domain>` | Group lifecycle or administrative actions behind an `action` enum instead of adding separate `archive_*`, `restore_*`, `move_*`, or `dismiss_*` tools. | `manage_item`, `manage_item_links`, `manage_circle`, `manage_item_access`, `manage_source` |
| `create_<kind>_link` | Mint short-lived out-of-band browser/streaming links (or expose `setup_link` under `manage_<domain>`). | `create_upload_link`, `manage_source(action: "setup_link")` |

## 4. Schema & Token-Budget Rules

- **CI-enforced budgets:** Full serialized `tools/list` JSON must remain under **`18,000` bytes**, and `SERVER_INSTRUCTIONS` (`InitializeResult.instructions`) must remain under **`1,600` bytes** (verified by unit tests in `crates/lifecontext-mcp/src/lib.rs`).
- **Flat primitive schemas:** Use flat JSON objects with primitive fields and inline string enums (`#[schemars(inline)]`). Avoid nested polymorphic `oneOf`/`anyOf` wrappers that break mobile and web MCP clients.
- **Outcome-first docstrings:** State what happens to user data and safe defaults explicitly (for example, `manage_source.sync_mode` defaults to `manual` triage in Feed; only pass `auto` when the user explicitly requests it).
- **Config-gated visibility:** Hide optional tool families when their feature flag is off so disabled features consume zero context tokens.

## 5. Security & UX Invariants

- **Never accept external credentials as tool arguments:** Tools must never take IMAP passwords or Paperless API tokens; mint a single-use Web Console `setup_link` instead.
- **Never leak raw vault secrets in browse/read outputs:** `search_items` and `get_item` return only `has_secret: bool` (resolved via `context.item_has_secret(id)` without requiring `vault:read`). Raw values require an explicit `get_secret` call, which logs a `READ` audit entry.
- **Optimistic locking & confirmation:** Require `expected_version` on `save_item` updates and single-item `manage_item` actions (`id`), reject `expected_version` on bulk `ids` or `file_id` operations, and require `confirm_share_secret: true` before moving or sharing an item with a secret.
- **Database-enforced scoped authorization:** Every tool handler enforces its required canonical `AuthScope` set (returning structured `INSUFFICIENT_SCOPE` with `required_scopes` on missing grantable scopes) and runs inside `with_user_tx` with `lifecontext.scopes` and `lifecontext.credential_id` bound as transaction-local GUCs under `lifecontext_user` or `lifecontext_vault`. Vault tools (`get_file`, `upload_file`, `create_upload_link`, `get_secret`, `set_secret`) resolve parent metadata via `context.vault_parent_item_meta` so `vault:*`-only tokens work without `context:read`, and `orient` reports caller `effective_scopes`, `can_read_vault`, and `can_write_vault` derived from the active token scopes (omitting `sources` unless `sources:read` is held).
