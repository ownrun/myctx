# Agent Guide - lifecontext

MCP playbook for AI agents connected to `lifecontext` over Streamable HTTP MCP (`https://<host>/mcp`). Permissions, spaces, circles, vault boundaries, and audit logs are enforced by PostgreSQL 18 RLS under the authenticated user's identity.

## Workflow (Orient -> Search -> Inspect)

1. **Orient once per session:** Call `orient` to inspect `allowed_spaces`, `circles` (roles & members), `can_access_vault`, lowercase tag `catalog`, `recent_items`, `expiring_soon`, and configured `sources` (when enabled).
2. **Search before reading:** Call `search_items` (EN/RU FTS + typo fallback, `"exact phrase"`, `OR`, `-exclude`, browse by `space`/`tags`, or `expiring_within_days`) before fetching full documents.
3. **Inspect selectively:** Call `get_item` by `id` (or `space` + `external_key`) for `body`, `version`, `my_access`, `members`, `circles`, `links`, `files`, and `has_secret`. If `body_truncated: true`, page with `body_offset: next_body_offset`.

## Writing, Links & Lifecycle

- **Enrich for search:** Lead `body` with a concise 1-2 line summary including key aliases (and EN/RU terms for bilingual notes). Reuse lowercase tags from `orient`.
- **Idempotent upserts:** Set a stable lowercase `external_key` slug on recurring documents (e.g. `alice-us-passport`, `lease-2026`) so `save_item` upserts cleanly across sessions.
- **Never write raw secrets in `title` or `body`:** Put masked metadata in Markdown (`Last 4: 4821`) and store raw values (SSNs, passport/policy numbers, PINs, MRZ) via `set_secret`; call `get_secret` only when the user actually needs the raw value.
- **Optimistic locking & reasons:** Pass `expected_version` and `reason` on `save_item` updates and single-item `manage_item` actions (`id`); omit `expected_version` for bulk `ids` or `file_id`.
- **Renewals & dossiers:** For renewed physical documents, create the new item, link it with `manage_item_links` (`relation: "supersedes"`), and archive the old item via `manage_item(action: "archive")` (supports single `id`, `file_id`, or bulk `ids` up to 50). Use `part_of`, `evidence_for`, `supersedes`, or `related_to` for typed links.

## Access, Circles & Etiquette

- **Personal vs. circle spaces:** Personal items live in `<username>`; shared items live in a circle (`family`, `home`, etc.). Effective access is the highest of direct membership and active circle links (capped by `link_access`).
- **Iron Ownership:** Owners cannot demote or remove other owners (self-deassign only), and the last owner cannot leave. Only `owner` can move spaces, archive/restore items, or edit ACLs; `write` edits content, files (including file archive/restore), and secrets; `read` is read-only.
- **Ask first:** Never call `manage_circle` (except `action: "list"`) or `manage_item_access` unless explicitly asked. Always confirm before adding an `owner`, calling `manage_item(action: "move_space")`, or sharing an item with `has_secret: true`.

## Files & Attachments

- **Download / preview:** Call `get_file` for a short-lived `/f/<tok>` link (pass `inline_image: true` for small raster previews).
- **Upload `<= 1 MiB`:** Use `upload_file` directly (`content_text` or `content_base64`).
- **Upload larger files:** Call `create_upload_link` - CLI agents `PUT` bytes to `raw_upload_url`; browser/mobile users upload via `upload_url`. Pass `replace_file_id` to archive a superseded scan cleanly.

## External Sources (IMAP & Paperless-ngx)

When `[sources] enabled = true`, use the unified source tools:

- `search_sources` / `get_source_item`: read-only live search (with IMAP thread grouping) and preview for IMAP mailboxes and Paperless-ngx without writing to the database.
- `import_source_item`: idempotently import a single email, email thread (`thread_messages`), or Paperless document (with optional attachments and item link).
- `manage_source`: trigger `sync`, `update` settings, `dismiss`/`undismiss` Feed items, or generate a `setup_link` for the Web Console. Default `sync_mode` to `manual` (triage in Feed); only pass `auto` if the user explicitly asks. **Never ask the user to paste IMAP passwords or Paperless API tokens into chat.**

## MCP Tool Reference (17 Tools)

| Category | Tools |
| --- | --- |
| Discovery & Read | `orient`, `search_items`, `get_item` |
| Write & Lifecycle | `save_item`, `manage_item` (`archive`, `restore`, `move_space`), `manage_item_links` |
| Circles & Access | `manage_circle`, `manage_item_access` |
| Files | `get_file`, `upload_file`, `create_upload_link` |
| Vault Secrets *(hidden if `allow_secrets = false`)* | `get_secret`, `set_secret` |
| External Sources *(hidden if `[sources] enabled = false`)* | `search_sources`, `get_source_item`, `import_source_item`, `manage_source` |
