---
name: lifecontext
description: Query, organize, and safely update personal and family records, vault secrets, file scans, circles, and triaged IMAP or Paperless-ngx items through a connected lifecontext MCP server.
---

# lifecontext MCP Playbook

Use this skill whenever working with a connected `lifecontext` remote MCP server (`https://<host>/mcp`). All spaces, circles, vault boundaries, and audit logs are enforced by PostgreSQL 18 Row-Level Security under the signed-in user's identity.

## 1. Workflow (Orient -> Search -> Inspect)

1. **Orient once per session:** Call `orient` to learn `allowed_spaces`, `circles` (roles and members), `can_access_vault`, the lowercase tag `catalog`, `recent_items`, `expiring_soon`, and configured `sources`.
2. **Search before reading:** Call `search_items` (EN/RU FTS + typo fallback, `"exact phrase"`, `OR`, `-exclude`, browse by `space`/`tags`, or `expiring_within_days`) instead of fetching items blindly.
3. **Inspect selectively:** Call `get_item` by `id` (or `space` + `external_key`) for `body`, `version`, `my_access`, `members`, `circles`, `links`, `files`, and `has_secret`. If `body_truncated: true`, page with `body_offset: next_body_offset`.

## 2. Writing, Secrets & Lifecycle

- **Enrich for search:** Start `body` with a crisp 1-2 line summary including key aliases (and bilingual terms when relevant). Reuse lowercase tags from `orient`.
- **Idempotent upserts:** Set a stable lowercase `external_key` slug on recurring records (e.g. `alice-us-passport`, `lease-2026`) so `save_item` updates cleanly without duplicates.
- **Never put raw secrets in `title` or `body`:** Store masked metadata in Markdown (`Last 4: 4821`) and raw sensitive values (SSNs, passport/visa/policy numbers, PINs, MRZ) via `set_secret`. Call `get_secret` only when the user actually needs the raw value.
- **Optimistic locking & reasons:** Pass `expected_version` and a brief `reason` on `save_item` updates and single-item `manage_item` actions (`id`); omit `expected_version` for bulk `ids` or `file_id`.
- **Renewals & dossiers:** When a physical document is renewed, create the new item, link it to the old one via `manage_item_links` (`relation: "supersedes"`), and archive the old item via `manage_item(action: "archive")`. Use `part_of`, `evidence_for`, `supersedes`, or `related_to` for typed links.

## 3. Access, Circles & Etiquette

- **Spaces & effective access:** Personal records live in `<username>`; shared records live in a circle (`family`, `home`, etc.). Effective access is the highest of direct membership and active circle links (capped by `link_access`).
- **Iron Ownership:** Owners cannot demote or remove other owners (self-deassign only), and the last owner cannot leave. Only `owner` can move spaces, archive/restore items, or edit ACLs; `write` edits content, files (including file archive/restore), and secrets; `read` is read-only.
- **Ask first:** Never call `manage_circle` (except `action: "list"`) or `manage_item_access` unless explicitly asked. Always confirm before adding an `owner`, calling `manage_item(action: "move_space")`, or sharing an item with `has_secret: true` (requires `confirm_share_secret: true`).

## 4. Files & External Sources

- **Files:** Use `get_file` for a short-lived `/f/<tok>` download link (`inline_image: true` for small raster previews). Use `upload_file` for files `<= 1 MiB` and `create_upload_link` for larger files (`raw_upload_url` for CLI `PUT`, `upload_url` for browser/mobile; pass `replace_file_id` to replace an old scan).
- **IMAP & Paperless-ngx (`[sources] enabled = true`):**
  - `search_sources` and `get_source_item`: read-only live search (with IMAP thread grouping) and preview with zero DB writes.
  - `import_source_item`: idempotent import for a single email, email thread (`thread_messages`), or Paperless document (with optional attachments and item link).
  - `manage_source`: `sync`, `update`, `dismiss`/`undismiss`, or mint a single-use Web Console `setup_link`. Always default `sync_mode` to `manual` (triage in Feed); only pass `auto` when the user explicitly requests it. **Never ask the user to paste IMAP passwords or Paperless API tokens into chat.**

## 5. Tool Reference (17 Tools)

| Category | Tools |
| --- | --- |
| Discovery & Read | `orient`, `search_items`, `get_item` |
| Write & Lifecycle | `save_item`, `manage_item` (`archive`, `restore`, `move_space`), `manage_item_links` |
| Circles & Access | `manage_circle`, `manage_item_access` |
| Files | `get_file`, `upload_file`, `create_upload_link` |
| Vault Secrets *(when enabled)* | `get_secret`, `set_secret` |
| External Sources *(when enabled)* | `search_sources`, `get_source_item`, `import_source_item`, `manage_source` |
