# Agent Guide - lifecontext

MCP-native playbook for AI agents connected to `lifecontext` over **Streamable HTTP MCP** (`https://<host>/mcp`). All permissions, spaces, circles, vault boundaries, and audit logs are enforced by PostgreSQL 18 Row-Level Security under the authenticated user's identity -- no direct `psql` access or local DB credentials are used.

## Connecting to lifecontext

- **Claude Code:** `claude mcp add --transport http lifecontext https://ctx.example.com/mcp`
- **Codex CLI:** `codex mcp add lifecontext --url https://ctx.example.com/mcp`
- **Web / Mobile clients** (Claude iOS/Web, Grok iOS/Web, ChatGPT, Gemini, Antigravity): add a custom remote MCP connector for `https://ctx.example.com/mcp` and sign in via OAuth 2.1 + OIDC.

---

## Core Workflow (Orient -> Search -> Inspect)

Never dump large result sets blindly. Always start narrow:

1. **Orient once per session:** Call `orient` to discover `allowed_spaces`, shared `circles` (with your role and members), `can_access_vault`, the lowercase tag `catalog`, recent items, and upcoming expirations.
2. **Search before reading:** Call `search_items` (supports weighted EN/RU stemming, `"exact phrase"`, `OR`, `-exclude`, typo fallback, browse mode by `space`/`tags` when `query` is omitted, and `expiring_within_days`) before fetching full items.
3. **Inspect selectively:** Call `get_item` for the specific item UUID to read `body`, `version`, `my_access`, `members`, `circles`, `links`, `files`, and `has_secret`.
4. **Page long documents:** If `get_item` returns `body_truncated: true`, call `get_item(id=..., body_offset=next_body_offset)` to read subsequent chunks.

---

## Writing & Enrichment Rules

- **Enrich on write for search:** Lead `body` with a crisp 1-2 line summary including key aliases (and EN/RU terms for bilingual notes). Reuse normalized lowercase tags from `orient` (`["alice", "passport"]`) rather than inventing near-duplicate tags.
- **Stable `external_key` slugs:** For recurring life documents, set a readable lowercase `external_key` slug (e.g. `alice-us-passport`, `family-health-insurance-2026`, `trip-italy-2026`) so `save_item` performs idempotent upserts across sessions without creating duplicates.
- **NEVER write raw secrets in `title` or `body`:** Never put SSNs, full passport/visa/policy numbers, PINs, or MRZ lines in `context.items`. Put safe metadata in Markdown `body` (`Last 4: 4821`) and store raw values in `vault.secrets` via `set_secret` (and fetch via `get_secret` only when the user actually needs the raw value).
- **Optimistic locking & audit reasons:** Always pass `expected_version` plus a brief `reason` on `save_item` updates, `move_item_space`, `archive_item` (single item or bulk `ids`), and `restore_item`.
- **Replaced physical documents:** When a physical document is renewed (new passport, new I-94, new insurance card), create a new item via `save_item`, link it to the previous item via `manage_item_links` (`relation: "supersedes"`), and soft-archive the old one via `archive_item`.
- **Dossiers & relationships:** Use `manage_item_links` with typed relations (`part_of`, `evidence_for`, `supersedes`, `related_to`) and an optional short `note`. Links enforce two-sided RLS (visible only if the caller can read both endpoints; writes require `write` on `from_id` and `read` on `to_id`).
- **Non-destructive history:** Restoring an older revision via `restore_item` creates `v(latest + 1)` without erasing audit history. Soft-archiving via `archive_item` is reversible; hard deletes do not exist.

---

## Access, Circles & Privacy Etiquette

- **Personal vs. circle spaces:** Personal items belong in the user's `<username>` space. Shared items belong in a circle (`family`, `home`, etc.). Effective access is `max(direct item_members, active item_circles)` where each circle link is capped by `min(circle_role, link_access)`.
- **Iron Ownership:** Item and circle `owner`s cannot demote or remove other `owner`s (self-deassign only), and the last `owner` cannot leave. Only an `owner` can move spaces, archive/restore, or modify ACLs; `write` edits content/files/secrets; `read` is strictly read-only.
- **Ask before changing permissions:**
  - NEVER call `manage_circle` or `manage_item_access` unless the user explicitly asks.
  - Always ask for confirmation before adding a new `owner`, calling `move_item_space`, or sharing an item that has `has_secret: true`.

---

## Files & Attachments

- **Inspect / download:** Call `get_file` for an attachment UUID. It returns a short-lived capability URL (`/f/<tok>`), and accepts `inline_image: true` for small raster scan previews.
- **Upload small files (`<= 1 MiB`):** Use `upload_file` directly for small text/PDF/image payloads.
- **Upload larger files (up to configured `max_blob_bytes`, default 95 MiB):** Call `create_upload_link`:
  - CLI/code agents: upload bytes via HTTP `PUT` to `raw_upload_url`.
  - Browser/mobile users: share `upload_url` so the user can upload from their device.
- **Append-only replacement convention:** To replace a scan while preserving prior versions, upload the new attachment and archive the superseded one so older scans remain recoverable.

---

## Optional Email Sources

When email sources are enabled on the server, the following tools are available:

- `list_sources`: inspect the user's configured IMAP accounts and sync status.
- `search_emails` / `get_email` / `import_email`: on-demand search, read, and selective import of emails (and attachments) into `lifecontext` items.
- `sync_source`: trigger an incremental sync for an `auto` source.
- `create_source_setup_link`: generate a secure Web Console link for the user to add or update an IMAP account. **NEVER ask the user to paste IMAP passwords or app passwords into chat.**

---

## MCP Tool Summary

| Category | Tools |
| --- | --- |
| Discovery & Read | `orient`, `search_items`, `get_item` |
| Write & Lifecycle | `save_item`, `move_item_space`, `archive_item`, `restore_item` |
| Vault Secrets | `get_secret`, `set_secret` *(hidden if `allow_secrets = false` or user lacks vault access)* |
| Files | `get_file`, `upload_file`, `create_upload_link` |
| Circles, Access & Links | `manage_circle`, `manage_item_access`, `manage_item_links` |
| Email Sources | `list_sources`, `create_source_setup_link`, `sync_source`, `search_emails`, `get_email`, `import_email` *(when `[sources] enabled = true`)* |
