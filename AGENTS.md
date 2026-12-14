# Agent Guide - lifecontext

Direct-SQL guide for AI agents querying PostgreSQL 18 under a per-user role (e.g. `alice`, `bob`).

## Schema

| Object | Role & Behavior |
| --- | --- |
| `context.items` | 1 doc = 1 row (`space`, `title`, Markdown `body`, lowercase `tags`, `starts_on`/`ends_on`, `external_key`, `version`, `archived_at`). Active rows have `archived_at IS NULL`. Meaningful `UPDATE`s auto-increment `version`; no-ops are ignored. |
| `context.circles` / `context.circle_members` | SQL-managed shared circles (zero superuser DDL) with per-member `role` (`owner`, `write`, `read`) and optional `auto_co_own` (stamps current circle owners as joint doc owners). Soft-archive only (`archived_at`). |
| `context.item_members` / `context.item_circles` | Per-document ownership (`owner` - supports joint multi-ownership), direct `write`/`read` shares, and 0..N circle links (with optional `read` cap). `from_version`/`from_secret_version` hide pre-share drafts & secret history. |
| `context.item_links` | Typed directional links between items (`from_id`, `to_id`, `relation` e.g. `part_of`/`evidence_for`/`supersedes`/`related_to`, optional `note`). Two-sided privacy-safe RLS: visible in `item_links` and `audit_log` only if caller can read both endpoints; writes require `write` on `from_id` and `read` on `to_id`. |
| `context.audit_log` | Append-only, `SELECT`-only history with RLS. `old_data` = changed fields only; `new_data` = full snapshot (exposed via `context.item_versions`). Space promotions redact pre-share data. Never logs secret values or file bytes. |
| `vault.secrets` / `vault.secret_versions` | 1:1 raw sensitive JSONB (`item_id`, `data`, `version`: SSNs, full passport/visa/policy numbers, MRZ) + append-only `SELECT`-only version history (`vault.secret_versions`). Enforces `read` vs `write` item ACL; audit logs key names only (`READ` audited via `vault.log_secret_read`). |
| `vault.files` | 1:N attachments per item: inline `BYTEA <= 25 MB` and/or `external_uri` (`blob:sha256/<hex>`, `paperless:doc/<id>`, `immich:asset/<uuid>`). Enforces `read` vs `write` item ACL. Always list via **`vault.active_files`** (omits `data`). |

- **Access Model (Circles & Direct Ownership):** Personal docs live in `<user>` (`space = current_user`); shared circles (e.g. `family`, `home`, or new user-created circles) need zero superuser DDL. Effective access = `max(direct item_members, active item_circles)` capped by `min(circle_role, link_access)`.
- **Iron Ownership Rules (DB-enforced on circles & docs):** Creator becomes `owner` (plus circle `owner`s when `auto_co_own = true`). No `owner` can demote/remove another `owner` (self-deassign only), and the last `owner` cannot leave. Only an `owner` can change `space`, archive/restore an item, or manage ACLs; `write` can edit content/files/secrets; `read` is strictly read-only.
- **Tags:** lowercase labels for both people and topics (`ARRAY['alice', 'passport']`); check `context.catalog` first to reuse tags.
- **Versioning:**
  - *Edits:* normal `UPDATE` (add `AND version = <n>` for optimistic locking); restore via `UPDATE ... FROM context.item_versions` (creates `v(latest + 1)` without erasing history).
  - *Replaced physical docs* (renewed passport, new I-94): `INSERT` a new item and soft-archive the old one.
  - *Replaced files:* treat `vault.files` as append-only - soft-archive the old row (`archived_at = now()`) and `INSERT` the replacement so old scans stay recoverable.

## Rules

- **Enrich on write for search.** Start `body` with a crisp 1-2 line summary including key aliases (and EN/RU terms for bilingual notes), and tag consistently from `context.catalog`. This gives reliable conceptual and cross-lingual recall in plain SQL without server-side embeddings.
- **Stable `external_key` slugs.** For recurring life docs, set a readable lowercase `external_key` slug (e.g. `alice-us-passport`, `family-health-insurance-2026`, `trip-italy-2026`) so upserts stay idempotent across sessions without creating duplicates.
- **No raw secrets in `context.items`.** Put safe metadata in Markdown `body` (`Last 4: 4821`) and full numbers in `vault.secrets`.
- **Two statements for item + secret.** Inside `BEGIN ... COMMIT`, run `INSERT INTO context.items` and `INSERT INTO vault.secrets` separately (a single `WITH` CTE fails RLS snapshot visibility).
- **Use `psql -x`** for multiline `body` reads; never `SELECT * FROM vault.files` (dumps `BYTEA` hex).
- **No DDL, no hard `DELETE`.** Soft-archive with `archived_at = now()`.
- **Set audit context before writes (recommended):**
  ```sql
  SET LOCAL lifecontext.actor  = 'claude-code';
  SET LOCAL lifecontext.reason = 'Short reason for change';
  ```

## Read Workflow (Orient -> Search -> Inspect)

Avoid dumping whole tables. Always start narrow:

```sql
-- 1. Orient
SELECT * FROM context.whoami();
SELECT * FROM context.my_circles();
SELECT * FROM context.catalog;
SELECT id, space, title, tags, version, updated_at
FROM context.active_items ORDER BY updated_at DESC LIMIT 30;

-- 2. Search (weighted EN + RU FTS, "phrase" / OR / -exclude, partial + fallback typo fuzzy)
SELECT id, space, title, snippet, tags, external_key, ends_on, version, score, match_type
FROM context.search('alice passport 4821');

SELECT id, title, snippet, tags, version, updated_at, score
FROM context.search(p_query => 'incident scaling', p_space => 'alice', p_tags => ARRAY['story'], p_limit => 10);

SELECT id, space, title, tags, external_key, ends_on
FROM context.search(p_space => 'family', p_tags => ARRAY['kid1']); -- browse mode

-- 3. Inspect item, secrets (only if asked), files, expirations, and history
SELECT * FROM context.active_items WHERE id = '<item_uuid>';

SELECT i.title, i.ends_on, s.data AS secret
FROM context.active_items i JOIN vault.secrets s ON s.item_id = i.id
WHERE i.id = '<item_uuid>';

SELECT id, filename, description, mime_type, external_uri, has_data, size_bytes, checksum
FROM vault.active_files WHERE item_id = '<item_uuid>' ORDER BY created_at;

-- Extract a single inline file (check mime_type first):
-- psql "$LIFECONTEXT_URL" -Atc "SELECT encode(data, 'base64') FROM vault.files WHERE id = '<file_uuid>'" | base64 -d > /tmp/scan.pdf

SELECT * FROM context.expiring_soon WHERE days_left <= 365;

SELECT audit_id, changed_at, table_name, action, item_version, space, item_title,
       changed_by, actor_app, change_reason, changed_fields, old_data
FROM context.recent_changes LIMIT 20;

SELECT version, changed_at, changed_by, actor_app, change_reason, changed_fields
FROM context.item_versions WHERE item_id = '<item_uuid>' ORDER BY version DESC;

SELECT version, title, body, tags
FROM context.item_versions WHERE item_id = '<item_uuid>' AND version IN (2, 3) ORDER BY version;
```

## Write Patterns

```sql
-- Restore an older version non-destructively (creates v(latest + 1))
UPDATE context.items i
SET title = v.title, body = v.body, tags = v.tags,
    starts_on = v.starts_on, ends_on = v.ends_on, archived_at = NULL
FROM context.item_versions v
WHERE i.id = '<item_uuid>' AND v.item_id = i.id AND v.version = 1;

-- Idempotent upsert via stable lowercase external_key slug (or source key like google_doc:<id>)
INSERT INTO context.items (space, tags, title, body, external_key)
VALUES ('family', ARRAY['travel', 'italy', '2026'], 'Italy 2026 Trip', E'Source: ...\n\n...', 'trip-italy-2026')
ON CONFLICT (space, external_key) WHERE external_key IS NOT NULL AND archived_at IS NULL
DO UPDATE SET tags = EXCLUDED.tags, title = EXCLUDED.title, body = EXCLUDED.body;

-- Attach external Paperless / Immich reference (no binary in Postgres)
INSERT INTO vault.files (item_id, filename, description, mime_type, external_uri, checksum)
VALUES ('<item_uuid>', 'passport.pdf', 'Paperless scan', 'application/pdf', 'paperless:doc/142', '<paperless_md5>');

-- Link two items idempotently (e.g. dossier evidence or renewed physical doc chain)
INSERT INTO context.item_links (from_id, to_id, relation, note)
VALUES ('<from_uuid>', '<to_uuid>', 'evidence_for', 'Joint lease exhibit A')
ON CONFLICT (from_id, to_id, relation) DO UPDATE SET note = EXCLUDED.note;

-- Promote personal item to family / soft-archive
UPDATE context.items SET space = 'family' WHERE id = '<item_uuid>';
UPDATE context.items SET archived_at = now() WHERE id = '<item_uuid>';
```
