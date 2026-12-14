# Architecture

`lifecontext` keeps all state and security inside **stock PostgreSQL 18** (`pg_trgm` + `unaccent` only - no API server, no compiled extensions, no embedding daemons).

## 1. Data Model (4 Tables, Zero Lookup Tables)

| Table | Purpose |
| --- | --- |
| `context.items` | Searchable Markdown docs (1 doc = 1 row): `space`, `title`, `body`, `tags`, `starts_on`/`ends_on`, `external_key`, `version`, `archived_at`. |
| `context.audit_log` | Append-only, RLS-protected history (`SELECT`-only for app roles). |
| `vault.secrets` | 1:1 sensitive `JSONB` (SSNs, full passport/visa/policy numbers, MRZ). |
| `vault.files` | 1:N document scans, photos (`BYTEA <= 25 MB`), and/or external references. |

- **IDs:** native PostgreSQL 18 `UUID` (`DEFAULT uuidv7()`) - time-ordered, 16-byte fixed width, zero custom types.
- **No lookup tables:** people and topics live in normalized lowercase `tags` (`ARRAY['alice', 'passport']`), summarized live by `context.catalog`.
- **Views (`security_invoker = true`):** `context.active_items`, `context.catalog`, `context.expiring_soon`, `context.recent_changes`, `context.item_versions`, `vault.active_files`, plus `context.whoami()`.

## 2. Spaces & Row-Level Security

Visibility is controlled by a single column (`context.items.space`) enforced by PostgreSQL RLS against `space_<name>` group roles:

- **`family`** - shared household context (passports, medical, insurance, travel, house notes).
- **`<user>`** (e.g. `alice`, `bob`) - strictly private per-user context so one person's notes never pollute another person's agent context.
- **Zero-DDL extensibility:** add new spaces (e.g. `parents`, `kid1`) anytime by creating a `space_<name>` Postgres role and granting it to members - no schema migrations required.
- **Vault separation:** `vault.secrets` and `vault.files` inherit parent item RLS. Roles without `USAGE ON SCHEMA vault` (e.g. a kid or limited agent) cannot read vault tables **or** vault rows in `context.audit_log`.

## 3. Versioning & Audit

- **`context.items` (Google Docs-style linear revisions):**
  - Every meaningful `UPDATE` auto-increments `version` (`v1, v2, v3...`); no-op updates are ignored.
  - `context.audit_log` records `old_data` (diff-only) and `new_data` (full item snapshot), exposed as typed rows in `context.item_versions`.
  - Restoring an older version is a plain `UPDATE ... FROM context.item_versions` - creates `v(latest + 1)` without erasing history.
  - Space transitions protect privacy: `personal -> family` redacts pre-share `old_data`; `family -> personal` redacts `new_data`.
- **`vault.files` (append-only convention):**
  - `audit_log` logs metadata only (`file_id`, `filename`, `mime_type`, `external_uri`, `size_bytes`, `checksum`, `archived_at`) - never `BYTEA` bytes.
  - To replace a scan while keeping history, soft-archive the old row (`archived_at = now()`) and `INSERT` the replacement.
- **`vault.secrets`:**
  - `audit_log` logs changed JSON key names only - never old or new secret values.

## 4. Search (Zero Server Magic)

`context.search()` combines built-in PostgreSQL 18 signals via Reciprocal Rank Fusion over `title`, `tags`, and `body` (`unaccent()`-normalized):

1. **Weighted FTS (`search_tsv` GIN):** English + Russian + simple stemming (`title = A`, `tags = B`, `body = C`) with length-normalized `ts_rank_cd`, websearch syntax (`"exact phrase"`, `OR`, `-exclude`), and partial-match OR fallback.
2. **Title & tag boost:** ensures exact title/tag matches outrank long documents mentioning a term once.
3. **Fallback typo/substring search (`pg_trgm`):** runs only when FTS returns fewer than 3 hits (`word_similarity >= 0.58`), catching typos (`pasport` -> `passport`) without slowing down normal queries.
4. **Enrich on write (instead of RAG/embeddings):** agents lead `body` with a 1-2 line summary + aliases (including EN/RU terms) and tag consistently from `context.catalog`. This keeps conceptual & cross-lingual recall deterministic and human-editable with zero vector workers.

Because agents only call `context.search()`, swapping the backend later (e.g. ParadeDB `pg_search` or `pgvector`) is a single non-breaking migration.

## 5. Files & External References

`vault.files` supports **inline blobs, external references, or both** (`CHECK (data IS NOT NULL OR external_uri IS NOT NULL)`):

- **Inline `BYTEA <= 25 MB`:** best for critical agent-readable scans (passports, visas, green cards, insurance cards). One Postgres credential + one RLS boundary + atomic `pg_dump` backups; Postgres TOAST stores bytes out-of-line.
- **External `external_uri`:** best for bulky/human-only media (Paperless archives, Immich photo albums) or provenance:
  - `paperless:doc/<id>` (store Paperless's MD5 in `checksum` so links survive Paperless rebuilds)
  - `immich:asset/<uuid>` / `immich:album/<uuid>`
- **MIME & checksum hygiene:** `mime_type` is validated (`type/subtype`) and auto-detected from magic bytes for PDF, JPEG, PNG, GIF, WebP, and HEIC when omitted; `checksum` auto-computes `sha256` for inline data.
- **Safe listing:** agents always query `vault.active_files` (omits `data`) and extract a single blob only when needed.
