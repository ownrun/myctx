# Architecture

`lifecontext` pairs stock **PostgreSQL 18** (`pg_trgm` and `unaccent` only) with a stateless **Rust** server and CLI (`lifecontext`) backed by modular workspace crates (`lifecontext-core`, `lifecontext-mcp`, `lifecontext-oauth`, `lifecontext-files`, `lifecontext-sources`, and `lifecontext-console`). Every authorization boundary is enforced inside PostgreSQL via fail-closed Row-Level Security (RLS) and triggers.

## 1. 4-Role Security Model & Fail-Closed RLS

Users live in SQL tables (`context.users`) keyed by immutable UUIDv7 `id`s, so the cluster only ever needs 4 static non-superuser roles ([crates/lifecontext/sql/roles.sql](../crates/lifecontext/sql/roles.sql), printed by `lifecontext roles-sql`):

| Role | Purpose | Schema Access |
| --- | --- | --- |
| `context` | Offline owner for `migrate`, `bootstrap`, `users`, `gc-blobs`. Never used by `serve`. | Owns `context`, `vault`, `mcp`, `ingest` |
| `lifecontext_mcp` | Runtime proxy (`NOINHERIT`, `CONNECTION LIMIT 20`) used by `lifecontext serve`. | `mcp`, `ingest` only; **zero `USAGE` on `context`/`vault`** |
| `lifecontext_user` | Activated per transaction (`SET LOCAL ROLE`) for standard users. | `context` only; zero access to `vault`, `mcp`, `ingest` |
| `lifecontext_vault` | Activated per transaction for users with `can_access_vault = TRUE`. | `context` + `vault`; zero access to `mcp`, `ingest` |

- **1-RTT user transaction (`with_user_tx`):** Each authenticated request opens on `lifecontext_mcp`, verifies `enabled = TRUE` in `mcp.users_ro`, and transaction-locally sets `role` (`lifecontext_vault` or `lifecontext_user`), `lifecontext.user_id`, timeouts, and audit metadata.
- **Connection hygiene:** Pool checkout/return executes both `RESET ROLE` and `RESET ALL` (in PostgreSQL, `RESET ALL` does not reset `ROLE`).
- **Fail-closed GUC:** `context.acting_user_id()` parses `lifecontext.user_id` strictly to a UUID (never falling back to `current_user`); unset, invalid, or disabled callers see 0 rows and fail writes with `42501`.
- **O(1) boot self-check:** On startup, `lifecontext` verifies proxy isolation, capability role grants, and empty-GUC fail-closed probes before serving traffic.

## 2. Database Schemas

All primary keys use native PostgreSQL 18 `uuidv7()`.

| Schema | Key Objects |
| --- | --- |
| `context` | `users`, `items`, `circles`, `circle_members`, `item_members`, `item_circles`, `item_links`, `audit_log`, `active_items`, `admin_*` RPCs |
| `vault` | `secrets`, `secret_versions`, `files` (`blob:sha256/*`, `BYTEA <= 25 MiB`, external refs), `log_secret_read()` |
| `mcp` | `users_ro`, `user_identities`, `user_invites`, `refresh_tokens`, `oauth_clients` |
| `ingest` | Encrypted IMAP/Paperless `sources` (AES-256-GCM with immutable `aad_owner`), `imap_cursors`, `email_triage`, `audit_log` |

## 3. Circles, Ownership & Links

- **Spaces:** Personal items live in `space = <username>`; shared items live in a SQL-managed circle (`family`, `home`, etc.) with zero DDL.
- **Effective access:** `max(direct item_members role, active item_circles role)` where each circle link is capped by `min(circle_role, link_access)`.
- **Iron Ownership & Iron Admin:** Creators become `owner` (plus circle owners when `auto_co_own = true`). No owner or admin can demote or remove a peer owner/admin, and the last owner/admin cannot leave or be disabled.
- **Two-sided links:** `context.item_links` rows and their audit entries are visible only when the caller can read both endpoints; writes require `write` on `from_id` and `read` on `to_id`.

## 4. Versioning & Zero-Secret Audit

- **Linear history:** Every meaningful item update increments `version` (`v1, v2, ...`); restoring an older version creates `v(latest + 1)` without erasing history.
- **Share cutoffs:** `from_version` and `from_secret_version` hide pre-share drafts and older secret revisions; space moves redact cross-boundary payloads in `audit_log`.
- **No secret leakage:** Secret audits log key names only (never values), file audits log metadata only (never bytes), and invite/identity logs omit raw tokens and email addresses.

## 5. Search

`context.search()` blends PostgreSQL 18 signals via Reciprocal Rank Fusion over `unaccent()`-normalized `title`, `tags`, and `body`:

- **Weighted FTS (`search_tsv` GIN):** English + Russian + simple stemming (`title = A`, `tags = B`, `body = C`), websearch syntax (`"exact phrase"`, `OR`, `-exclude`), and partial-match OR fallback.
- **Exact boosts & typo fallback:** Title/tag matches boost above body matches; `pg_trgm` (`word_similarity >= 0.58`) runs only when FTS returns fewer than 3 hits.

## 6. Files & Single-DB Backups

- **Content-addressed blobs:** Uploads stream at O(1) RAM to `<blob_dir>/.tmp`, fsync and hard-link into `<blob_dir>/sha256` (`0700`) before PostgreSQL commits, and are served via short-lived redacted capability URLs (`/f/<tok>`, `/u/<tok>`).
- **Zero-lock backups:** Taking `pg_dump -Fc` at `T0` followed by `restic` over `<blob_dir>/sha256` at `T1 >= T0` ([examples/integrations/restic/backup.sh](../examples/integrations/restic/backup.sh)) captures all users, identities, ACLs, items, secrets, and blobs consistently.

## 7. Auth, OIDC & Web Console

- **OIDC Discovery & multi-alg JWKS:** Discovers OIDC metadata (SSRF-checked, no redirects) and verifies `EdDSA`, `ES256`, or `RS256` ID tokens with PKCE `S256`.
- **Broker tokens & revocation:** Issues short-lived Ed25519 Bearer JWTs (auto-managed `0600` key in `state_dir`) and rotating refresh tokens; bumping `tokens_valid_after` invalidates all JWTs and web cookies across restarts.
- **Embedded Web Console:** Svelte SPA at `/` with Content Explorer, Circles, Unified Feed (IMAP + Paperless-ngx), Auth/Sessions, `Settings -> People`, and two-step CSRF-protected `/invite/<tok>` onboarding.

## Design RFCs

- [RFC 0001: Remote MCP Server, OAuth 2.1 Broker & File Gateway](rfc/0001-remote-mcp-server.md)
- [RFC 0002: SQL-Managed Circles & Joint Ownership](rfc/0002-circles-and-item-ownership.md)
- [RFC 0003: SQL-Managed Users, Generic OIDC Discovery & Admin UI](rfc/0003-sql-users-oidc-and-admin.md)
- [RFC 0004: MCP Tool Surface, Naming & Security Rules](rfc/0004-mcp-tool-surface.md)
