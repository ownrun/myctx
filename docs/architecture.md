# Architecture

`lifecontext` pairs stock **PostgreSQL 18** (`pg_trgm` and `unaccent` only) with a stateless **Rust** server and CLI (`lifecontext`) organized into modular workspace crates (see [Cargo.toml](../Cargo.toml)). Every authorization boundary is enforced inside PostgreSQL via fail-closed Row-Level Security (RLS) and triggers.

## 1. Role Separation & Fail-Closed RLS

Users live in SQL tables (`context.users`) keyed by immutable UUIDv7 `id`s, so the cluster only needs static non-superuser roles defined in [crates/lifecontext/sql/roles.sql](../crates/lifecontext/sql/roles.sql) (printed by `lifecontext roles-sql`):

| Role | Boundary | Schema Access |
| --- | --- | --- |
| `context` | Offline schema owner and admin CLI operations. Never used by `serve`. | Owns `context`, `vault`, `mcp`, `ingest` |
| `lifecontext_mcp` | Runtime proxy (`NOINHERIT`) used by `lifecontext serve`. | `mcp`, `ingest` only; **zero `USAGE` on `context`/`vault`** |
| `lifecontext_user` | Activated per transaction (`SET LOCAL ROLE`) for standard users. | `context` only; zero access to `vault`, `mcp`, `ingest` |
| `lifecontext_vault` | Activated per transaction for users with `can_access_vault = TRUE`. | `context` + `vault`; zero access to `mcp`, `ingest` |

- **1-RTT user transaction (`with_user_tx`):** Each authenticated request opens on `lifecontext_mcp`, verifies `enabled = TRUE` in `mcp.users_ro`, and transaction-locally sets `role` (`lifecontext_vault` or `lifecontext_user`), `lifecontext.user_id`, timeouts, and audit metadata.
- **Connection hygiene:** Pool checkout/return executes both `RESET ROLE` and `RESET ALL` (in PostgreSQL, `RESET ALL` does not reset `ROLE`).
- **Fail-closed GUC:** `context.acting_user_id()` parses `lifecontext.user_id` strictly to a UUID (never falling back to `current_user`); unset, invalid, or disabled callers see 0 rows and fail writes with `42501`.
- **O(1) boot self-check:** On startup, `lifecontext` verifies proxy isolation, capability role grants, and empty-GUC fail-closed probes before serving traffic.

## 2. Database Schemas

All primary keys use native PostgreSQL 18 `uuidv7()`. Exact tables, policies, and size limits live in [migrations/](../migrations/).

| Schema | Responsibility |
| --- | --- |
| `context` | Users, versioned items, SQL-managed circles, item ACLs, links, search, and audit log |
| `vault` | Versioned secrets, file metadata and storage references, and audited secret-read logging |
| `mcp` | Auth lookup views, OIDC identities, invites, OAuth clients, and rotating refresh tokens |
| `ingest` | Encrypted external source credentials (AES-256-GCM with immutable `aad_owner`), sync cursors, and triage state |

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

- **Weighted FTS (`search_tsv` GIN):** Multilingual + simple stemming (`title`, `tags`, `body`), websearch syntax (`"exact phrase"`, `OR`, `-exclude`), and partial-match fallback.
- **Exact boosts & typo fallback:** Title and tag matches boost above body matches; `pg_trgm` trigram similarity runs as a fallback when full-text search returns sparse hits.

## 6. Files & Single-DB Backups

- **Content-addressed blobs:** Uploads stream at O(1) RAM to `<blob_dir>/.tmp`, fsync and hard-link into `<blob_dir>/sha256` before PostgreSQL commits, and are served via short-lived redacted capability URLs (`/f/<tok>`, `/u/<tok>`).
- **Zero-lock backups:** Taking `pg_dump -Fc` at `T0` followed by `restic` over `<blob_dir>/sha256` at `T1 >= T0` ([examples/integrations/restic/backup.sh](../examples/integrations/restic/backup.sh)) captures all users, identities, ACLs, items, secrets, and blobs consistently.

## 7. Auth, OIDC & Web Console

- **OIDC Discovery & multi-alg JWKS:** Discovers OIDC metadata (SSRF-checked, no redirects) and verifies `EdDSA`, `ES256`, or `RS256` ID tokens with PKCE `S256`.
- **Broker tokens & revocation:** Issues short-lived Ed25519 Bearer JWTs (auto-managed signing key in `state_dir`) and rotating refresh tokens; bumping `tokens_valid_after` invalidates all JWTs and web cookies across restarts.
- **Embedded Web Console:** Svelte SPA at `/` for browsing, editing, sharing, source triage, onboarding, and account settings.

## Design RFCs

Design decisions and protocol contracts live in [docs/rfc/](rfc/).
