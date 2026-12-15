# Architecture

`lifecontext` combines a **PostgreSQL 18** database (using built-in `pg_trgm` and `unaccent` only -- zero third-party extensions) with a stateless **Rust** server and CLI binary (`lifecontext`) backed by modular workspace library crates (`lifecontext-core`, `lifecontext-mcp` for the Streamable HTTP `/mcp` protocol, `lifecontext-oauth`, `lifecontext-files`, `lifecontext-sources`, and `lifecontext-console` for the embedded Svelte Web Console).

Every authorization boundary is enforced inside PostgreSQL 18 via fail-closed Row-Level Security (RLS) and triggers, not merely in application code.

---

## 1. 4-Role Security Model & Fail-Closed GUC RLS

Instead of creating cluster-global PostgreSQL roles for every person, `lifecontext` uses **4 static non-superuser roles** forever ([docs/roles.sql](roles.sql)):

| PostgreSQL Role | Attributes & Purpose | Schema Access |
| --- | --- | --- |
| `context` | `LOGIN NOSUPERUSER NOBYPASSRLS`. Offline schema, table, and trigger owner used only by operator CLIs (`migrate`, `bootstrap`, `users`, `gc-blobs`). Never used by `serve`. | Owns `context`, `vault`, `mcp`, `ingest` |
| `lifecontext_mcp` | `LOGIN NOINHERIT NOBYPASSRLS CONNECTION LIMIT 20`. Runtime proxy used by `lifecontext serve`. | `USAGE` on `mcp`, `ingest` ONLY; **ZERO `USAGE` on `context` AND `vault`**; `SELECT` only on `mcp.users_ro`, `mcp.user_identities`, `mcp.user_invites` |
| `lifecontext_user` | `NOLOGIN NOINHERIT NOBYPASSRLS`. Activated per transaction for standard users. | `USAGE` on `context` only; **ZERO `USAGE` on `vault`, `mcp`, `ingest`**; zero direct grants on `context.users` (`SELECT` only on fail-closed `context.user_directory` view) |
| `lifecontext_vault` | `NOLOGIN INHERIT NOBYPASSRLS`. Inherits `lifecontext_user` (`WITH INHERIT TRUE, SET FALSE`); activated per transaction for users with `can_access_vault = TRUE`. | `context` + `vault` (`secrets`, `secret_versions`, `files`); **ZERO `USAGE` on `mcp`, `ingest`** |

### Per-Request Execution (`with_user_tx`)

1. The HTTP layer authenticates the caller via a broker-issued Ed25519 Bearer JWT (`/mcp`, `/f/*`, `/u/*`) or `__Host-lc_session` cookie (Web Console) carrying the user's immutable `user_id` UUIDv7 as `sub`, verifying `enabled = TRUE` and `iat > tokens_valid_after` against `mcp.users_ro` / `mcp.user_identities`.
2. Every user-scoped database transaction opens on `lifecontext_mcp` and executes a single 1-RTT statement:
   - Verifies `u.enabled = TRUE` in `mcp.users_ro` by `u.user_id` (fails closed with `403` if missing or disabled).
   - Sets `role` transaction-locally (`is_local = true`) to `lifecontext_vault` if `u.can_access_vault` else `lifecontext_user`.
   - Sets `lifecontext.user_id` transaction-locally to `u.user_id::text` (plus `search_path`, timeouts, `lifecontext.actor`, and `lifecontext.reason`).
3. On connection release, the pool executes both `RESET ROLE` and `RESET ALL` (in PostgreSQL, `RESET ALL` does not reset `ROLE`).
4. **Fail-closed empty/invalid GUC:** `context.acting_user_id()` parses `current_setting('lifecontext.user_id', true)` into a `UUID` (returning `NULL` when unset, empty, or malformed) and never falls back to `current_user`. `context.acting_user()` resolves `acting_user_id()` to `username` only when `enabled = TRUE`. When unset, invalid, or disabled, `context.user_directory` and every RLS `SELECT` return 0 rows and every non-owner write fails closed with `42501`.
5. **O(1) boot self-check:** On startup, `lifecontext` verifies proxy isolation (zero `context`/`vault` `USAGE`), capability role grants, and runs rolled-back read/write empty-GUC probes before accepting traffic.

---

## 2. Schema Inventory

All identifiers use native PostgreSQL 18 time-ordered `UUID` (`DEFAULT uuidv7()`).

### `context` Schema (Documents, Circles, Users & Audit)

| Object | Purpose |
| --- | --- |
| `context.users` | Immutable `id UUID PRIMARY KEY DEFAULT uuidv7()`, renameable lowercase `username` slug, `display_name`, `can_access_vault`, `is_admin`, `enabled`, `tokens_valid_after`. Bidirectionally collision-checked against `context.circles.name` under an advisory lock (`pg_advisory_xact_lock`); renaming `username` automatically updates personal `context.items.space` via trigger without breaking ACLs or active sessions. |
| `context.items` | 1 doc = 1 row: `space`, `title`, Markdown `body`, lowercase `tags`, `starts_on`/`ends_on`, `external_key`, `version`, `archived_at`. |
| `context.circles` / `context.circle_members` | SQL-managed shared circles (zero superuser DDL) keyed by `(circle, user_id)` FK to `context.users(id)` with per-member `role` (`owner`, `write`, `read`), optional `auto_co_own`, and soft-archiving (`archived_at`). |
| `context.item_members` / `context.item_circles` | Per-item ownership keyed by `(item_id, user_id)` FK to `context.users(id)` (supports joint multi-ownership), direct `write`/`read` shares, 0..N circle links (with optional `read` cap), and `from_version`/`from_secret_version` history cutoffs. |
| `context.item_links` | Typed directional links between items (`from_id`, `to_id`, `relation` such as `part_of`, `evidence_for`, `supersedes`, `related_to`, optional `note`). |
| `context.audit_log` | Append-only, `SELECT`-only, RLS-protected history covering items, vault metadata, circles, ACLs, item links, users, invites, and identity links. |
| Views & RPCs | `security_invoker = true` views (`active_items`, `catalog`, `expiring_soon`, `recent_changes`, `item_versions`), fail-closed `context.user_directory` view (`id, username, display_name, enabled`), caller helpers (`whoami()`, `my_circles()`, `resolve_user_id()`, `search()`), and `SECURITY DEFINER` `context.admin_*` + `context.revoke_user_sessions` RPCs enforcing Iron Admin rules. |

### `vault` Schema (Secrets & Attachments)

| Object | Purpose |
| --- | --- |
| `vault.secrets` | 1:1 raw sensitive JSONB (`item_id`, `data`, `version`: SSNs, full passport/visa/policy numbers, MRZ). |
| `vault.secret_versions` | Append-only, `SELECT`-only revision history of `vault.secrets`, gated by `from_secret_version`. |
| `vault.files` / `vault.active_files` | 1:N attachments per item: server-owned `blob:sha256/<hex>`, inline `BYTEA <= 25 MB`, and/or external references (`paperless:doc/<id>`, `immich:asset/<uuid>`). |
| `vault.log_secret_read()` | `SECURITY DEFINER` RPC recording explicit `READ` audit events (key names only) when secrets are fetched. |

Non-vault users are blocked at two independent layers: `lifecontext_user` triggers a plan-time `42501` error on any `vault.*` table, and every `vault.*` RLS policy also enforces `context.my_can_access_vault() AND has_schema_privilege(current_user, 'vault', 'USAGE')`.

### `mcp` & `ingest` Schemas (Auth & Optional Email Sources)

| Object | Purpose |
| --- | --- |
| `mcp.users_ro` | `context`-owned read-only view exposing `(user_id, username, display_name, can_access_vault, is_admin, enabled, tokens_valid_after)` to `lifecontext_mcp` with zero `USAGE` on schema `context`. |
| `mcp.user_identities` | `(issuer, subject) -> user_id` OIDC bindings (N identities per user; never auto-linked by email). |
| `mcp.user_invites` | SHA-256 hashed single-use `/invite/<tok>` tokens bound to `user_id` with opaque `id UUID`, optional `starter_circles`, and expiry. |
| `mcp.refresh_tokens` / `mcp.oauth_clients` | Rotating OAuth 2.1 refresh tokens (bound to `user_id`, `oidc_issuer`, `oidc_subject`) and RFC 7591 DCR clients. |
| `ingest.*` | Optional per-user IMAP/Paperless sources (`sources`, `imap_cursors`, `audit_log`, `email_triage`) keyed by `owner_user_id` FK to `context.users(id)`. Credentials are encrypted with AES-256-GCM using an off-DB `LIFECONTEXT_SOURCES_KEY` with immutable `aad_owner` bound in AAD (new sources store `owner_user_id::text`; migrated legacy sources preserve their original username AAD verbatim for zero-reencryption continuity). |

---

## 3. Circles, Item Ownership & Links

- **Personal vs. circle spaces:** Personal documents live in `space = <username>`. Shared documents live in a circle (`family`, `home`, or any newly created circle) with zero DDL or migrations.
- **Effective item access:** `max(direct item_members role, active item_circles role)` where each circle link contributes `min(circle_member_role, link_access)`.
- **Iron Ownership (DB-enforced on circles & items):** Creators become `owner` (plus circle `owner`s when `auto_co_own = true`). No `owner` can demote or remove another `owner` (self-deassign only), and the last `owner` cannot leave. Only an `owner` can change `space`, archive/restore an item, or manage ACLs; `write` edits content/files/secrets; `read` is strictly read-only.
- **Iron Admin (DB-enforced in `context.admin_*`):** Admins cannot demote, disable, or unlink another co-admin, and the last enabled admin can never be demoted or disabled.
- **Two-sided privacy-safe links:** `context.item_links` rows (and their `context.audit_log` entries) are visible only when the caller has `read` on BOTH `from_id` and `to_id`; creating/deleting a link requires `write` on `from_id` and `read` on `to_id`.

---

## 4. Versioning & Tamper-Proof Audit

- **Linear item revisions (`context.items`):** Every meaningful `UPDATE` increments `version` (`v1, v2, v3...`); no-op updates are ignored. `context.audit_log` stores changed fields in `old_data` and a full snapshot in `new_data` (exposed via `context.item_versions`). Restoring an older version creates `v(latest + 1)` without erasing history.
- **Privacy-preserving history:** Sharing an item via `item_members` or `item_circles` can set `from_version` / `from_secret_version` to hide pre-share drafts and older secret revisions. Space transitions (`personal -> circle` or `circle -> personal`) redact sensitive cross-boundary payloads in `audit_log`.
- **Zero-secret audit logging:** `vault.secrets` logs changed/read JSON key names only (never values). `vault.files` logs metadata only (never binary bytes). `mcp.user_invites` logs opaque `invite_id` and status (never token hashes or raw tokens). `mcp.user_identities` logs `(issuer, subject)` only (never email addresses).

---

## 5. Search (Zero Server Magic)

`context.search()` blends built-in PostgreSQL 18 signals using Reciprocal Rank Fusion over `title`, `tags`, and `body` (`unaccent()`-normalized):

1. **Weighted FTS (`search_tsv` GIN):** English + Russian + simple stemming (`title = A`, `tags = B`, `body = C`) with length-normalized `ts_rank_cd`, websearch syntax (`"exact phrase"`, `OR`, `-exclude`), and partial-match OR fallback.
2. **Title & tag boost:** Exact title and tag matches outrank long documents mentioning a term once.
3. **Fallback typo/substring search (`pg_trgm`):** Runs only when FTS returns fewer than 3 hits (`word_similarity >= 0.58`), catching typos (`pasport` -> `passport`) without slowing normal queries.
4. **Write-time enrichment:** AI agents lead `body` with a 1-2 line summary + aliases (including EN/RU terms) and reuse normalized lowercase tags from `context.catalog`, delivering reliable conceptual and cross-lingual recall without vector workers.

---

## 6. Files, Vault & Single-DB Backups

- **Server-owned `blob_dir` (`blob:sha256/<hex>`):** Default MCP file uploads stream at O(1) RAM to `<blob_dir>/.tmp`, fsync and hard-link into `<blob_dir>/sha256` (`0700`), and commit metadata to `vault.files`. Short-lived single-purpose capability tokens serve downloads (`/f/<tok>`) and uploads (`/u/<tok>`), redacted from HTTP logs.
- **Inline `BYTEA` & external URIs:** `vault.files` also supports inline `BYTEA <= 25 MB` (magic-byte MIME detection, automatic SHA-256 checksum) and external pointers (`paperless:doc/<id>`, `immich:asset/<uuid>`).
- **Orphan GC & zero-lock backups:** Because blobs are persisted before PostgreSQL commits, taking `pg_dump -Fc` at `T0` followed by `restic` over `<blob_dir>/sha256` at `T1 >= T0` ([deploy/scripts/backup.sh](../deploy/scripts/backup.sh)) guarantees referential consistency with zero locks. Since all users and identities live in SQL tables, `pg_dump -Fc` is a complete single-database backup (recreate the 4 static roles via `docs/roles.sql` before `pg_restore` on a fresh host). Run `lifecontext gc-blobs` offline as `context` on a separate schedule from backups.

---

## 7. OIDC Discovery, OAuth 2.1 Broker & Web Console

- **Generic OIDC Discovery:** On startup and cached hourly, `lifecontext` fetches `<issuer>/.well-known/openid-configuration` (preserving path prefixes such as `/auth/v1`, `/realms/family`, or `/application/o/lifecontext`), enforces no HTTP redirects, caps responses at 256 KiB, blocks link-local SSRF targets, and optionally rewrites `(scheme, host, port)` to `internal_url` for loopback/mesh hops.
- **Multi-algorithm JWKS & client auth:** Verifies ID tokens signed with `EdDSA`, `ES256`, or `RS256` (rejecting `none`/`HS*`, non-signature keys, and `alg` mismatches), validates `iss`, `aud`, multi-`aud` `azp`, `exp`, `nbf`, and `nonce`, and supports both public PKCE `S256` and confidential `client_secret` (`client_secret_basic` / `client_secret_post`) providers.
- **Auto-managed JWT signing key:** When `LIFECONTEXT_OAUTH_SIGNING_KEY(_FILE)` is omitted, `lifecontext serve` atomically generates a `0600` PKCS#8 Ed25519 key at `<server.state_dir>/oauth_ed25519.pem` on first boot.
- **Persistent revocation:** Setting `context.users.tokens_valid_after` (via Web Console "Sign out everywhere", user disable, or CLI `revoke`) immediately invalidates all prior Bearer JWTs and web session cookies across server restarts alongside revoking `mcp.refresh_tokens`.
- **Web Console & `/invite/<tok>` onboarding:** Embedded Svelte SPA served at `/` with Content Explorer, Circles, Auth/Sessions, optional Email Sources, and (for admins when `[admin] web_ui_enabled = true`) `Settings -> People`. Invite acceptance uses a two-step `GET /invite/{token}` + double-CSRF `POST /invite/accept` + OIDC login flow (`Referrer-Policy: no-referrer`, `/invite/[REDACTED]` log scrubbing) to bind `(issuer, subject)` without manual `sub` copy-pasting.

For deep protocol and schema specifications, see [RFC 0001](rfc/0001-remote-mcp-server.md), [RFC 0002](rfc/0002-circles-and-item-ownership.md), and [RFC 0003](rfc/0003-sql-users-oidc-and-admin.md).
