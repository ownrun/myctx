# RFC 0007: External OAuth 2.1 AS, Scope-Gated RLS & Zero-Runtime-Admin Architecture

- **RFC:** 0007
- **Status:** Accepted (Target Architecture)
- **Date:** 2026-12-15
- **Supersedes:** Built-in OAuth 2.1 broker sections of [RFC 0001](0001-remote-mcp-server.md); runtime admin and `can_access_vault` sections of [RFC 0003](0003-sql-users-oidc-and-admin.md)
- **Applies to:** `migrations/`, `crates/lifecontext-core/`, `crates/lifecontext-oauth/`, `crates/lifecontext-files/`, `crates/lifecontext-mcp/`, `crates/lifecontext-console/`, `crates/lifecontext/`, `examples/`

---

## 1. Motivation

Earlier iterations of `lifecontext` embedded a custom OAuth 2.1 Authorization Server (issuing self-signed Ed25519 JWTs and managing DCR/refresh tokens), exposed a runtime administrator role (`is_admin`, `/api/admin/*`, `Settings -> People`), and gated `vault.*` access on a persistent per-user boolean (`can_access_vault`) rather than delegated token scopes.

That split created avoidable security surface and operational friction:

1. **Duplicate OAuth 2.1 stack:** Modern self-hosted and managed identity providers (such as Rauthy, Keycloak, Auth0, and WorkOS) already implement OAuth 2.1, PKCE, RFC 8707 resource indicators, CIMD/DCR, passkeys, and group administration.
2. **Publicly exposed runtime admin:** Keeping user/role administration on a public internet-facing service enlarges the blast radius compared to delegating identity administration to a private IdP admin surface and database administration to the offline `context` owner CLI.
3. **Coarse database authorization:** Selecting `lifecontext_vault` from a static user boolean rather than verified credential scopes leaves OAuth scopes unenforced inside PostgreSQL RLS and exposes `context.*` tables through `lifecontext_vault -> lifecontext_user` role inheritance unless constrained by `RESTRICTIVE` policies.
4. **Ephemeral Console & audit state:** In-memory session revocation, hard one-hour Console cookies, and `[sources].enabled`-gated auth audit hurt day-to-day usability and multi-replica reliability.

This RFC defines the streamlined four-layer authentication and authorization model that replaces those legacy mechanisms cleanly.

---

## 2. Responsibility Boundary

`lifecontext` delegates authentication and OAuth issuance to an external MCP-capable OAuth 2.1 Authorization Server / OIDC Identity Provider (a hard runtime dependency alongside PostgreSQL 18) and separates responsibilities across four layers:

```text
+-----------------------------------------------------------------------+
| 1. External MCP-Capable OAuth 2.1 AS + OIDC IdP                       |
|    Human AuthN (passkeys/MFA), delegated consent, OAuth 2.1 grants,   |
|    CIMD/DCR client management, user/group administration              |
+-----------------------------------+-----------------------------------+
                                    |
        Bearer JWT (RFC 8707 aud)   |   OIDC Auth Code + PKCE S256
                  +-----------------+-----------------+
                  v                                   v
+-----------------------------------------------------------------------+
| 2. lifecontext Runtime (Pure RFC 9728 RS + Thin OIDC Console BFF)     |
|    - /mcp: validates external-AS JWTs (JWKS, iss, aud, exp/nbf/iat,   |
|      tokens_valid_after, scopes, continuing eligibility)              |
|    - Web Console: OIDC RP -> durable sliding DB-backed BFF cookie     |
|    - File Gateway (/f/*, /u/*): short-lived scoped capabilities       |
|    - Zero built-in AS, zero local passkey IdP, zero runtime admin     |
+-----------------------------------+-----------------------------------+
                                    | with_user_tx(user_id, scopes, ...)
                                    v
+-----------------------------------------------------------------------+
| 3. PostgreSQL 18 (Static Roles + PERMISSIVE & RESTRICTIVE RLS)        |
|    Immutable UUIDv7 context.users.id, personal space + circles +      |
|    item ACLs, scope-gated lifecontext_vault, append-only audit        |
+-----------------------------------------------------------------------+

+-----------------------------------------------------------------------+
| 4. Offline Administration (Strictly Off Public Internet)              |
|    - Private IdP Admin UI (e.g., Tailscale-only split-horizon DNS)    |
|    - Offline `lifecontext` CLI as DB owner `context` (`--help`)       |
+-----------------------------------------------------------------------+
```

### Explicit Deletions

- **Built-in OAuth 2.1 AS:** Removes `/.well-known/oauth-authorization-server`, `/oauth/authorize`, `/oauth/consent`, `/oauth/token`, `/oauth/revoke`, `/oauth/register`, `mcp.refresh_tokens`, `mcp.oauth_clients`, and `oauth_ed25519.pem`.
- **Runtime Admin:** Removes `context.users.is_admin`, `context.my_is_admin()`, `context.admin_*` RPCs, `/api/admin/*`, `Settings -> People`, and `lifecontext bootstrap`. Every runtime user is a flat peer isolated strictly by PostgreSQL RLS.
- **Persistent Vault Boolean:** Removes `context.users.can_access_vault` and `context.my_can_access_vault()`. Vault access is controlled strictly by delegated token scopes, `[server] allow_secrets`, and per-item PostgreSQL RLS.
- **Legacy Config Aliases:** Removes flat `rauthy_*` aliases, `[admin]`, `[sources].session_ttl_secs`, `auto_provision*` flags, `LIFECONTEXT_MCP_CONFIG`, and silent `client_secret_env` downgrades.

---

## 3. External Authorization Server Contract

Any external AS protecting `/mcp` MUST satisfy the following integration contract:

1. **Stable, Non-Pairwise Human `sub`:** Issues the exact same canonical human `sub` across the Web Console OIDC client and every MCP client. Pairwise per-client subjects are incompatible because `lifecontext` anchors accounts strictly on immutable `(iss, sub)` and never auto-links by email.
2. **HTTPS Discovery & Asymmetric JWKS:** Publishes OIDC/AS discovery metadata and asymmetric signing keys (`EdDSA`, `ES256`, or `RS256`). Symmetric (`HS*`) and `none` algorithms are unconditionally rejected.
3. **Exact RFC 8707 Resource Audience:** Accepts `resource=<public_base_url>/mcp` and mints access JWTs whose `aud` contains the exact canonical `<public_base_url>/mcp` URI (derived strictly from server config, never request headers).
4. **OAuth 2.1 PKCE `S256` & Client Onboarding:** Enforces PKCE `S256` and supports CIMD, guarded DCR, or pre-registered clients with separated `default_scopes` and `allowed_scopes`.
5. **Access-Token Typing & Confusion Defense:** Rejects ID tokens (`nonce` claim present), logout tokens (`events` claim or `logout+jwt` header), and non-delegated machine tokens lacking a human subject unless explicitly configured in a future service-principal extension.
6. **Console Fresh Authentication (`auth_time`):** Emits verifiable `auth_time` when Console requests `max_age`. Sensitive Console actions fail closed if `auth_time` is absent or stale; `iat` is never substituted for `auth_time`.
7. **Group Mode Contract (`registration = "group"`):** Emits the configured `groups_claim` (JSON array of strings; dot-paths supported) consistently in both Console ID tokens and `/mcp` access tokens.

Optional capabilities: OIDC Back-Channel Logout 1.0 (`/oauth/backchannel-logout/{provider_id}`) and RFC 7662 token introspection. See `examples/integrations/rauthy-external-as/` for the reference self-hosted deployment and public/private reverse-proxy split-DNS pattern.

---

## 4. Scope Lattice, `/mcp` Challenges & Tool Authorization

### 4.1 Canonical Scope Lattice

`lifecontext` enforces a strict, fail-closed canonical scope model (defined in [scope types](../../crates/lifecontext-types/src/validated/auth.rs) and [auth configuration](../../crates/lifecontext-config/src/auth.rs)):

- `context:read` -- Read items, circles, item links, and peer directory.
- `context:write` -- Create/update/archive items, circles, and item links. **Requires `context:read`.**
- `sharing:write` -- Manage circle memberships, item co-owners, and cross-circle item links. **Requires `context:read`.**
- `vault:read` -- Read `vault.files` (and `vault.secrets` when `[server] allow_secrets = true`) for items the user can access.
- `vault:write` -- Upload/replace `vault.files` (and write `vault.secrets` when `[server] allow_secrets = true`). **Requires `vault:read`.**
- `sources:read` / `sources:write` -- Query and manage external sources when `[sources] enabled = true` (`sources:write` requires `sources:read`; importing into items also requires `context:read` + `context:write`).
- `console:full` -- Internal-only scope granted exclusively to authenticated Web Console BFF sessions (never accepted on `/mcp` Bearer JWTs and never advertised in OAuth metadata).

**Key invariants:**

1. **Write requires read:** Bare write-only tokens (`context:write` without `context:read`, or `vault:write` without `vault:read`) are rejected so PostgreSQL `UPDATE`, `INSERT ... RETURNING`, secret versioning, and file replacement remain unambiguous.
2. **Context and vault remain independent:** Holding `vault:read` / `vault:write` does NOT grant `context:read` / `context:write`, and vice versa.
3. **Challenge vs. discovery separation:** `/.well-known/oauth-protected-resource/mcp` advertises configured `scopes_supported`; unauthenticated `401 WWW-Authenticate` challenges request only initial/required scopes so MCP clients do not eagerly request `vault:*` on first connect.
4. **Optional stock-IdP fallback (`default_scopes`):** Deployments whose external AS does not define custom MCP scopes may configure standard OIDC `scopes_supported` / `required_scopes` (such as `["openid", "email", "groups"]`) together with `[auth.external_as].default_scopes` (canonical external capability scopes, lattice-validated, `console:full` forbidden). `default_scopes` applies strictly when a valid `aud`-bound token carries zero explicit canonical scopes, so explicitly restricted client tokens are never escalated.
5. **No step-up loops on denial:** Missing grantable scopes return `403 insufficient_scope` with the exact needed scope; denied group membership, disabled users, unredeemed `invite_only` identities, or disabled `[server] allow_secrets` return plain `403 access_denied` without `insufficient_scope`.

Tool-to-scope mappings follow [RFC 0004](0004-mcp-tool-surface.md) without expanding the tool surface or schema/instruction budgets; `orient` reports caller-effective capabilities derived from verified scopes rather than a persistent user flag.

---

## 5. Registration Policy, Continuing Eligibility & Revocation

Every configured OIDC provider explicitly declares `registration` (owning schema and defaults live in [auth configuration](../../crates/lifecontext-config/src/auth.rs)):

- **`invite_only` (default):** Unknown `(iss, sub)` identities must redeem a single-use offline CLI invite at `/invite/{token}` (GET renders confirmation without consuming; CSRF-protected POST consumes atomically). Unredeemed `/mcp` requests fail closed with `403 access_denied`.
- **`group`:** Requires non-empty `allowed_groups`. Both initial JIT provisioning and **continuing access** on `/mcp` and Web Console require the token's `groups_claim` array to intersect `allowed_groups` (any-of, exact case-sensitive match; missing/malformed claim fails closed).
- **`anyone`:** Permits JIT provisioning for any authenticated human identity from a private/self-hosted issuer. Startup validation rejects well-known public consumer issuers as a configuration guardrail.

### JIT Provisioning & Verified-Email Anti-Duplicate Guard

- **Fast lookup path:** Normal requests resolve `(issuer, subject)` via read-only `mcp.user_identities JOIN mcp.users_ro`, distinguishing `Enabled`, `Disabled` (fail closed; never reprovision), and `NotFound`.
- **Concurrency safety:** Concurrent parallel first `/mcp` tool calls serialize inside `mcp.provision_oidc_user(...)` via PostgreSQL advisory locks (`7105 -> 7104 -> 7101`) and unique constraints so simultaneous requests create exactly one `context.users` UUIDv7.
- **Minimal access tokens:** When access JWTs omit profile claims, username derives deterministically from `(issuer, subject)` and is never silently renamed on later rich Console logins (preserving personal space names).
- **Verified-email provenance:** `mcp.user_identities` records `email_verified`. Unverified email claims never reserve an address or block another user. When `email_verified = true`, `mcp.provision_oidc_user(...)` atomically checks for an existing verified email belonging to a different `user_id` inside the provisioning transaction and fails closed with instructions to link via `Settings -> Account` or merge via offline CLI. Deferred cross-provider collisions (where an email-free MCP token created a second account before a later verified email arrived) preserve both accounts and never auto-merge.

### Session & Revocation Bounds

Three independent credential lifetimes exist: Console BFF sessions in `mcp.web_sessions`, OAuth grants/refresh tokens at the external AS, and already-issued stateless JWTs.

- **Web Console (`mcp.web_sessions`):** Durable SHA-256 hashed `__Host-lc_session` cookie (`SameSite=Lax` + CSRF token; loopback HTTP dev relaxes to `lc_session`) with sliding `idle_ttl`, hard `absolute_ttl`, `fresh_auth_ttl` (`max_age` + strict `auth_time`), and `eligibility_recheck_ttl` (bounding how long a sliding Console session can persist in `group` mode before re-checking IdP group membership).
- **OIDC Back-Channel Logout:** Validates signed `logout_token` JWS per OIDC BCL 1.0 Section 2.6 (rejecting any token containing `nonce`, deduplicating `jti` in `mcp.logout_token_jtis`), revokes matching issuer-qualified `mcp.web_sessions`, and advances `tokens_valid_after`.
- **Whole-second `tokens_valid_after`:** Revocations advance `tokens_valid_after` monotonically; JWTs with `iat <= tokens_valid_after` (or missing `iat`) are deterministically rejected.
- **Authoritative local kill switch:** Offline `lifecontext users disable` immediately sets `enabled = FALSE`, revokes all `mcp.web_sessions`, advances `tokens_valid_after`, invalidates active capabilities, and logs an audit row. Re-enabling never resurrects revoked sessions or tokens.
- **Always-on auth audit:** Security lifecycle events persist in `mcp.auth_audit_log` independently of `[sources].enabled`.

---

## 6. PostgreSQL 18 4-Role & `RESTRICTIVE` RLS Enforcement

The strict two-way schema firewall from `crates/lifecontext/sql/roles.sql` and `migrations/` is preserved verbatim:

- `lifecontext_mcp` has **zero `USAGE` on `context` and `vault`**.
- `lifecontext_user` and `lifecontext_vault` have **zero `USAGE` on `mcp` and `ingest`**.

Inside `with_user_tx` (`crates/lifecontext-core/src/db.rs`):

1. Selects `SET LOCAL ROLE lifecontext_vault` strictly when verified effective scopes intersect `{vault:read, vault:write, console:full}`; otherwise `SET LOCAL ROLE lifecontext_user`.
2. Sets transaction-local GUCs (`is_local = true`): `lifecontext.user_id`, `lifecontext.scopes`, and `lifecontext.credential_id` (reset unconditionally via `RESET ROLE; RESET ALL;` on pool release).
3. Enforces command-specific `AS RESTRICTIVE` policies across all RLS-protected tables using `context.has_scope(...)` (fail-closed when `lifecontext.scopes` is unset/empty):
   - Context tables (`items`, `circles`, `item_links`) require `context:read` for `SELECT` and `context:read` + `context:write` for mutations -- blocking `vault:*`-only tokens even though `lifecontext_vault` inherits `lifecontext_user`.
   - Authority-delegating tables (`circle_members`, `item_members`, `item_circles`) require `context:read` for `SELECT` and `context:read` + `sharing:write` for mutations (with a narrow `item_circles` `INSERT` exception allowing `context:write` to place a new item into its own `item_current_space`).
   - Vault tables (`secrets`, `files`, `secret_versions`) replace `my_can_access_vault()` with `context.my_is_enabled()`, `has_schema_privilege(current_user, 'vault', 'USAGE')`, item ACLs, and `RESTRICTIVE` `vault:read` / `vault:write` policies.
   - `context.audit_log` applies branch-aware scope restrictions and pure self-only visibility for user/identity/invite events (zero `my_is_admin()` bypass).
   - `context.user_directory` requires `context.has_scope('context:read')`.
4. Narrow `SECURITY DEFINER` bridge helpers preserve least privilege across the context/vault boundary:
   - `context.vault_parent_item_meta(p_item_id, p_require_write)` (`GRANT EXECUTE TO lifecontext_vault` only): returns only `(id, space, archived_at, access_level)` for `vault:*`-only callers without exposing item title, body, or tags.
   - `context.item_has_secret(p_item_id)` (`GRANT EXECUTE TO lifecontext_user`): returns only `BOOLEAN` so non-vault callers running `get_item`, `manage_item`, or `manage_item_access` still enforce `confirm_share_secret` and report `has_secret` accurately without vault read access.
   - `vault.log_secret_read(...)`: requires `my_is_enabled()`, `has_scope('vault:read')`, `has_schema_privilege`, and item ACL.

**Trust-boundary caveat:** PostgreSQL cannot independently verify external JWT signatures or custom GUCs against a compromised `lifecontext_mcp` runtime; the Rust resource server is trusted for external JWT validation and `with_user_tx` setup, while PostgreSQL's schema firewall and `RESTRICTIVE` RLS eliminate SQL/IDOR/scope-escalation bugs and isolate `lifecontext_mcp` from `context` and `vault` tables.

---

## 7. Zero-Admin Operations, Ownership Recovery & Deployment

Removing runtime admin separates **Identity**, **Eligibility**, and **Ownership**: losing IdP eligibility or being disabled locally never destroys or silently transfers ownership, and departed personal spaces are never automatically shared.

- **Self-service Console (`Settings -> Account`):** Users manage their own active browser sessions, view their own `mcp.auth_audit_log` activity, and link/unlink their own OIDC identities (requiring fresh authentication and forbidding unlinking the last remaining login identity).
- **Offline Owner CLI (`context` DB owner):** Handles migrations, `doctor`, `gc-blobs`, user enable/disable/session-revocation/invites/identity-binding, `users merge --dry-run` (preserving destination UUID, checking `external_key` collisions, reconciling memberships, preserving `ingest.sources.aad_owner` decryptability, and retiring source without rewriting historical audit attribution), and orphan ownership inspection/transfer. See `lifecontext --help` for the authoritative subcommand reference.
- **Public vs. Private IdP Ingress:** Self-hosted deployments exposing an external AS (such as Rauthy) for cloud MCP clients SHOULD enforce a **default-deny public allowlist** on the public reverse proxy (exposing only OIDC/OAuth discovery, authorization/token/JWKS endpoints, login assets, WebAuthn auth ceremonies, and opt-in DCR) while keeping IdP administration exclusively on a private Tailscale/VPN listener sharing the same canonical hostname and WebAuthn `rp_id` via split-horizon DNS.
