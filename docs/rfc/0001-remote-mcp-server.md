# RFC 0001: Remote MCP Server (`lifecontext-mcp`)

- **RFC:** 0001
- **Status:** Implemented (partially superseded by RFC 0002, RFC 0003, RFC 0004 and [RFC 0007](0007-external-as-and-scoped-auth.md))
- **Date:** 2026-12-13
- **Applies to:** `lifecontext` (PostgreSQL 18; zero changes to `context.*` / `vault.*`, one isolated migration adding `mcp.refresh_tokens`)

---

## 1. Motivation

`lifecontext` is designed for direct `psql` access by local CLI agents ([AGENTS.md](../../AGENTS.md), [Architecture](../architecture.md)). That works great on a laptop over LAN or Tailscale, but family members (`alice`, `bob`, `kid1`, ...) also want to query household notes, check expiring documents, and view or attach phone scans from **Claude iOS/Web** and **Grok iOS/Web**.

Mobile and consumer web AI clients require a public HTTPS MCP server with OAuth 2.1, while both PostgreSQL port `5432` and the homelab's existing **Rauthy** passkey IdP (`https://id.ts.example.com`) must remain strictly private on Tailscale (preserving Rauthy's `PUB_URL` / WebAuthn `RP_ID` so existing family passkeys stay valid and avoiding split-horizon DNS or exposing the IdP to the public internet).

This RFC specifies a lean, stateless Rust Remote MCP server (`lifecontext-mcp`) in this repository that:

1. Sits behind **Public VPS Caddy -> Tailscale/Headscale -> homelab `lifecontext-mcp`** (end-to-end Let's Encrypt TLS 1.3 + WireGuard encryption, zero Cloudflare MITM, no 100 MiB Cloudflare ceiling).
2. Embeds a **thin OAuth 2.1 Broker** inside `lifecontext-mcp` that delegates one-time Face ID passkey login to existing **Tailscale-only Rauthy** (`EdDSA` OIDC), then issues self-signed 15-minute Ed25519 JWTs + 30-day rotating refresh tokens (stored SHA-256 hashed in an isolated `mcp.refresh_tokens` table in PostgreSQL 18) so Claude iOS and Grok iOS work seamlessly from anywhere on cellular/Wi-Fi without needing Tailscale active day-to-day.
3. Exposes **8 narrow, typed MCP tools** over **Streamable HTTP (`/mcp`)** enforcing native PostgreSQL 18 RLS (`space_<name>`) and tamper-proof audit attribution (`context.acting_role()`) via a fail-closed, zero-privilege `NOINHERIT` proxy role.
4. Owns all day-to-day mobile files in a **first-class content-addressed `blob_dir`** (O(1) RAM streaming, zero extra storage daemons, zero changes to `context.*`/`vault.*`, zero-lock nightly backups) while still reading any `psql`-uploaded inline `vault.files.data` rows.

---

## 2. Architecture & Trust Boundaries

```mermaid
flowchart TD
    Clients["AI Clients (Claude iOS/Web, Grok iOS/Web)"]
    Safari["iPhone Safari (1-Tap File Open, Upload UI, 1x Tailscale Login)"]
    VPSCaddy["Public VPS Caddy (https://ctx.example.com - TLS 1.3, Edge Limits)"]
    Tailnet["Tailscale / Headscale Mesh (WireGuard Encrypted)"]
    Rauthy["Tailscale-Only Rauthy (https://id.ts.example.com -> 127.0.0.1:8085)"]
    MCP["lifecontext-mcp on Homelab (Rust / Axum 0.8 / rmcp 3.13 + 0600 Ed25519 Key)"]
    Blobs["Server-Owned blob_dir (SHA-256 Content-Addressed Files, 0700)"]
    PG["PostgreSQL 18 (context + vault RLS + isolated mcp.refresh_tokens)"]
    CLI["Direct CLI Agents (psql under alice/bob over LAN/Tailscale)"]

    Clients -- "POST /mcp + /oauth/token" --> VPSCaddy
    Safari -- "GET/POST /f/tok, /u/tok, /oauth/authorize" --> VPSCaddy
    Safari -- "1x Face ID Login (Tailscale Only)" --> Rauthy
    VPSCaddy -- "Reverse Proxy Over WireGuard" --> Tailnet
    Tailnet -- "HTTP Over Tailscale" --> MCP
    MCP -- "1x Token + EdDSA JWKS (127.0.0.1:8085)" --> Rauthy
    MCP -- "lifecontext_mcp -> mcp.refresh_tokens + set_config role -> RLS" --> PG
    MCP -- "O(1) Stream + Range (O_NOFOLLOW)" --> Blobs
    CLI -- "Direct psql (Unchanged)" --> PG
```

### Core Design Invariants
- **Zero changes to `context.*` / `vault.*`:** Reuses `context.items`, `context.audit_log`, `vault.secrets`, `vault.files`, all `security_invoker` views, `context.search()`, and `context.acting_role()` from [20261213000001_init.up.sql](../../migrations/20261213000001_init.up.sql) unchanged. Adds one tiny isolated migration (`migrations/<ts>_mcp_oauth.sql`) for `mcp.refresh_tokens` only.
- **Ed25519 signing key stays off Postgres:** `oauth_ed25519.pem` lives strictly on disk (`0600` / `sops`), never in the database, so a DB dump alone cannot forge JWTs.
- **Rauthy stays 100% Tailscale-only:** Existing `PUB_URL` / `RP_ID` (`id.ts.example.com`) and registered family passkeys are never modified, and Rauthy is never exposed on the public internet.
- **Fail-closed RLS:** `lifecontext-mcp` connects as `lifecontext_mcp` (`NOINHERIT`, zero schema/table grants) and switches identity strictly inside explicit transactions via `pg_catalog.set_config('role', $1, true)`.
- **No arbitrary SQL, no hard `DELETE`, no mobile `vault.secrets` in v1:** Raw SSNs, full passport numbers, and MRZ data stay `psql`-only so they never enter third-party LLM cloud logs or prompt-injection reach.
- **No binaries through the LLM:** Mobile downloads and uploads stream directly between iPhone and `lifecontext-mcp` over HTTPS using short opaque in-memory capability tokens (`/f/<tok>`, `/u/<tok>`).

---

## 3. Backupability, Minimal-Services Rationale & Restore

`lifecontext` avoids extra storage daemons (no S3/MinIO, no Paperless/Immich required for daily use, no separate IdP container, no SQLite sidecar DB). All state lives in just **two** artifacts: **PostgreSQL 18 (`context`)** and **`<blob_dir>/sha256`**.

### 3.1 Why Server-Owned `blob_dir` Wins Over `BYTEA`-by-Default for MCP Uploads
1. **O(1) RAM & no `sqlx` `BYTEA` OOM:** `sqlx` cannot stream `BYTEA`; each 25 MiB read/write allocates `Vec<u8>` plus retained per-connection `BytesMut` wire buffers. Streaming uploads directly to `<blob_dir>` keeps memory flat (`64 KiB` chunks) even inside a `512m` container.
2. **Native iOS Safari PDF `Range` streaming:** iOS Safari sends `HEAD` + `Range: bytes=0-1` + multiple chunked `Range` requests per PDF view. Serving `blob_dir` files via `tokio::fs::File` avoids 5-8x PostgreSQL TOAST decompression amplification.
3. **Fast, compact `pg_dump`:** Metadata, RLS, FTS, audit history, secrets, and any `psql`-inserted inline `BYTEA` scans remain in PostgreSQL while mobile photos and PDFs (`<= 95 MiB` default; configurable higher under Caddy) live immutably on disk.
4. **Storage routing & legacy compatibility:**
   - **`files.inline_threshold_bytes` (default `0`):** All MCP uploads stream directly to `<blob_dir>/sha256/<hh>/<jj>/<64-hex>` (`0600`, immutable) and insert into `vault.files` with `data = NULL`, `external_uri = 'blob:sha256/<64-hex>'`, `checksum = '<64-hex>'`, and validated `mime_type`.
   - **Reading `psql`-uploaded inline `vault.files.data` rows:** Fully supported via a **dedicated tiny 2-connection `PgPool`** (`max_connections = 2`, `idle_timeout = 30s`) so 25 MiB `sqlx` wire buffers never linger on normal MCP query connections. Inline `BYTEA` downloads are served as `200 OK` **without** `Accept-Ranges` to prevent Safari TOAST amplification.
   - **Optional legacy `external_uri` bookmarks:** Pre-existing `paperless:doc/<id>` / `immich:asset/<uuid>` / `immich:album/<uuid>` rows in `vault.files` stay readable as metadata without coupling `lifecontext-mcp` to external apps.

### 3.2 Offline Orphan GC (`lifecontext-mcp gc-blobs`)
- **RLS data-loss guard:** `gc-blobs` **MUST connect as DB table owner `context`** (and assert `current_user = 'context'` before touching disk - **never** `lifecontext_mcp` or an RLS-filtered user role, otherwise RLS hides other family members' rows and deletes their live blobs).
- Scans `<blob_dir>/sha256/` against **all** `vault.files.external_uri` rows (**both active and archived**, preserving soft-archived scan recovery) and deletes only unreferenced orphan files (e.g. from rolled-back uploads) with `mtime > 24h` grace period.
- Must **never** run concurrently with nightly backup syncs.

### 3.3 Zero-Lock Nightly Backup & Restore
Because immutable blobs are `fsync`ed and renamed into `<blob_dir>/sha256/` *before* PostgreSQL commits, taking the DB snapshots at `T0` and backing up `<blob_dir>/sha256` at `T1 >= T0` guarantees zero dangling references with zero downtime:

```bash
# Nightly backup (run via systemd timer; never concurrent with gc-blobs)
set -euo pipefail
mkdir -p /var/backups/lifecontext

# 1. T0: Global PostgreSQL roles (space_*, alice, bob, lifecontext_mcp) + atomic MVCC DB dump
#        Captures context.*, vault.*, AND mcp.refresh_tokens in one consistent snapshot.
pg_dumpall --roles-only -f /var/backups/lifecontext/roles.sql
pg_dump -Fc -d context -f /var/backups/lifecontext/context.dump

# 2. T1 >= T0: Incremental encrypted restic snapshot (exclude .tmp/ partial uploads)
#    Note: oauth_ed25519.pem stays in sops / secret store (never in Postgres; regenerate on restore -> 1x Face ID).
restic -r "<RESTIC_REPO>" backup \
  /var/backups/lifecontext \
  /var/lib/lifecontext/blobs/sha256 \
  --tag lifecontext --tag automated
```

```bash
# Restore procedure
restic -r "<RESTIC_REPO>" restore latest --target /var/restore/lifecontext
psql -d postgres -f /var/restore/lifecontext/var/backups/lifecontext/roles.sql
pg_restore --clean --if-exists -d context /var/restore/lifecontext/var/backups/lifecontext/context.dump
rsync -a /var/restore/lifecontext/var/lib/lifecontext/blobs/sha256/ /var/lib/lifecontext/blobs/sha256/
chmod 0700 /var/lib/lifecontext/blobs /var/lib/lifecontext/blobs/sha256
# Restore oauth_ed25519.pem (0600) from sops to preserve active mobile logins (or regenerate -> 1x Face ID)
```

---

## 4. Transport, Ingress & Thin OAuth 2.1 Broker (Rauthy)

### 4.1 Ingress Topology: Public VPS Caddy -> Tailscale -> Homelab
- **Public VPS Caddy (`https://ctx.example.com`):** Terminates public Let's Encrypt TLS 1.3 (`protocols h1 h2` - avoiding HTTP/3 QUIC black-holing over Tailscale UDP), enforces edge rate limits and request body caps (`request_body { max_size 100MB }`), and reverse-proxies over encrypted Tailscale/Headscale WireGuard directly to homelab `lifecontext-mcp` (`http://<homelab-ts-ip>:8090`, avoiding `:8080` and `:8085` already used on the homelab), preserving `header_up Host {host}` so `rmcp`'s host allowlist validates cleanly:
  ```caddyfile
  ctx.example.com {
    request_body {
      max_size 100MB
    }
    header Strict-Transport-Security "max-age=63072000; includeSubDomains"
    # Keep internal readiness probe private (VPS connects over Tailscale, so block explicitly at edge)
    handle /readyz {
      respond 404
    }
    reverse_proxy http://<homelab-ts-ip>:8090 {
      header_up Host {host}
      header_up X-Forwarded-Proto https
    }
  }
  ```
- **Homelab binding:** `lifecontext-mcp` binds strictly to `<homelab-ts-ip>:8090` (or `127.0.0.1:8090` if fronted by homelab Caddy), never `0.0.0.0`. PostgreSQL 18 listens only on `127.0.0.1:5432` (+ optional private Tailscale IP for direct `psql`). Rauthy stays on `127.0.0.1:8085` behind Tailscale-only homelab Caddy (`https://id.ts.example.com`).

### 4.2 Streamable HTTP (`/mcp`) - Stateless JSON Mode (`rmcp 3.13`)
- **Endpoint:** `POST https://ctx.example.com/mcp` (`GET`/`DELETE /mcp` return `405 Method Not Allowed`).
- **Required `rmcp 3.13` configuration:**
  ```rust
  let config = StreamableHttpServerConfig::default()
      .with_legacy_session_mode(false)
      .with_json_response(true)
      .with_allowed_hosts([public_host.clone()])       // CRITICAL: default is localhost/127.0.0.1/::1 only!
      .with_allowed_origins(allowed_origins_with_port) // config.rs appends :443 to canonical https:// origins
      .with_max_request_body_bytes(2 * 1024 * 1024);   // 2 MiB streaming cap
  ```
- **Headers & CORS:**
  - `/mcp` responses: `Cache-Control: no-store`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`.
  - `/.well-known/*`: `Access-Control-Allow-Origin: *`, `Access-Control-Allow-Methods: GET, OPTIONS`, `Access-Control-Allow-Headers: Authorization, Content-Type, MCP-Protocol-Version, Mcp-Method, Mcp-Name`.
  - `/mcp`: `tower-http` CORS matches and echoes canonical `auth.allowed_origins` **without `:443`** (`https://claude.ai`, `https://claude.com`, `https://grok.com`, `https://www.grok.com`, matching browser `Origin` headers; `config.rs` appends `:443` separately for `rmcp 3.13`), `Access-Control-Allow-Methods: POST, OPTIONS`, `Access-Control-Allow-Headers: Authorization, Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id, Mcp-Method, Mcp-Name`, `Access-Control-Expose-Headers: WWW-Authenticate, Mcp-Session-Id`, `Access-Control-Allow-Credentials: false`.
  - Delegate `MCP-Protocol-Version` validation (`2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`) to `rmcp 3.13`.

### 4.3 Thin OAuth 2.1 Broker Inside `lifecontext-mcp`
Because Claude/Grok cloud backends must reach `/.well-known/*` and `/oauth/token` from the public internet while Rauthy stays Tailscale-only, `lifecontext-mcp` acts as a thin, standards-compliant **OAuth 2.1 Broker** (~250 lines of Rust):

- **Discovery Endpoints (RFC 9728 + RFC 8414):**
  - `401` challenge on `/mcp`:
    ```http
    HTTP/1.1 401 Unauthorized
    WWW-Authenticate: Bearer realm="lifecontext", resource_metadata="https://ctx.example.com/.well-known/oauth-protected-resource", scope="lifecontext offline_access"
    ```
  - `GET /.well-known/oauth-protected-resource` (and `GET /.well-known/oauth-protected-resource/mcp`):
    ```json
    {
      "resource": "https://ctx.example.com/mcp",
      "authorization_servers": ["https://ctx.example.com"],
      "scopes_supported": ["lifecontext", "offline_access"],
      "bearer_methods_supported": ["header"],
      "resource_name": "lifecontext"
    }
    ```
  - `GET /.well-known/oauth-authorization-server` (RFC 8414):
    ```json
    {
      "issuer": "https://ctx.example.com",
      "authorization_endpoint": "https://ctx.example.com/oauth/authorize",
      "token_endpoint": "https://ctx.example.com/oauth/token",
      "revocation_endpoint": "https://ctx.example.com/oauth/revoke",
      "response_types_supported": ["code"],
      "grant_types_supported": ["authorization_code", "refresh_token"],
      "code_challenge_methods_supported": ["S256"],
      "token_endpoint_auth_methods_supported": ["none"],
      "scopes_supported": ["lifecontext", "offline_access"],
      "authorization_response_iss_parameter_supported": true
    }
    ```
- **Single custom scope (`lifecontext`) + `offline_access`:** PostgreSQL RLS and per-user grants (`alice`, `bob`, `kid1`) already enforce all space and vault boundaries.
- **Broker Endpoints:**
  1. **`GET /oauth/authorize`:** Validates static pre-registered `client_id` (`claude-lifecontext` / `grok-lifecontext`), exact `redirect_uri`, `response_type=code`, mandatory `code_challenge_method=S256` (strictly rejects `plain`), valid 43-char base64url `code_challenge`, `resource == "https://ctx.example.com/mcp"` (when provided; reject any foreign resource), and requested scopes subset of `{"lifecontext", "offline_access"}` (if `scope` is omitted or empty, default to `lifecontext`). Generates broker-to-Rauthy 256-bit CSPRNG `upstream_state`, `upstream_nonce`, and PKCE `S256` verifier/challenge; stores `PendingAuth` in a bounded in-memory map (max 100 entries, **300s TTL**); and `302` redirects the user's browser (on Tailscale) to `https://id.ts.example.com/auth/v1/oidc/authorize?client_id=lifecontext-mcp&redirect_uri=https://ctx.example.com/oauth/callback&response_type=code&scope=openid%20profile%20email&state=<upstream_state>&nonce=<upstream_nonce>&code_challenge=<upstream_s256>&code_challenge_method=S256`.
  2. **`GET /oauth/callback`:** Atomically pops `PendingAuth` by `state` (single-use; rejects missing/expired). Exchanges the upstream code + `upstream_pkce_verifier` at Rauthy's token endpoint and verifies Rauthy's `id_token`:
     - **Backend Rauthy call requirement:** Rauthy runs on loopback `127.0.0.1:8085` with `PROXY_MODE=true` and `TRUSTED_PROXIES=127.0.0.1/32`. Calling `http://127.0.0.1:8085/auth/v1/oidc/token` and `/auth/v1/oidc/certs` directly on loopback **must send `Host: id.ts.example.com`, `X-Forwarded-Proto: https`, and `X-Forwarded-For: 127.0.0.1`** (matching Rauthy's proxy validation with zero local Caddy/DNS hairpin dependency). Alternatively, set `rauthy_internal_url = "https://id.ts.example.com"` to traverse homelab Caddy over TLS.
     - **Strict `id_token` validation:** Verify **`EdDSA`** signature against cached Rauthy JWKS (`/auth/v1/oidc/certs`, 60s refresh cooldown on unknown `kid`), exact `iss == "https://id.ts.example.com/auth/v1"`, `aud` contains `"lifecontext-mcp"`, valid `exp`/`iat` (`<= 30s` skew), exact `nonce == pending.upstream_nonce`, and `sub` mapped & `enabled = TRUE` in PostgreSQL `mcp.users` (`rauthy_sub -> DbRole`; unmapped/disabled `sub` -> `403`).
     - Mints a single-use 256-bit CSPRNG MCP `auth_code` (**60s TTL**, bounded 100 entries) and `302` redirects to `<redirect_uri>?code=<auth_code>&state=<client_state>&iss=https://ctx.example.com` (RFC 9207 `iss`).
  3. **`POST /oauth/token`** (`application/x-www-form-urlencoded`, `Cache-Control: no-store`, `Pragma: no-cache`):
     - `grant_type=authorization_code`: Atomically consumes `auth_code`; verifies exact `client_id`, `redirect_uri`, `resource` (if provided, must equal `https://ctx.example.com/mcp`), and constant-time PKCE `S256` (`subtle::ConstantTimeEq`). Mints a **15-minute self-signed Ed25519 JWT** (`alg: "EdDSA"`, `iss: "https://ctx.example.com"`, `aud: ["https://ctx.example.com/mcp"]`, `sub: rauthy_sub`, `client_id`, `scope: "lifecontext"`, `iat`, `exp`, `jti`) + a **30-day rotating opaque refresh token** (256-bit CSPRNG, stored as `SHA-256` `BYTEA` hash in `mcp.refresh_tokens` in PostgreSQL 18, executed directly as `lifecontext_mcp` without `SET LOCAL ROLE`).
     - `grant_type=refresh_token`: Runs directly as `lifecontext_mcp` inside PostgreSQL `BEGIN` with `SELECT ... FROM mcp.refresh_tokens WHERE token_hash = $1 FOR UPDATE`, verifying `client_id`, `expires_at > now()`, and that `rauthy_sub` is still `enabled = TRUE` in `mcp.users`. **Reuse detection with 15s rotation grace window:** if `replaced_by IS NOT NULL` and `now() - replaced_at <= interval '15 seconds'` (e.g. parallel cloud refresh or cellular retry), return `400 invalid_grant` *without* nuking the family; if `replaced_by IS NOT NULL` with `now() - replaced_at > interval '15 seconds'` or `revoked_at IS NOT NULL`, immediately run `UPDATE mcp.refresh_tokens SET revoked_at = COALESCE(revoked_at, now()) WHERE family_id = $1`, commit, and return `400 invalid_grant`. Otherwise atomically mark `replaced_by = $new_hash, replaced_at = now(), last_used_at = now()`, insert the rotated 30-day token in the same `family_id`, commit, and return a fresh 15-min Ed25519 JWT + new 30-day refresh token.
  4. **`POST /oauth/revoke` (RFC 7009):** Runs directly as `lifecontext_mcp` to revoke the matching refresh token family in `mcp.refresh_tokens` (`UPDATE mcp.refresh_tokens SET revoked_at = COALESCE(revoked_at, now()) WHERE family_id = (SELECT family_id FROM mcp.refresh_tokens WHERE token_hash = $1)`) and returns `200 OK`.
  5. **Token table hygiene:** Opportunistically (or on an hourly background timer) prune stale rows via `DELETE FROM mcp.refresh_tokens WHERE expires_at < now() - interval '7 days'`.
- **Per-request `/mcp` verification (zero Rauthy dependency):** Verifies the self-signed Ed25519 JWT locally against the in-memory public key derived from `oauth_ed25519.pem` (`alg == EdDSA`, `iss == "https://ctx.example.com"`, `aud` array contains `"https://ctx.example.com/mcp"`, `exp`/`nbf`, `scope` contains `"lifecontext"`) and checks `mcp.users` (`enabled = TRUE`, giving an instant `<1ms` kill-switch). After the one-time Face ID setup on Tailscale, daily Claude iOS & Grok iOS requests and 30-day token refreshes work from anywhere on the public internet without Tailscale active.

### 4.4 Declarative Rauthy Client & Mobile Onboarding
1. **Declarative Rauthy client** (`environment.etc."rauthy/clients/lifecontext-mcp.json"` - public + mandatory PKCE `S256`, matching Rauthy's `AccessGroup::Clients`-only declarative reconciler with zero client secret to manage; `authorization_code` only because the broker manages its own refresh tokens):
   ```json
   {
     "name": "lifecontext MCP",
     "confidential": false,
     "redirect_uris": ["https://ctx.example.com/oauth/callback"],
     "allowed_origins": ["https://ctx.example.com"],
     "enabled": true,
     "flows_enabled": ["authorization_code"],
     "access_token_alg": "EdDSA",
     "id_token_alg": "EdDSA",
     "auth_code_lifetime": 60,
     "access_token_lifetime": 300,
     "scopes": ["openid", "profile", "email"],
     "default_scopes": ["openid", "profile", "email"],
     "challenges": ["S256"],
     "force_mfa": false
   }
   ```
2. **Pre-registered public PKCE clients in `mcp.toml`:**
   - `claude-lifecontext`: `https://claude.ai/api/mcp/auth_callback`, `https://claude.com/api/mcp/auth_callback`.
   - `grok-lifecontext`: `https://grok.com/connectors-oauth-exchange-code/`, `https://grok.com/connectors-oauth-exchange-code`, `https://www.grok.com/connectors-oauth-exchange-code/`, `https://www.grok.com/connectors-oauth-exchange-code`.
3. **One-time family member sign-in (iPhone connected to Tailscale):**
   - **Claude Web & iOS:** `claude.ai` -> *Settings -> Connectors -> Add custom connector* (or Claude iOS *Settings -> Connectors*) -> URL `https://ctx.example.com/mcp`, *Advanced settings* `client_id = claude-lifecontext` (blank secret) -> tap *Connect* -> Face ID on `https://id.ts.example.com`. Syncs automatically between Web & iOS.
   - **Grok Web & iOS:** `grok.com/connectors` or Grok iOS -> *Settings -> Connectors -> Add Custom MCP* -> URL `https://ctx.example.com/mcp`, `client_id = grok-lifecontext` (blank secret) -> Face ID on `https://id.ts.example.com`. Syncs automatically across Web & iOS.

### 4.5 OAuth 2.1 Broker, Rauthy & Per-Request RLS Sequence

```mermaid
sequenceDiagram
    participant Client as Claude / Grok iOS
    participant Safari as iPhone Browser (1x Tailscale)
    participant MCP as lifecontext-mcp (Broker)
    participant Rauthy as Rauthy (id.ts.example.com)
    participant PG as PostgreSQL 18

    Note over Client,PG: One-Time Login (iPhone on Tailscale for Rauthy Face ID)
    Client->>MCP: POST /mcp (no token)
    MCP-->>Client: 401 + WWW-Authenticate (RFC 9728 PRM)
    Client->>MCP: GET /.well-known/oauth-protected-resource and oauth-authorization-server
    MCP-->>Client: Broker endpoints (PKCE S256 only, scope lifecontext offline_access)
    Safari->>MCP: GET /oauth/authorize (client_id, PKCE S256, resource)
    MCP-->>Safari: 302 https://id.ts.example.com/auth/v1/oidc/authorize (broker PKCE, state, nonce)
    Safari->>Rauthy: Passkey / Face ID login
    Rauthy-->>Safari: 302 https://ctx.example.com/oauth/callback (upstream code, state)
    Safari->>MCP: GET /oauth/callback
    MCP->>Rauthy: POST 127.0.0.1:8085/auth/v1/oidc/token (Host id.ts.example.com, PKCE verifier)
    Rauthy-->>MCP: EdDSA id_token (verified via cached /oidc/certs JWKS + nonce)
    MCP-->>Safari: 302 client redirect_uri (MCP auth_code + RFC 9207 iss)
    Client->>MCP: POST /oauth/token (auth_code + client PKCE S256 verifier + resource)
    MCP->>PG: INSERT mcp.refresh_tokens (SHA-256 hash + family_id, as lifecontext_mcp)
    MCP-->>Client: 15m self-signed Ed25519 JWT + 30d rotating refresh token

    Note over Client,PG: Daily MCP Tool Calls (Public Internet - No Tailscale or Rauthy Needed)
    Client->>MCP: POST /mcp + Authorization Bearer Ed25519 JWT
    MCP->>MCP: Local Ed25519 verify (iss, aud array, exp, sub -> DbRole)
    MCP->>PG: BEGIN + set_config('role', 'alice', true) + actor/reason GUCs
    MCP->>PG: Typed SQL query (native space_* RLS enforced)
    PG-->>MCP: Filtered rows + audit_log via context.acting_role()
    MCP->>PG: COMMIT (after_release runs RESET ROLE and RESET ALL)
    MCP-->>Client: 200 application/json tool result
```

---

## 5. Fail-Closed PostgreSQL RLS, Role Isolation & Revocation

### 5.1 Isolated OAuth Migration (`migrations/<ts>_mcp_oauth.sql`) & Proxy Role Bootstrap (`docs/mcp_roles.sql`)
One small additive migration (zero changes to `context.*` or `vault.*`, applied via `cargo migrate` as `context`):

```sql
-- migrations/<ts>_mcp_oauth.sql
CREATE SCHEMA IF NOT EXISTS mcp;
REVOKE ALL ON SCHEMA mcp FROM PUBLIC;

CREATE TABLE mcp.refresh_tokens (
  token_hash   BYTEA PRIMARY KEY CHECK (octet_length(token_hash) = 32),
  family_id    UUID NOT NULL,
  rauthy_sub   TEXT NOT NULL,
  db_role      TEXT NOT NULL,
  client_id    TEXT NOT NULL,
  scope        TEXT NOT NULL,
  expires_at   TIMESTAMPTZ NOT NULL,
  replaced_by  BYTEA CHECK (replaced_by IS NULL OR octet_length(replaced_by) = 32),
  replaced_at  TIMESTAMPTZ,
  revoked_at   TIMESTAMPTZ,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_used_at TIMESTAMPTZ
);

CREATE INDEX idx_mcp_refresh_family ON mcp.refresh_tokens (family_id);
CREATE INDEX idx_mcp_refresh_active_role ON mcp.refresh_tokens (db_role) WHERE revoked_at IS NULL;
CREATE INDEX idx_mcp_refresh_expires ON mcp.refresh_tokens (expires_at);
```

Run `docs/mcp_roles.sql` as superuser `postgres` after `cargo migrate` and `docs/roles.sql`. Existing `alice`/`bob` direct `LOGIN` roles stay untouched for `psql` and receive **zero grants** on `mcp`:

```sql
-- 1. Non-inheriting proxy login role (ZERO grants on context or vault!)
CREATE ROLE lifecontext_mcp
  LOGIN
  NOINHERIT
  NOSUPERUSER
  NOCREATEDB
  NOCREATEROLE
  NOBYPASSRLS
  CONNECTION LIMIT 20
  PASSWORD '<STRONG_RANDOM_PASSWORD>';

-- 2. Database CONNECT + isolated mcp schema ONLY - ZERO grants on context or vault!
GRANT CONNECT ON DATABASE context TO lifecontext_mcp;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

GRANT USAGE ON SCHEMA mcp TO lifecontext_mcp;
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp.refresh_tokens TO lifecontext_mcp;
-- alice, bob, kid1, and space_* receive ZERO grants on schema mcp!

-- 3. Explicit per-user role-switch grants (PG 16+ INHERIT FALSE, SET TRUE, ADMIN FALSE)
--    NEVER grant postgres, context (owner), or space_* roles to lifecontext_mcp.
GRANT alice TO lifecontext_mcp WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;
GRANT bob   TO lifecontext_mcp WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;
-- Optional restricted user without vault schema USAGE:
-- GRANT kid1 TO lifecontext_mcp WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;

-- 4. Session defaults on proxy role (ALTER ROLE <user> SET does NOT fire on SET LOCAL ROLE!)
ALTER ROLE lifecontext_mcp SET search_path = pg_catalog, context, public;
ALTER ROLE lifecontext_mcp SET statement_timeout = '10s';
ALTER ROLE lifecontext_mcp SET lock_timeout = '2s';
ALTER ROLE lifecontext_mcp SET idle_in_transaction_session_timeout = '30s';
```

### 5.2 Defeating the Transitive `MEMBER` Trap & Startup Self-Check
`rls_items` checks `pg_has_role(current_user, 'space_' || space, 'MEMBER')`, which evaluates transitively `TRUE` even through `INHERIT FALSE` edges. Because PostgreSQL enforces schema `USAGE` and table ACLs **before** RLS - and `lifecontext_mcp` has `NOINHERIT`, `WITH INHERIT FALSE`, and **zero** grants on `context` or `vault` - any query against `context.*` or `vault.*` executed without switching roles fails immediately with `42501 permission denied for schema context`. Conversely, because `alice`/`bob`/`kid1` have **zero** grants on `mcp`, neither CLI agents nor `SET LOCAL ROLE <user>` transactions can read or modify `mcp.refresh_tokens`.

**Mandatory boot self-check (server exits non-zero if any check fails):**
1. Every enabled `mcp.users.db_role` matches `^[a-z][a-z0-9_]*$`, is not in `{"postgres", "context", "lifecontext_mcp"}`, and does not start with `"space_"` (enforced by both table `CHECK` and `DbRole::parse`), and `lifecontext_mcp` has `SELECT` ONLY on `mcp.users`.
2. Assert `current_user = 'lifecontext_mcp'`, `NOT rolsuper`, `NOT rolbypassrls`, `NOT rolinherit`.
3. Assert `!pg_catalog.has_schema_privilege(current_user, 'context', 'USAGE')`, `!pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')`, and `pg_catalog.has_schema_privilege(current_user, 'mcp', 'USAGE')`.
4. For every configured `db_role`: assert `pg_catalog.pg_has_role(current_user, $1, 'SET') = true`, assert target role has `NOT rolsuper AND NOT rolbypassrls`, assert `!pg_catalog.has_schema_privilege($1, 'mcp', 'USAGE')`, and run a rolled-back probe `BEGIN READ ONLY; SELECT pg_catalog.set_config('role', $1, true); SELECT db_user FROM context.whoami(); ROLLBACK;` confirming `db_user == db_role`.
5. Verify `<blob_dir>/sha256` and `<blob_dir>/.tmp` exist with `0700` permissions and are writable (sweep stale `.tmp/*.part` `> 1h`), and verify `oauth_ed25519.pem` (`0600`) loads a valid PKCS#8 Ed25519 key.

### 5.3 Claim Mapping, Transaction Wrapper & Dual-Pool Hygiene
- **PostgreSQL `mcp.users` allowlist:** Map immutable Rauthy `sub` (`mcp.users.rauthy_sub`) -> validated `DbRole` newtype (`enabled = TRUE`; `lifecontext_mcp` has `SELECT` only). Unknown or disabled `sub` -> `403`/`401` immediately without server restart.
- **Audit context:** `lifecontext.actor` is derived server-side from `client_id` (`claude-mcp`, `grok-mcp`, `lifecontext-upload`, fallback `mcp-remote`, sanitized `[a-z0-9._-]` max 48 chars). `SECURITY DEFINER` triggers call `context.acting_role()`, which reads `current_setting('role', true)` -> `'alice'` (never `'lifecontext_mcp'`).
- **Mandatory transaction wrapper (`DbExecutor::with_user_tx`):** No handler ever touches a raw `&PgPool`. Every query runs inside an explicit transaction (`BEGIN TRANSACTION READ ONLY` for reads; `BEGIN` for writes):
  ```sql
  SELECT
    pg_catalog.set_config('role', $1, true),
    pg_catalog.set_config('search_path', 'pg_catalog, context, public', true),
    pg_catalog.set_config('statement_timeout', $2, true),               -- '10s' normal, '30s' file ops
    pg_catalog.set_config('lock_timeout', '2s', true),
    pg_catalog.set_config('idle_in_transaction_session_timeout', '30s', true),
    pg_catalog.set_config('lifecontext.actor', $3, true),
    pg_catalog.set_config('lifecontext.reason', COALESCE($4, ''), true); -- '' -> NULL in trigger
  ```
- **Dual `sqlx::PgPool` hygiene:**
  - **Main pool:** `max_connections = 8` for all metadata/text MCP queries and `blob_dir` commits.
  - **Legacy `BYTEA` pool:** `max_connections = 2`, `idle_timeout = 30s`, used *only* when reading `psql`-inserted inline `vault.files.data` so 25 MiB `sqlx` wire buffers are freed promptly (total connections `10 <= CONNECTION LIMIT 20`).
  - Both pools run `RESET ROLE` then `RESET ALL` in `after_release` (returning `Ok(false)` on error; **never `DISCARD ALL`**, which breaks `sqlx`'s prepared statement cache).

### 5.4 Revocation & Kill-Switches (4 Layers)
1. **Normal session inspection & revocation (`<= 15m`):** Inspect active sessions via `psql` (`SELECT db_role, client_id, created_at, last_used_at, expires_at FROM mcp.refresh_tokens WHERE revoked_at IS NULL AND replaced_by IS NULL;`) and revoke via `UPDATE mcp.refresh_tokens SET revoked_at = now() WHERE db_role = 'alice' AND revoked_at IS NULL;` (or `lifecontext-mcp revoke --user alice` / `POST /oauth/revoke`). Any active Ed25519 access token expires within `<= 15m`.
2. **Instant `< 1ms` per-user DB kill-switch:** Run `REVOKE alice FROM lifecontext_mcp;` in PostgreSQL. Every in-flight and future `set_config('role', 'alice', true)` fails immediately with `42501` - even for unexpired JWTs - while leaving `alice`'s own direct `psql` login untouched.
3. **Instant file-link wipe:** Restarting `lifecontext-mcp` immediately clears the in-memory `/f/<tok>` and `/u/<tok>` capability store.
4. **Global emergency cutoff:** Run `ALTER ROLE lifecontext_mcp NOLOGIN;` + rotate `lifecontext_mcp`'s password (and optionally rotate `oauth_ed25519.pem` + `TRUNCATE mcp.refresh_tokens;` to invalidate every outstanding JWT and refresh token globally).

---

## 6. MCP Tool Inventory, SQL Mapping & Server Instructions

### 6.1 Eight Lean v1 Tools (0 Resources, 0 Prompts)
Keeping v1 to **8 typed tools** cuts per-turn schema token overhead in half and lowers tool-selection errors on mobile models. All schemas are flat `type: "object"` with `additionalProperties: false` and `openWorldHint: false`. Dates accept `YYYY-MM-DD` (normalized to UTC midnight) or RFC 3339 `TIMESTAMPTZ`.

| # | Tool | Tx Mode | `readOnly` | `destructive` | `idempotent` | Purpose & Primary DB Object(s) |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `orient` | `READ ONLY` | `true` | `false` | `true` | Identity, allowed spaces, tag catalog, recent items & expiring summary (`whoami`, `catalog`, `active_items`, `expiring_soon`) |
| 2 | `search_items` | `READ ONLY` | `true` | `false` | `true` | EN/RU FTS + fuzzy + browse (`context.search`) OR expiring filter (`context.expiring_soon`) |
| 3 | `get_item` | `READ ONLY` | `true` | `false` | `true` | Chunked item body + active `files[]` metadata + `has_secret` (`active_items`/`items`, conditional `vault.*`) |
| 4 | `save_item` | `READ WRITE` | `false` | `false` | `false` | Create/upsert (`id` omitted) OR optimistic-locked partial update (`id` + `expected_version`) on `context.items` |
| 5 | `move_item_space` | `READ WRITE` | `false` | `true` | `true` | Change item `space` with pre-commit `vault.secrets` confirmation gate (`context.items`) |
| 6 | `archive_item` | `READ WRITE` | `false` | `true` | `true` | Soft-archive an item (`id` + `expected_version`) OR a file (`file_id`) (`context.items` / `vault.files`) |
| 7 | `get_file` | `READ ONLY` | `true` | `false` | `true` | Mint short download link `/f/<tok>` (+ opt-in `inline_image` for small safe images) (`vault.active_files` + `blob_dir`/legacy `BYTEA`) |
| 8 | `create_upload_link` | `READ ONLY`* | `false` | `false` | `false` | Pre-flight RLS/vault check + mint short upload/replace link `/u/<tok>` (`context.active_items`, `vault.active_files`) |

*\*`create_upload_link` runs a `READ ONLY` pre-flight check but sets `readOnlyHint: false` because it mints a write-capable upload token.*

**Explicitly deferred to `psql` CLI for v1:** `get_history`, `restore_item_version`, `get_secret` / `set_secret` (`vault.secrets` is completely unreachable from mobile in v1), `attach_external_file`, MCP Resources, and MCP Prompts.

### 6.2 Concrete SQL Contracts & Safety Guards
1. **`orient`** (`{ space?, recent_limit: 0..=30 [10], catalog_limit: 1..=200 [100], expiring_days: 1..=365 [90] }`):
   - Queries `context.whoami()`, `context.catalog` (`LIMIT $catalog_limit + 1`), header-only `context.active_items` (omits `body`), and top 10 upcoming items from `context.expiring_soon WHERE days_left <= $expiring_days`.
2. **`search_items`** (`{ query? [<=500], space?, tags? [<=20], expiring_within_days?: 1..=3650, include_overdue? [true], include_archived? [false], limit: 1..=30 [10] }`):
   - When `expiring_within_days` is set (and `query` omitted): queries `context.expiring_soon WHERE days_left <= $1 AND ($2 OR days_left >= 0) AND ... ORDER BY ends_on ASC LIMIT $limit + 1`.
   - Otherwise: calls `context.search(p_query => $1, p_space => $2, p_tags => $3, p_include_archived => $4, p_limit => $limit + 1)` (no `offset` pagination; narrow filters or raise `limit` up to 30).
3. **`get_item`** (`{ id? | (space + external_key), include_archived? [false], body_offset [0], max_body_chars: 200..=40000 [12000] }`):
   - Q1 reads from `context.active_items` (or `context.items` if `id` + `include_archived = true`), projecting `substring(body FROM ($offset + 1) FOR $max) AS body`, `char_length(body)::integer AS body_total_chars`, and `pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AS can_access_vault`.
   - **Q2 (executed ONLY when row found AND `can_access_vault = true` - avoids plan-time `42501` for non-vault roles):**
     ```sql
     SELECT id, filename, description, mime_type, external_uri, has_data, size_bytes, checksum, created_by, created_at
     FROM vault.active_files WHERE item_id = $1::uuid ORDER BY created_at DESC, id DESC LIMIT 50;

     SELECT EXISTS (SELECT 1 FROM vault.secrets WHERE item_id = $1::uuid) AS has_secret;
     ```
     For `blob:sha256/<hex>` rows (`size_bytes IS NULL`), resolves exact size via `tokio::fs::metadata` (`storage: "blob"` vs `"inline"`).
4. **`save_item`** (`{ id?, expected_version?, space?, title?, body?, tags?, starts_on?, ends_on?, external_key?, clear_fields?: ["starts_on"|"ends_on"|"external_key"], reason [req] }`):
   - **Update mode (`id` provided):** Requires `expected_version` and at least one field or `clear_fields`; rejects `space` (use `move_item_space`). Runs `UPDATE context.items SET ... WHERE id = $1 AND version = $2 AND archived_at IS NULL RETURNING ...`. On 0 rows, same-tx check distinguishes `NOT_FOUND`, `ITEM_ARCHIVED`, and `VERSION_CONFLICT { current_version, updated_at, updated_by }`. `changed = (returned.version > expected_version)`.
   - **Create / Upsert mode (`id` omitted):** Requires `space` and `title`.
     - Without `external_key`: plain `INSERT INTO context.items (...) VALUES (...) RETURNING ...`.
     - With `external_key`: **race-free single-statement upsert** (no racy `SELECT ... FOR UPDATE` on missing rows):
       ```sql
       INSERT INTO context.items (space, title, body, tags, starts_on, ends_on, external_key)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       ON CONFLICT (space, external_key)
         WHERE external_key IS NOT NULL AND archived_at IS NULL
       DO UPDATE SET
         title = EXCLUDED.title, body = EXCLUDED.body, tags = EXCLUDED.tags,
         starts_on = EXCLUDED.starts_on, ends_on = EXCLUDED.ends_on
       RETURNING id, space, title, tags, external_key, starts_on, ends_on,
                 version, created_at, updated_at,
                 (xmax = 0) AS created,
                 (updated_at = now()) AS modified;
       ```
       Outcome: `created` -> `"created"`, else `modified` -> `"updated"`, else `"unchanged"` (normalized no-op where `trg_items_before_write` left `updated_at = OLD.updated_at`). Omitted `starts_on`/`ends_on` write `NULL` on upsert (use update mode for partial edits).
5. **`move_item_space`** (`{ id [req], expected_version [req], target_space [req], confirm_share_secret? [false], reason [req] }`):
   - Q1 locks row (`SELECT space, version, archived_at, pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AS can_access_vault FROM context.items WHERE id = $1 FOR UPDATE`). Rejects archived rows (`ITEM_ARCHIVED`), version mismatch (`VERSION_CONFLICT`), or same space (`{ changed: false }`).
   - **Pre-commit secret gate (BEFORE `UPDATE`):** If `can_access_vault = true`, run `SELECT EXISTS (SELECT 1 FROM vault.secrets WHERE item_id = $1) AS has_secret`. If `has_secret = true` and `confirm_share_secret != true`, **roll back without modifying the row** and return structured error `SECRET_SHARE_CONFIRMATION_REQUIRED` explaining that moving this item immediately exposes its `vault.secrets` to members of `target_space`, asking the model to confirm with the user and retry with `confirm_share_secret: true`.
   - Q2 executes `UPDATE context.items SET space = lower(btrim($2)) WHERE id = $1 AND version = $3 AND archived_at IS NULL RETURNING ...` and reports `audit_redaction` (`"old_data_redacted"` if `to_space IN ('family','parents')`, else `"new_data_redacted"`).
6. **`archive_item`** (`{ id?, expected_version?, file_id?, reason [req] }`):
   - Requires either (`id` + `expected_version`) OR `file_id` (mutually exclusive).
   - Item path: `UPDATE context.items SET archived_at = now() WHERE id = $1 AND version = $2 AND archived_at IS NULL RETURNING ...` (idempotent if already archived; `VERSION_CONFLICT` / `NOT_FOUND` via same-tx lookup).
   - File path: `UPDATE vault.files SET archived_at = now() WHERE id = $1 AND archived_at IS NULL RETURNING id, item_id, filename, mime_type, archived_at` (never unlinks `blob_dir` files inline).
7. **`get_file`** (`{ file_id [req], inline_image? [false] }`):
   - Reads metadata from `vault.active_files f JOIN context.items i ON i.id = f.item_id WHERE f.id = $1`.
   - Mints a short opaque in-memory download link `https://ctx.example.com/f/<tok>` (TTL **900s / 15 min**).
   - Only when `files.allow_inline_images = true`, `inline_image = true`, `mime_type IN ('image/jpeg','image/png','image/webp','image/gif')`, and byte size `<= 1.5 MiB`: reads bytes (from `blob_dir` via `O_NOFOLLOW` or legacy `BYTEA` pool) and appends `ImageContent(base64)` alongside `TextContent(metadata + download_url)`. Never inlines `image/heic`, `image/svg+xml`, `text/html`, or `application/pdf`.
8. **`create_upload_link`** (`{ item_id [req], description?, replace_file_id?, reason? }`):
   - Runs **split** `BEGIN READ ONLY` privilege checks so non-vault roles never hit `42501`:
     1. `SELECT id, space, title, pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE') AS has_vault_usage FROM context.active_items WHERE id = $1`.
     2. `SELECT pg_catalog.has_table_privilege(current_user, 'vault.files', 'INSERT') AS can_insert, pg_catalog.has_table_privilege(current_user, 'vault.files', 'UPDATE') AS can_update`.
     3. If `replace_file_id` set (requires `can_update = true`): `SELECT id, filename, mime_type FROM vault.active_files WHERE id = $1 AND item_id = $2`.
   - Mints short opaque in-memory upload link `https://ctx.example.com/u/<tok>` (TTL **600s / 10 min**, 1 file per POST).

### 6.3 Structured Errors & `InitializeResult.instructions`
- **Errors:** `CallToolResult { is_error: true }` with `{ "error": { "code", "message", "details"? } }` (never raw PG errors): `NOT_FOUND` (indistinguishable from unauthorized RLS rows), `SPACE_ACCESS_DENIED`, `VAULT_ACCESS_DENIED`, `VERSION_CONFLICT`, `ITEM_ARCHIVED`, `SECRET_SHARE_CONFIRMATION_REQUIRED`, `EXTERNAL_KEY_CONFLICT`, `INVALID_INPUT`, `QUERY_TIMEOUT`, `LOCK_TIMEOUT`.
- **`InitializeResult.instructions` (~220 tokens):** Teaches Claude iOS & Grok iOS the [AGENTS.md](../../AGENTS.md) rules - call `orient` once -> `search_items` -> `get_item`; lead every written `body` with a 1-2 line summary + EN/RU aliases and reuse catalog tags; never write raw SSNs/passports/PINs into `title`/`body` (`Last 4: 4821` only); pass `expected_version` + `reason` on edits; confirm before `move_item_space` (especially when `has_secret: true`); share `/f/<tok>` links from `get_file` and `/u/<tok>` links from `create_upload_link` without asking for base64.

---

## 7. Server-Owned File Flows & Security Controls

### 7.1 Short In-Memory CSPRNG Capability Store (`/f/<tok>`, `/u/<tok>`)
Instead of 400-character HMAC-signed JSON URLs (which mobile LLMs frequently mangle and which require signing-secret rotation + separate replay tables), `lifecontext-mcp` stores capabilities in a bounded in-memory `RwLock<HashMap<String, Capability>>` (max **500 entries**, pruned past `exp`; 256-bit OS CSPRNG -> 43-char base64url token):
- **URL length:** ~65 characters total (`https://ctx.example.com/f/<43-char-tok>` and `https://ctx.example.com/u/<43-char-tok>`) - clean in Markdown, zero metadata leakage, zero signing-key rotation, and restarts cleanly clear all tokens.
- **Log redaction:** Reverse proxy and Axum `TraceLayer` log route patterns (`/f/[REDACTED]`, `/u/[REDACTED]`) only - never raw tokens, query strings, `Authorization` headers, bodies, or file bytes.

```mermaid
sequenceDiagram
    participant Client as Claude / Grok iOS
    participant Safari as iPhone Safari
    participant VPSCaddy as Public VPS Caddy
    participant MCP as lifecontext-mcp
    participant Blobs as blob_dir (Disk)
    participant PG as PostgreSQL 18

    Note over Client,PG: Mobile Upload Flow (O(1) RAM, Zero Binaries Through LLM)
    Client->>MCP: tools/call create_upload_link (via VPS Caddy)
    MCP->>PG: READ ONLY pre-flight (vault USAGE/INSERT + active_items)
    PG-->>MCP: Authorized
    MCP-->>Client: Short link https://ctx.example.com/u/tok (10m TTL, 1 file)
    Safari->>VPSCaddy: GET /u/tok
    VPSCaddy->>MCP: Reverse proxy over Tailscale
    MCP-->>Safari: HTML-escaped upload form + nonce-CSP size-check JS
    Safari->>VPSCaddy: POST /u/tok (multipart 1 file, max 95 MiB)
    VPSCaddy->>MCP: Stream body over Tailscale
    MCP->>MCP: Lock Idle -> InFlight + sniff magic bytes (6 allowed types)
    MCP->>Blobs: Stream 64 KiB chunks to .tmp -> fsync -> rename sha256/hh/jj/hex
    MCP->>PG: BEGIN + set_config('role') + active_items FOR SHARE + INSERT vault.files + COMMIT
    MCP->>MCP: Mark token Consumed (reverts to Idle on 413/415/drop)
    MCP-->>Safari: 200 Upload confirmed

    Note over Client,PG: Unfurler-Safe Mobile Download Flow (Range Streaming)
    Client->>MCP: tools/call get_file (file_id)
    MCP->>PG: READ ONLY metadata check (vault.active_files)
    PG-->>MCP: File metadata
    MCP-->>Client: Short link https://ctx.example.com/f/tok (15m TTL)
    Safari->>VPSCaddy: GET /f/tok (unfurlers stop here, no bytes or filename leaked)
    VPSCaddy->>MCP: Proxy
    MCP-->>Safari: 1-tap generic HTML interstitial (Open File button)
    Safari->>VPSCaddy: POST /f/tok (human tap, same-origin check)
    VPSCaddy->>MCP: Proxy
    MCP-->>Safari: 303 /f/tok/raw + Set-Cookie lc_dl (HttpOnly, SameSite=Strict)
    Safari->>VPSCaddy: GET / HEAD /f/tok/raw (Cookie + Range bytes=...)
    VPSCaddy->>MCP: Proxy
    MCP->>PG: READ ONLY RLS re-check (vault.files WHERE archived_at IS NULL)
    PG-->>MCP: external_uri = blob:sha256/hex + mime_type
    MCP->>Blobs: Open validated hex path (O_NOFOLLOW)
    MCP-->>Safari: 206 Partial Content + strict CSP / Content-Disposition
```

### 7.2 Unfurler-Safe Mobile Downloads (`/f/<tok>`)
Consumer chat clients and messaging apps often pre-fetch URLs to render link cards. A bare `GET` must never hand a raw passport scan to an unfurler:

1. **`GET /f/<tok>` (1-Tap Interstitial):** Verifies token exists and is unexpired (TTL **900s / 15 min**). Returns a tiny generic HTML page (*"lifecontext - Open File"*, **omitting the filename/title** so unfurlers learn nothing) with a single `<form method="post" action="/f/<tok>">` button (**Open / Download File**), `CSP: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: private, no-store`.
2. **`POST /f/<tok>` (Human Tap Activation):** Checks same-origin (`Origin == public_base_url` or `Sec-Fetch-Site: same-origin`), stores a random 128-bit browser nonce on the capability, sets `Set-Cookie: lc_dl=<nonce>; Path=/f/<tok>; HttpOnly; Secure; SameSite=Strict; Max-Age=120`, and replies `303 See Other` -> `/f/<tok>/raw`.
3. **`GET` / `HEAD /f/<tok>/raw` (Streaming Delivery):**
   - Verifies both `<tok>` (unexpired) AND the `lc_dl` cookie (`subtle::ConstantTimeEq`).
   - Opens short `BEGIN READ ONLY` + `with_user_tx(uid)` (`statement_timeout = '30s'`) to fetch `vault.files WHERE id = $1 AND archived_at IS NULL` (re-enforcing RLS at download time; archived/revoked/unauthorized -> `404`).
   - **Blob path (`external_uri = 'blob:sha256/<64-hex>'`):** Validates exact 64 lowercase hex chars `[0-9a-f]`, opens `<blob_dir>/sha256/<hh>/<jj>/<hex>` with `O_NOFOLLOW`, and streams in 64 KiB chunks (`tokio_util::io::ReaderStream`) with full `Accept-Ranges: bytes` + `206 Partial Content` for iOS Safari PDF/QuickLook viewing.
   - **Legacy inline `BYTEA` path (`data IS NOT NULL`):** Reads via the dedicated 2-conn `BYTEA` pool, immediately commits, and serves `200 OK` **without** `Accept-Ranges` (eliminates Safari multi-range TOAST amplification).
   - **Strict XSS / MIME Headers:** Always send `X-Content-Type-Options: nosniff`, `Cache-Control: private, no-store`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, sanitized ASCII `filename="..."` + RFC 5987 `filename*=UTF-8''...`.
     - **Inline preview allowlist (ONLY 6 binary types):** `application/pdf`, `image/jpeg`, `image/png`, `image/gif`, `image/webp`, `image/heic` -> `Content-Disposition: inline` + `CSP: default-src 'none'; script-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'`.
     - **Everything else** (`text/plain`, `text/html`, `image/svg+xml`, `application/octet-stream`, etc.) -> forced `Content-Disposition: attachment` + `CSP: default-src 'none'; sandbox; frame-ancestors 'none'`.

### 7.3 Race-Free Mobile Uploads (`GET /u/<tok>` & `POST /u/<tok>`)
- **Single file per upload link (TTL 600s / 10 min):** `<input type="file" name="file" accept="application/pdf,image/*">` (no `multiple`, no `capture` so iOS Safari offers Photo Library / Camera / Files / Scan Document).
- **Safe HTML + tiny nonce-CSP UX script (`assets/upload.html`):**
  - **Strict HTML-escaping** on all rendered DB fields (`item.title`, `space`, `replacing_file.filename`, errors).
  - ~20 lines of inline JS gated by a per-request CSPRNG `script-src 'nonce-<rand>'` (`CSP: default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-<rand>'; form-action 'self'; frame-ancestors 'none'`): validates `file.size <= max_blob_bytes` client-side before burning cellular data, disables Submit on tap to prevent double-submits, and shows upload status (degrades cleanly to plain HTML form if JS is disabled).
- **2-Phase In-Flight Lock (`Idle -> InFlight -> Consumed`):**
  - `POST /u/<tok>` validates `Origin == public_base_url` (or `Sec-Fetch-Site: same-origin`) and atomically transitions `Idle -> InFlight` (double-tap returns `409 Upload already in progress`).
  - If streaming validation fails (`413` over `max_blob_bytes`, `415` disallowed magic bytes) or the cellular upload drops mid-stream, the drop guard reverts `InFlight -> Idle` so the user can retry without burning the link.
  - Only after PostgreSQL commits does the state transition `InFlight -> Consumed`.
- **Streaming Upload Pipeline (`max_concurrent_transfers = 2`, O(1) RAM):**
  1. Disable Axum's 2 MiB default limit only on `POST /u/<tok>`; enforce streaming cap `max_blob_bytes` (default **95 MiB** = `99,614,720` B; configurable higher under Caddy).
  2. Sniff the first `>= 12` bytes against the strict 6-type allowlist (`application/pdf`, `image/jpeg`, `image/png`, `image/gif`, `image/webp`, `image/heic` including `msf1`); immediately reject HTML/SVG/JS/unknown with `415`.
  3. Stream chunks into `<blob_dir>/.tmp/<uuidv7>.part` while hashing SHA-256; `fsync` file, atomically hardlink/rename-if-absent to `<blob_dir>/sha256/<hh>/<jj>/<64-hex>`, `fsync` parent dir. Never `unlink` final blobs in the request path.
  4. Commit via `with_user_tx(uid, actor, reason, timeout = 30s)`:
     ```sql
     -- Re-verify active parent item inside write tx (closes archive/space-move TOCTOU)
     SELECT 1 FROM context.active_items WHERE id = $1::uuid FOR SHARE;
     -- Optional append-only replacement
     UPDATE vault.files SET archived_at = now()
     WHERE id = $replace_file_id AND item_id = $1::uuid AND archived_at IS NULL RETURNING id;
     -- Insert server-owned blob metadata row
     INSERT INTO vault.files (item_id, filename, description, mime_type, external_uri, checksum)
     VALUES ($1, $filename, $description, $mime_type, 'blob:sha256/' || $sha256, $sha256)
     RETURNING id, filename, mime_type, checksum, created_at;
     ```
     Map `23505` (`uq_vault_files_item_uri` on duplicate blob on same item) -> `409`, `42501` -> `403`, `23514` -> `422`.

### 7.4 Rate Limiting, Concurrency & Prompt-Injection Containment
- **Edge + in-process limits (no `tower_governor` needed):**
  - Public VPS Caddy handles coarse edge rate limiting / TLS / body caps (avoiding shared cloud-NAT false throttles on `/mcp`).
  - In-process `tower::limit::ConcurrencyLimitLayer`: max `16` concurrent `/mcp` requests (30s timeout), max `2` concurrent file downloads/uploads (120s timeout), plus `10/min` per-user cap on `create_upload_link` inside the capability store.
- **Prompt-injection containment:** 8 narrow tools (no SQL), native per-user RLS, no hard `DELETE`/DDL, `move_item_space` pre-commit secret gate, `vault.secrets` unreachable from mobile, zero arbitrary outbound HTTP (configured Rauthy token/JWKS endpoint only).

---

## 8. Crate Layout, Unified Configuration, Deployment & Test Plan

### 8.1 Virtual Cargo Workspace (Aligned with `rmcp 3.13`)
Use a clean virtual Cargo workspace (`members = ["crates/lifecontext", "crates/lifecontext-mcp"]`, `default-members = ["crates/lifecontext"]`, `resolver = "3"`) so `.cargo/config.toml` aliases (`cargo migrate`, `cargo migrate-status`, `cargo db-check` -> `cargo run -p lifecontext -- ...`) compile zero web/MCP crates. Add alias `mcp = "run -p lifecontext-mcp --"`.

Unified dependency tree aligned with `rmcp 3.13.0` (Edition 2024, MSRV 1.88, `rustls` + `ring`, zero OpenSSL, no duplicate crypto/HTTP major versions):
- `rmcp = { version = "3.13", features = ["server", "macros", "schemars", "transport-streamable-http-server"] }`, `schemars = "1"`
- `axum = { version = "0.8", features = ["multipart"] }`, `tower = "0.5"`, `tower-http = { version = "0.7", features = ["cors", "set-header", "timeout", "trace", "request-id"] }`, `tokio-util = { version = "0.7", features = ["io"] }`
- `sqlx = "0.8"` (`runtime-tokio`, `tls-rustls-ring-webpki`, `postgres`, plus `uuid`, `chrono`, `json` in `lifecontext-mcp` only - 100% pure Rust, zero `libsqlite3-sys` C dependency; mirrors `normalize_database_url` from `crates/lifecontext/src/main.rs`)
- `jsonwebtoken = { version = "12", features = ["rust_crypto", "use_pem"] }` + `ed25519-dalek = { version = "3", features = ["pkcs8"] }` (already pulled by `jsonwebtoken 12` `rust_crypto`; pure-Rust EdDSA signing via `EncodingKey::from_ed_pem` on `oauth_ed25519.pem`, deriving the in-memory public key for `DecodingKey::from_ed_der`, plus Rauthy `id_token` verification), `reqwest = { version = "0.13", default-features = false, features = ["json", "rustls-no-provider", "http2"] }` (shares `ring` with `sqlx` via `rustls::crypto::ring::default_provider().install_default()`), `sha2 = "0.11"`, `base64 = "0.23"`, `rand = "0.10"`, `subtle = "2"`, `secrecy = "0.10"`
- `serde = "1"`, `serde_json = "1"`, `toml = "1"`, `uuid = { version = "1", features = ["v7", "serde"] }`, `chrono = "0.4"`, `tracing = "0.1"`, `tracing-subscriber = "0.3"`

```text
crates/lifecontext-mcp/
|-- Cargo.toml
|-- assets/
|   |-- download.html           # 1-tap unfurler-safe interstitial (include_str!)
|   `-- upload.html             # HTML-escaped upload form + ~20-line nonce-CSP JS (include_str!)
|-- src/
|   |-- main.rs                 # CLI (`serve`, `gc-blobs`, `revoke`, `healthcheck`), boot self-check, SIGTERM drain
|   |-- config.rs               # Unified TOML + env/*_FILE secrets (`secrecy::SecretString`)
|   |-- db.rs                   # Main PgPool (8) + legacy BYTEA PgPool (2), `with_user_tx`, `after_release`
|   |-- oauth/
|   |   |-- mod.rs              # RFC 9728 + RFC 8414 metadata, local Ed25519 JWT validator, AuthContext middleware
|   |   |-- broker.rs           # /oauth/authorize, /oauth/callback (Rauthy PKCE+EdDSA), /oauth/token, /oauth/revoke
|   |   `-- store.rs            # PostgreSQL `mcp.refresh_tokens` (`FOR UPDATE` rotation + 15s grace + pruning)
|   |-- mcp.rs                  # StreamableHttpService, 8 typed tools, server instructions
|   |-- files/
|   |   |-- mod.rs              # 6-type magic-byte sniffer, filename sanitizer, MIME/CSP helper
|   |   |-- capabilities.rs     # Bounded (500) in-memory CSPRNG store + 2-phase upload lock
|   |   |-- storage.rs          # O(1) atomic blob_dir writes, O_NOFOLLOW reads, `gc-blobs`
|   |   |-- download.rs         # GET /f/:tok, POST /f/:tok, GET/HEAD /f/:tok/raw (Range + legacy BYTEA)
|   |   `-- upload.rs           # GET /u/:tok, POST /u/:tok (1-file streaming multipart)
|   |-- health.rs               # GET /healthz & non-proxied internal GET /readyz
|   `-- telemetry.rs            # JSON/compact tracing + strict redaction
`-- tests/                      # Rust HTTP + PG18 end-to-end integration tests
```

### 8.2 Unified Configuration (`/etc/lifecontext/mcp.toml` + Secret Env Vars)
Secrets are loaded strictly from env vars or `*_FILE` paths (matching NixOS `sops` / systemd `LoadCredential=`):
- `LIFECONTEXT_MCP_CONFIG` (path to `mcp.toml`)
- `LIFECONTEXT_DB_URL` / `LIFECONTEXT_DB_URL_FILE` (`lifecontext_mcp` proxy DSN)
- `LIFECONTEXT_OAUTH_SIGNING_KEY_FILE` (`0600` PKCS#8 Ed25519 PEM, generated via `openssl genpkey -algorithm ED25519`)
- `RUST_LOG` (default `info,lifecontext_mcp=info,sqlx=warn`)

```toml
[server]
bind_addr = "<homelab-ts-ip>:8090"    # Tailscale interface only (or 127.0.0.1:8090 behind local Caddy)
public_base_url = "https://ctx.example.com"
db_max_connections = 8                # + 2 legacy BYTEA pool = 10 (<= CONNECTION LIMIT 20)
db_statement_timeout_ms = 10000
db_file_statement_timeout_ms = 30000

[auth]
rauthy_public_issuer = "https://id.ts.example.com/auth/v1"
# Direct loopback avoids Caddy/DNS hairpinning; broker sends Host: id.ts.example.com + X-Forwarded-Proto: https
rauthy_internal_url = "http://127.0.0.1:8085"
rauthy_client_id = "lifecontext-mcp"
access_token_ttl_secs = 900           # 15 min
refresh_token_ttl_secs = 2592000      # 30 days
# Canonical browser origins without :443 (used directly by tower-http CORS; config.rs appends :443 for rmcp)
allowed_origins = [
  "https://claude.ai",
  "https://claude.com",
  "https://grok.com",
  "https://www.grok.com",
]

[[auth.clients]]
client_id = "claude-lifecontext"
actor = "claude-mcp"
redirect_uris = [
  "https://claude.ai/api/mcp/auth_callback",
  "https://claude.com/api/mcp/auth_callback",
]

[[auth.clients]]
client_id = "grok-lifecontext"
actor = "grok-mcp"
redirect_uris = [
  "https://grok.com/connectors-oauth-exchange-code/",
  "https://grok.com/connectors-oauth-exchange-code",
  "https://www.grok.com/connectors-oauth-exchange-code/",
  "https://www.grok.com/connectors-oauth-exchange-code",
]

[files]
blob_dir = "/var/lib/lifecontext/blobs"
inline_threshold_bytes = 0            # 0 = all MCP uploads stream to blob_dir (O(1) RAM)
max_blob_bytes = 99614720             # 95 MiB default (configurable higher under VPS Caddy)
download_ttl_secs = 900               # 15 min
upload_ttl_secs = 600                 # 10 min
max_inline_image_bytes = 1572864      # 1.5 MiB
max_concurrent_transfers = 2
allow_inline_images = true
# User mappings live in PostgreSQL `mcp.users` (INSERT INTO mcp.users (rauthy_sub, db_role) VALUES (...);)
```

### 8.3 Deployment, Health & CI Test Plan
- **Homelab deployment (NixOS systemd service or rootless Podman quadlet):** Hardened non-root `lifecontext-mcp` unit (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `StateDirectory=lifecontext`, `MemoryMax=512M`, secrets via `sops` / `LoadCredential=`, graceful `SIGTERM` drain). Multi-stage Dockerfile (`rust:1-slim@sha256:<digest>` `>= 1.88` -> `gcr.io/distroless/cc-debian12:nonroot`, `read_only: true`, `cap_drop: [ALL]`) also supported for container hosts.
- **Health endpoints:** `GET /healthz` (unauthenticated liveness) and internal-only `GET /readyz` (blocked with `404` at Public VPS Caddy AND rejected in `lifecontext-mcp` if `X-Forwarded-For` / `X-Forwarded-Proto` is present or peer is not loopback/local probe; checks `SELECT 1` on PG18 + `blob_dir` writability, zero DSN/error leakage).
- **CI & Test Suite (extends `.github/workflows/ci.yml` against stock `postgres:18`):**
  1. `cargo clippy --workspace --all-targets -- -D warnings` + existing `cargo migrate` / `cargo db-check` smoke checks.
  2. Transactional `tests/04_mcp_proxy_role.sql`: verifies `lifecontext_mcp` zero-grant fail-closed denial on `context.*`/`vault.*` before role switch, `mcp.refresh_tokens` mutual isolation (`lifecontext_mcp` can access `mcp`; `alice`/`bob` get `42501` on `mcp`), `set_config('role', ..., true)`, `context.acting_role()` attribution, `RESET ROLE`, and instant `REVOKE alice FROM lifecontext_mcp;` kill-switch.
  3. Unit tests (`cargo test -p lifecontext-mcp --lib`): OAuth broker PKCE `S256` rejection of `plain`/bad verifier, `state`/`nonce` replay rejection, Ed25519 JWT mint/verify, capability store TTL/cap/2-phase lock (`Idle -> InFlight -> Idle` on error, `-> Consumed` on commit), 6-type magic-byte sniffer (rejecting HTML/SVG/JS), HTML escaping, filename sanitizer, `blob:sha256/` path validator.
  4. E2E Rust + PG18 integration tests (`cargo test -p lifecontext-mcp --test '*'`): mock Rauthy OIDC server (`EdDSA` JWKS + `/oidc/token` with `Host` header assertion) -> full OAuth 2.1 broker handshake -> `mcp.refresh_tokens` `FOR UPDATE` rotation, 15s grace window, reuse-detection family revocation, and expiry pruning -> all 8 MCP tools + RLS isolation (`alice`/`bob`/`kid_novault`), `move_item_space` pre-commit `SECRET_SHARE_CONFIRMATION_REQUIRED` gate, `save_item` concurrent upsert outcome accuracy, upload -> `GET /f/:tok` interstitial (no bytes leaked) -> `POST /f/:tok` cookie -> `GET`/`HEAD`/`Range: 206` on `blob_dir` + `200 OK` without `Accept-Ranges` on legacy inline `BYTEA` + strict CSP/attachment headers, `FOR SHARE` TOCTOU + `replace_file_id`, `gc-blobs` orphan sweep (asserting `current_user = 'context'`), and log-redaction test asserting zero tokens, secrets, or file bytes in `tracing` output.

---

## 9. Open Decisions

1. **Rauthy backend hop (`rauthy_internal_url`):** Default to direct loopback `http://127.0.0.1:8085` (sending `Host: id.ts.example.com` + `X-Forwarded-Proto: https`, avoiding Caddy/DNS hairpinning) or route via homelab Caddy `https://id.ts.example.com`?
2. **v2 CIMD & ChatGPT support:** If adding ChatGPT iOS/Web later, add a `chatgpt-lifecontext` static client (`https://chatgpt.com/connector_platform_oauth_redirect`, already supported cleanly via the broker's RFC 9207 `iss` parameter) or add allowlisted CIMD support to the broker.
3. **v1.1 image downscaling for LLM vision:** Add an optional pure-Rust `image`-crate downscaler (`<= 1568px` JPEG) so oversized phone photos and HEIC scans can be visually inspected via `get_file(inline_image: true)`, or keep v1 strictly zero-transcoding?
4. **SQL-visible `blob_dir` file sizes (future):** If `psql` CLI queries should also see byte sizes for `blob:sha256/...` rows (where generated `vault.files.size_bytes` is `NULL`), add an optional non-breaking migration adding `external_size_bytes BIGINT` to `vault.files`.
