# Rauthy External-AS Stack (`lifecontext` + Rauthy v0.38.2 + PostgreSQL 18 + `pi`)

Self-contained local Docker / Podman Compose stack pairing **Rauthy v0.38.2** (external OAuth 2.1 Authorization Server + OIDC IdP), **PostgreSQL 18**, and **`lifecontext`** (RFC 9728 Protected Resource Server + scoped RLS) with **group-gated JIT peer provisioning** (zero `bootstrap`, zero `/invite/...` links, zero runtime admin).

> **LOCAL DEVELOPMENT ONLY.** This stack runs plain HTTP on `127.0.0.1`, sets Rauthy `cookie_mode = 'danger-insecure'`, and uses throwaway dev defaults. Never expose it outside localhost.

## Architecture & Ports

| Service | Host URL | Internal URL | Role |
|---|---|---|---|
| `rauthy` | `http://localhost:8085` | `http://rauthy:8085` | External OAuth 2.1 AS + OIDC IdP (`iss = http://localhost:8085/auth/v1`) |
| `lifecontext` | `http://localhost:8090` | `http://lifecontext:8090` | MCP Resource Server (`http://localhost:8090/mcp`) + Web Console (`/`) |
| `postgres` | internal only | `postgres:5432` | PostgreSQL 18 with `lifecontext roles-sql` + automated `lifecontext migrate` |

Pre-seeded Rauthy entities (`rauthy.toml` + `bootstrap/`):
- **Single group:** `lifecontext` (`bootstrap/groups.json`) -- gates both `/mcp` and Web Console via `registration = "group"` and `allowed_groups = ["lifecontext"]`.
- **Canonical MCP scopes (`bootstrap/scopes.json`):** `context:read`, `context:write`, `vault:read`, `vault:write`, `sharing:write`. Both `[ephemeral_clients]` (CIMD) and `[dynamic_clients]` (DCR) set `default_scopes = ['openid', 'email', 'groups']` so access tokens always include `groups` and `email`.
- **Public PKCE client:** `lifecontext-console` (`bootstrap/clients.json`) for Web Console `/oauth/callback` and OIDC Back-Channel Logout (`/oauth/backchannel-logout/rauthy`).
- **RFC 8252 & RFC 8707:** `rfc_8252_enable = true` (ephemeral loopback ports) and `allowed_resources = ['http://localhost:8090/mcp']` on both CIMD and DCR.
- **Vault secrets default off:** `lifecontext.toml` sets `allow_secrets = false` and keeps `vault:read`, `vault:write`, and `sharing:write` opt-in (only `context:read context:write` are challenged initially). Flip `allow_secrets = true` in `lifecontext.toml` and rebuild if you want to test `get_secret` / `set_secret`.
- **Local test accounts (`bootstrap/users.json` + admin):**
  - `demo@localhost` / `LocalDevUser123!` -- member of group `lifecontext` (auto-provisioned as a flat peer user on first `/mcp` call or Web Console login).
  - `outsider@localhost` / `LocalDevOutsider123!` -- NOT in group `lifecontext` (rejected with `403 access_denied` to demonstrate live group-gating).
  - `admin@localhost` / `LocalDevAdmin123!` -- Rauthy Admin UI account (`http://localhost:8085/auth/v1/admin`).

Why plain HTTP on `localhost` works cleanly here:
- `pi` v1.10.0 allows plain `http://` for loopback (`localhost`, `127.0.0.1`, `[::1]`).
- `lifecontext` allows `http://localhost` for `public_base_url` and `auth.provider.issuer`.
- Modern browsers treat `http://localhost` as a Secure Context (WebAuthn passkeys work without trusting a local CA).
- `lifecontext` reaches Rauthy internally via `internal_url = "http://rauthy:8085"` with `forward_public_host = true`, so browser, `pi`, and `lifecontext` all agree on `iss = http://localhost:8085/auth/v1` and `resource = http://localhost:8090/mcp`.
- Config files are layered via tiny `Dockerfile.*` wrappers instead of host bind mounts, so the stack works identically on Docker and macOS Podman (even when the repository lives under `/Volumes/*` outside the Podman VM's default `/Users` mount).

## 1. Build & Start the Stack

### Option A: macOS Podman + Nix (`docker-compose`)

Ensure your Podman machine is running (`podman machine start`), then from the **repository root**:

```bash
# 1. Build the base lifecontext image (skips local target/ via --ignorefile):
podman build \
  --ignorefile examples/integrations/rauthy-external-as/.dockerignore \
  -f examples/integrations/docker/Dockerfile \
  -t localhost/lifecontext-local:dev .

# 2. Bring up the full stack via docker-compose talking to the Podman socket:
cd examples/integrations/rauthy-external-as
export DOCKER_HOST="unix://$(podman machine inspect --format '{{.ConnectionInfo.PodmanSocket.Path}}')"
nix run nixpkgs#docker-compose -- up -d --build
```

### Option B: Docker Desktop / OrbStack / Colima / Linux Docker

From the **repository root**:

```bash
docker build \
  -f examples/integrations/docker/Dockerfile \
  -t localhost/lifecontext-local:dev .

cd examples/integrations/rauthy-external-as
docker compose up -d --build
```

*(Optionally `cp .env.example .env` before `up` to customize the throwaway local passwords or keys.)*

### Verify Live Services

```bash
curl -fsS http://localhost:8085/auth/v1/ping && echo "rauthy ok"
curl -fsS http://localhost:8090/.well-known/oauth-protected-resource/mcp && echo

# Podman:
podman exec rauthy-external-as-lifecontext-1 lifecontext doctor
# Or Docker Compose:
# docker compose exec lifecontext lifecontext doctor
```

`context.users` starts completely empty (`0 enabled users`) -- no bootstrap or invite step is needed.

## 2. Connect `pi` (or Open the Web Console) Directly

Any Rauthy user in group `lifecontext` is auto-provisioned as an isolated flat peer user on their first `/mcp` call or Web Console login.

### Connect `pi` via Rauthy OAuth 2.1

```bash
# Uses auto registration (CIMD via https://pi.dev/oauth/client.json, falling back to DCR):
pi mcp add lifecontext-local --url http://localhost:8090/mcp

# Or force 100% offline RFC 7591 DCR (no outbound request from Rauthy to pi.dev):
# pi mcp add lifecontext-local --url http://localhost:8090/mcp --oauth-client-registration dcr

# Run the browser OAuth 2.1 login flow and sign in as `demo@localhost` / `LocalDevUser123!`:
pi mcp login lifecontext-local

# Verify connection status:
pi mcp list
```

Alternatively, merge [pi-mcp.json](./pi-mcp.json) into `~/.pi/agent/mcp.json` (global) or `.pi/mcp.json` (project-local, passing `-l` to `pi mcp login`). To opt a `pi` client into vault file/secret tools or circle sharing, add `"oauth": { "scope": "context:read context:write vault:read vault:write sharing:write" }` to the server entry and re-run `pi mcp login`.

### Run Test MCP Tools in `pi`

Start `pi` and run:

```text
Use the lifecontext-local MCP server to run orient, then save_item a short note titled "Rauthy MCP smoke test", and run orient again to confirm it was stored.
```

You can also open the Web Console at `http://localhost:8090/` and sign in with `demo@localhost` / `LocalDevUser123!` to view the same items, linked identities, active browser sessions, and recent auth activity. To verify live group-gating, try signing in as `outsider@localhost` / `LocalDevOutsider123!` -- `lifecontext` rejects the request with `403` because `outsider` is not in group `lifecontext`.

## 3. Inspect & Revoke Access in Rauthy

Because `lifecontext` verifies Rauthy-issued JWTs directly and Rauthy has `token_revoke_on_logout = true` + `backchannel_logout = true`:

1. Open the Rauthy Admin UI at `http://localhost:8085/auth/v1/admin` (`admin@localhost` / `LocalDevAdmin123!`).
2. Under **Sessions**, delete/invalidate active sessions to block refresh and trigger back-channel logout.
3. Under **Users -> demo@localhost -> Groups**, removing `lifecontext` immediately rejects future logins and newly issued tokens (live group gate).
4. For immediate revocation of already-issued short-lived access tokens inside `lifecontext`, sign out all browsers from the Web Console (`Settings -> Account`) or run the offline CLI:

```bash
nix run nixpkgs#docker-compose -- run --rm --no-deps \
  -e DATABASE_URL="postgresql://context:${CONTEXT_OWNER_PASSWORD:-local-owner-dev-pass}@postgres:5432/context" \
  lifecontext users revoke-sessions demo
```

5. Clear cached OAuth tokens inside `pi`:

```bash
pi mcp logout lifecontext-local
```

## Reset Local State

```bash
# Podman:
nix run nixpkgs#docker-compose -- down -v
# Docker Compose:
# docker compose down -v
```
