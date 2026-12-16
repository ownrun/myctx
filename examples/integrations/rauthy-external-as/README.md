# Try Rauthy as the external authorization server

Use this sandbox to test agent access with a local MCP client. **Local development only.** The [stack](docker-compose.yml) uses HTTP and throwaway credentials. Keep it on loopback.

The [Rauthy configuration](rauthy.toml) controls client registration and resource binding. Compare the [console client](bootstrap/clients.json) and [available scopes](bootstrap/scopes.json) with the [server configuration](lifecontext.toml) when adapting the example.

<!-- contents -->
| Contents | Jump to |
| --- | --- |
| [1. Build & Start the Stack](#1-build--start-the-stack) | [1.1 Option A: macOS Podman + Nix (`docker-compose`)](#11-option-a-macos-podman--nix-docker-compose) &middot; [1.2 Option B: Docker Desktop / OrbStack / Colima / Linux Docker](#12-option-b-docker-desktop--orbstack--colima--linux-docker) &middot; [1.3 Verify Live Services](#13-verify-live-services) |
| [2. Connect a client](#2-connect-a-client) | [2.1 Connect `pi` via Rauthy OAuth 2.1](#21-connect-pi-via-rauthy-oauth-21) &middot; [2.2 Test MCP tools in `pi`](#22-test-mcp-tools-in-pi) |
| [3. Inspect & Revoke Access in Rauthy](#3-inspect--revoke-access-in-rauthy) |  |
| [4. Reset Local State](#4-reset-local-state) |  |
<!-- /contents -->

## 1. Build & Start the Stack

<a name="option-a-macos-podman--nix-docker-compose"></a>

### 1.1 Option A: macOS Podman + Nix (`docker-compose`)

Ensure your Podman machine is running (`podman machine start`), then from the **repository root**:

```bash
# 1. Build the base lifecontext image (skips local target/ via --ignorefile):
podman build \
  --ignorefile examples/integrations/docker/Dockerfile.dockerignore \
  -f examples/integrations/docker/Dockerfile \
  -t localhost/lifecontext-local:dev .

# 2. Bring up the full stack via docker-compose talking to the Podman socket:
cd examples/integrations/rauthy-external-as
export DOCKER_HOST="unix://$(podman machine inspect --format '{{.ConnectionInfo.PodmanSocket.Path}}')"
nix run nixpkgs#docker-compose -- up -d --build
```

<a name="option-b-docker-desktop--orbstack--colima--linux-docker"></a>

### 1.2 Option B: Docker Desktop / OrbStack / Colima / Linux Docker

From the **repository root**:

```bash
docker build \
  -f examples/integrations/docker/Dockerfile \
  -t localhost/lifecontext-local:dev .

cd examples/integrations/rauthy-external-as
docker compose up -d --build
```

Run the remaining commands from this directory. With Podman and Nix, substitute `nix run nixpkgs#docker-compose --` for `docker compose` throughout.

<a name="verify-live-services"></a>

### 1.3 Verify Live Services

```bash
curl -fsS http://localhost:8085/auth/v1/ping && echo "rauthy ok"
curl -fsS http://localhost:8085/auth/v1/.well-known/openid-configuration && echo
curl -fsS http://localhost:8090/.well-known/oauth-protected-resource/mcp && echo

docker compose exec lifecontext lifecontext doctor
```

Compare the discovery issuer with `authorization_servers` in the MCP metadata, including the trailing slash. The resource must match the URL you pass to `pi`.

## 2. Connect a client

Use the [test accounts and passwords](bootstrap/users.json). First sign-in provisions the group member automatically.

<a name="connect-pi-via-rauthy-oauth-21"></a>

### 2.1 Connect `pi` via Rauthy OAuth 2.1

```bash
# Uses auto registration (CIMD via https://pi.dev/oauth/client.json, falling back to DCR):
pi mcp add lifecontext-local --url http://localhost:8090/mcp

# Or force 100% offline RFC 7591 DCR (no outbound request from Rauthy to pi.dev):
# pi mcp add lifecontext-local --url http://localhost:8090/mcp --oauth-client-registration dcr

# Choose the demo account in the browser.
pi mcp login lifecontext-local

# Verify connection status:
pi mcp list
```

Alternatively, merge [pi-mcp.json](./pi-mcp.json) into `~/.pi/agent/mcp.json` or the project-local `.pi/mcp.json`. For a project-local entry pass `-l` to `pi mcp login`.

<a name="test-mcp-tools-in-pi"></a>

### 2.2 Test MCP tools in `pi`

Use `lifecontext-local` in place of `lifecontext` in the [two-chat prompts](../../../README.md#try-it-in-two-chats).

Open the [Web Console](http://localhost:8090/) with the same account to check the saved note. Try the outsider account in a private window to verify that the group restriction blocks access.

## 3. Inspect & Revoke Access in Rauthy

1. Open the [Rauthy Admin UI](http://localhost:8085/auth/v1/admin) with the administrator credentials from your [environment](.env.example).
2. Under **Sessions**, delete/invalidate active sessions to block refresh and trigger back-channel logout.
3. Under **Users -> demo@localhost -> Groups**, removing `lifecontext` immediately rejects future logins and newly issued tokens (live group gate).
4. Check the account name using `docker compose run --rm --no-deps lifecontext-migrate users list`. Substitute that username for `demo` below. For immediate revocation of already-issued short-lived access tokens inside `lifecontext`, sign out all browsers from the Web Console (`Settings -> Account`) or run the offline CLI:

```bash
docker compose run --rm --no-deps \
  lifecontext-migrate users revoke-sessions demo
```

5. Clear cached OAuth tokens inside `pi`:

```bash
pi mcp logout lifecontext-local
```

<a name="reset-local-state"></a>

## 4. Reset Local State

Use `docker compose down` to keep the sandbox data. To delete the local database, identity provider state and uploaded files, run this in the sandbox directory.

```bash
docker compose down -v
```
