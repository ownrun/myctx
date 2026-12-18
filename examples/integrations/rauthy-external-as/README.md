# Local MCP agent demo (Rauthy OAuth 2.1)

[Documentation map](../../../docs/README.md) | [Connect an agent](../../../docs/agent-setup.md) | [Examples index](../../README.md)

Connect `pi`, Claude Code, or Codex to a local `lifecontext` over OAuth 2.1. **Local development only:** the [Compose stack](docker-compose.yml) uses plain HTTP and throwaway credentials. For production, adapt [rauthy.toml](rauthy.toml), [clients.json](bootstrap/clients.json), [scopes.json](bootstrap/scopes.json), and [lifecontext.toml](lifecontext.toml) per [setup](../../../docs/setup.md).

<!-- contents -->
| Contents | Jump to |
| --- | --- |
| [1. Start](#1-start) | [1.1 Verify](#11-verify) |
| [2. Connect](#2-connect) | [2.1 Test](#21-test) |
| [3. Revoke](#3-revoke) |  |
| [4. Reset](#4-reset) |  |
<!-- /contents -->

<a name="start-the-stack"></a>

## 1. Start

From the **repository root**:

```bash
docker build \
  -f examples/integrations/docker/Dockerfile \
  -t localhost/lifecontext-local:dev .

cd examples/integrations/rauthy-external-as
docker compose up -d --build
```

Run later commands from `examples/integrations/rauthy-external-as`.

<details>
<summary>macOS Podman + Nix</summary>

After `podman machine start`:

```bash
podman build \
  --ignorefile examples/integrations/docker/Dockerfile.dockerignore \
  -f examples/integrations/docker/Dockerfile \
  -t localhost/lifecontext-local:dev .

cd examples/integrations/rauthy-external-as
export DOCKER_HOST="unix://$(podman machine inspect --format '{{.ConnectionInfo.PodmanSocket.Path}}')"
nix run nixpkgs#docker-compose -- up -d --build
```

Below, use `nix run nixpkgs#docker-compose --` for `docker compose`.

</details>

<a name="verify-live-services"></a>

### 1.1 Verify

```bash
curl -fsS http://localhost:8085/auth/v1/ping && echo "rauthy ok"
curl -fsS http://localhost:8085/auth/v1/.well-known/openid-configuration && echo
curl -fsS http://localhost:8090/.well-known/oauth-protected-resource/mcp && echo

docker compose exec lifecontext lifecontext doctor
```

Discovery `issuer` must match `authorization_servers` exactly, trailing slash included; `resource` must be `http://localhost:8090/mcp`.

<a name="connect-a-client"></a>
<a name="connect-pi-via-rauthy-oauth-21"></a>

## 2. Connect

Use `demo@localhost` and its [test password](bootstrap/users.json). First sign-in creates the group member's account. Save the outsider account for the access check. Initial scopes: `context:read`, `context:write`; `vault:*` and `sharing:write` are opt-in.

```bash
# Auto: CIMD via https://pi.dev/oauth/client.json, then DCR
pi mcp add lifecontext-local --url http://localhost:8090/mcp
# Offline: DCR only
# pi mcp add lifecontext-local --url http://localhost:8090/mcp --oauth-client-registration dcr
pi mcp login lifecontext-local
pi mcp list
```

Or merge [pi-mcp.json](pi-mcp.json) into `~/.pi/agent/mcp.json`, or `.pi/mcp.json` with `pi mcp login -l`.

Claude Code or Codex: follow [Connect one client](../../../docs/agent-setup.md#connect-one-client) with `http://localhost:8090/mcp`.

<a name="test-mcp-tools-in-pi"></a>

### 2.1 Test

1. Run the [`orient` check](../../../docs/agent-setup.md#check-the-connection); confirm username and `effective_scopes`.
2. Follow the [two-chat example](../../../README.md#try-it-in-two-chats) with server `lifecontext-local`. Skip the share, update the note, then ask again in a fresh chat. You should get the side entrance. The sandbox blocks the outsider account and disables secret tools.
3. The [Web Console](http://localhost:8090/) shows the record's `actor_app` revision history; the outsider account (private window) is blocked.

<a name="inspect-and-revoke-access"></a>

## 3. Revoke

1. Open the [Rauthy Admin UI](http://localhost:8085/auth/v1/admin) with [.env.example](.env.example) credentials.
2. **Sessions**: delete sessions (stops refresh, triggers back-channel logout).
3. **Users > demo@localhost > Groups**: remove `lifecontext` to block new logins and tokens.
4. To revoke issued tokens immediately, follow the [session guide](../../../docs/operations.md#manage-people-and-sessions) or run the following commands. Replace `<username>` with the name from the connection test.
   ```bash
   docker compose run --rm --no-deps lifecontext-migrate users list
   docker compose run --rm --no-deps \
     lifecontext-migrate users revoke-sessions <username>
   ```
5. Clear cached client tokens (`pi mcp logout lifecontext-local`).

<a name="reset-local-state"></a>

## 4. Reset

`docker compose down` keeps volumes. Wipe all state (database, Rauthy, uploads):

```bash
docker compose down -v
```
