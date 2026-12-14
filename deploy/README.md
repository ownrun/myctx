# Deployment Templates & Configuration Examples

This directory contains modular, self-contained configuration examples for deploying `lifecontext-mcp` alongside PostgreSQL 18. Copy the files matching your topology, replace `*.example.com` and placeholder values, and keep all secrets outside version control.

## Layout

| Path | Purpose |
| --- | --- |
| [config/mcp.minimal.toml.example](config/mcp.minimal.toml.example) | Minimal `lifecontext-mcp` server config relying on built-in defaults |
| [config/mcp.full.toml.example](config/mcp.full.toml.example) | Complete annotated reference of every `[server]`, `[auth]`, `[files]`, and `[sources]` option |
| [config/mcp.env.example](config/mcp.env.example) | Runtime secret environment variables (`LIFECONTEXT_DB_URL`, signing key, sources key) |
| [proxy/caddy-local.Caddyfile.example](proxy/caddy-local.Caddyfile.example) | Single-host Caddy reverse proxy (`https://ctx.example.com` -> `127.0.0.1:8090`) |
| [proxy/caddy-vps-tailscale.Caddyfile.example](proxy/caddy-vps-tailscale.Caddyfile.example) | Split-edge public VPS Caddy -> Tailscale -> homelab `:8090` |
| [idp/rauthy-client.json.example](idp/rauthy-client.json.example) | Declarative public PKCE `S256` + `EdDSA` OIDC client for Rauthy |
| [systemd/lifecontext-mcp.service.example](systemd/lifecontext-mcp.service.example) | Hardened `systemd` service unit (`ProtectSystem=strict`, `NoNewPrivileges=yes`) |
| [Dockerfile](Dockerfile) | Multi-stage distroless container image (`docker build -f deploy/Dockerfile .`) |
| [scripts/backup.sh](scripts/backup.sh) | Zero-lock nightly `pg_dumpall` + `pg_dump -Fc` + `restic` backup |

## Composing a Deployment

Pick one piece from each layer:

1. **Server config (`config/`):** Start from `mcp.minimal.toml.example` (or `mcp.full.toml.example` to tune limits, custom OAuth clients, or email sources) and copy `mcp.env.example` to `/etc/lifecontext/mcp.env` (`chmod 0600`).
2. **Reverse proxy (`proxy/`):** Use `caddy-local.Caddyfile.example` for a single host, or `caddy-vps-tailscale.Caddyfile.example` when terminating TLS on a public VPS while keeping PostgreSQL and your IdP on a private mesh.
3. **Identity provider (`idp/`):** Import `rauthy-client.json.example` into Rauthy (or configure any OIDC provider that supports `authorization_code` + PKCE `S256` + `EdDSA` ID tokens).
4. **Runtime (`systemd/` or `Dockerfile`):** Run as a hardened `systemd` unit or distroless container, and schedule `scripts/backup.sh` via a separate timer (never concurrent with `lifecontext-mcp gc-blobs`).

## Extending With Additional Providers or Topologies

Each subdirectory is organized by concern so new templates can be added without modifying existing ones:

- Add new reverse proxies under `proxy/` (for example `nginx.conf.example`, `traefik.yml.example`).
- Add new OIDC provider templates under `idp/` (for example `authentik-provider.json.example`, `keycloak-client.json.example`).
- Add new orchestration targets alongside `systemd/` (for example `compose/docker-compose.yml.example`, `quadlet/lifecontext-mcp.container.example`).
- Both `config/mcp.minimal.toml.example` and `config/mcp.full.toml.example` are parsed and validated automatically by `cargo test` in CI so documented fields stay in sync with `crates/lifecontext-core/src/config.rs`.
