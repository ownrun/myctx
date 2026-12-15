# Deployment Templates & Configuration Examples

This directory contains modular, self-contained configuration examples for deploying `lifecontext` alongside stock PostgreSQL 18. Copy the files matching your topology, replace `*.example.com` and placeholder values, and keep all secrets outside version control.

## Layout

| Path | Purpose |
| --- | --- |
| [config/config.minimal.toml.example](config/config.minimal.toml.example) | Minimal `lifecontext` server config using `[auth.oidc]`, `server.state_dir`, `[admin]`, and built-in defaults |
| [config/config.full.toml.example](config/config.full.toml.example) | Complete annotated reference of every `[server]`, `[auth]`, `[auth.oidc]`, `[files]`, `[sources]`, and `[admin]` option |
| [config/multi-provider.toml.example](config/multi-provider.toml.example) | Multi-provider `[[auth.oidc.providers]]` example with per-provider JIT auto-registration and scoped client secrets |
| [config/lifecontext.env.example](config/lifecontext.env.example) | Runtime environment (`LIFECONTEXT_CONFIG`, `LIFECONTEXT_DB_URL` peer auth primary + TCP/mTLS fallbacks, optional signing key, optional OIDC client secret, optional sources key) |
| [compose/docker-compose.yml.example](compose/docker-compose.yml.example) | Ready-to-run Docker Compose stack (`postgres:18` + `lifecontext`, mounted `docs/roles.sql`, `migrate` + `bootstrap` steps) |
| [systemd/lifecontext.service.example](systemd/lifecontext.service.example) | Hardened `systemd` service unit (`User=lifecontext_mcp`, `ProtectSystem=strict`, `/run/postgresql` socket access) |
| [systemd/pg_ident.conf.example](systemd/pg_ident.conf.example) | Optional PostgreSQL `pg_ident.conf` + `pg_hba.conf` peer mapping for custom OS usernames (`lifecontext`, `lifecontext-admin`) |
| [proxy/caddy-local.Caddyfile.example](proxy/caddy-local.Caddyfile.example) | Single-host Caddy reverse proxy (`https://ctx.example.com` -> `127.0.0.1:8090`, URI log-redaction note including `/invite/*`) |
| [proxy/caddy-vps-tailscale.Caddyfile.example](proxy/caddy-vps-tailscale.Caddyfile.example) | Split-edge public VPS Caddy -> Tailscale -> homelab `:8090` |
| [idp/pocket-id.json.example](idp/pocket-id.json.example) | Public PKCE `S256` OIDC client template for Pocket ID |
| [idp/authentik-provider.json.example](idp/authentik-provider.json.example) | OAuth2/OpenID Provider template for Authentik |
| [idp/keycloak-client.json.example](idp/keycloak-client.json.example) | Realm client import template for Keycloak |
| [idp/authelia-client.yml.example](idp/authelia-client.yml.example) | Authelia `identity_providers.oidc.clients` YAML snippet |
| [idp/rauthy-client.json.example](idp/rauthy-client.json.example) | Declarative public PKCE `S256` + `EdDSA` OIDC client for Rauthy |
| [Dockerfile](Dockerfile) | Multi-stage distroless container image shipping unified `lifecontext` (`lifecontext-mcp` compat symlink) |
| [scripts/backup.sh](scripts/backup.sh) | Zero-lock nightly single-DB `pg_dump -Fc` + `restic` backup over `blob_dir/sha256` |

## Composing a Deployment

Pick one piece from each layer:

1. **Server config (`config/`):** Start from `config.minimal.toml.example` (or `config.full.toml.example` to tune limits, custom OAuth clients, admin UI, or email sources) and copy `lifecontext.env.example` to `/etc/lifecontext/lifecontext.env` (`chmod 0600`). The Ed25519 JWT signing key is auto-generated (`0600`) in `server.state_dir` on first `serve` boot unless `LIFECONTEXT_OAUTH_SIGNING_KEY(_FILE)` is explicitly provided.
2. **Identity provider (`idp/`):** Configure one or more standard OIDC providers supporting OIDC Discovery (`/.well-known/openid-configuration`), `authorization_code` + PKCE `S256`, and `EdDSA`, `ES256`, or `RS256` ID tokens (Pocket ID, Authentik, Keycloak, Authelia, Rauthy, Google, or others). For confidential clients, supply `LIFECONTEXT_OIDC_CLIENT_SECRET_FILE` (single provider) or `LIFECONTEXT_OIDC_CLIENT_SECRET_<UPPER_ID>_FILE` (multi-provider `[[auth.oidc.providers]]`).
3. **Reverse proxy (`proxy/`):** Use `caddy-local.Caddyfile.example` for a single host, or `caddy-vps-tailscale.Caddyfile.example` when terminating TLS on a public VPS while keeping PostgreSQL and your IdP on a private mesh. Always redact `/f/*`, `/u/*`, `/invite/*`, and `/oauth/callback?code=...` if access logging is enabled.
4. **Runtime (`compose/`, `systemd/`, or `Dockerfile`):** Run with Docker Compose or as a hardened `systemd` service using passwordless Unix-socket `peer` auth (`systemd/pg_ident.conf.example` if your OS user differs from `lifecontext_mcp`). Schedule `scripts/backup.sh` via a separate timer (never concurrent with `lifecontext gc-blobs`).

## Extending With Additional Providers or Topologies

Each subdirectory is organized by concern so new templates can be added without modifying existing ones:

- Add new reverse proxies under `proxy/` (for example `nginx.conf.example`, `traefik.yml.example`).
- Add new OIDC provider templates under `idp/` alongside the existing examples.
- Add new orchestration targets alongside `compose/` and `systemd/` (for example `quadlet/` or Kubernetes manifests).
- `config/config.minimal.toml.example`, `config/config.full.toml.example`, `config/multi-provider.toml.example`, and `idp/rauthy-client.json.example` are parsed and validated automatically by `cargo test` in CI so documented fields stay in sync with `crates/lifecontext-core/src/config.rs`.
