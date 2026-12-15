# Examples & Integrations

Reference configuration and per-tool templates for running, proxying, and backing up `lifecontext`.

| Area | Files | Purpose |
| --- | --- | --- |
| Config | [config/config.toml](config/config.toml) | Server configuration (`/etc/lifecontext/config.toml`, CI-validated) |
| Docker | [integrations/docker/Dockerfile](integrations/docker/Dockerfile), [integrations/docker/docker-compose.yml](integrations/docker/docker-compose.yml), [integrations/docker/init-db.sh](integrations/docker/init-db.sh) | Distroless image and `postgres:18` + `lifecontext` stack |
| systemd | [integrations/systemd/lifecontext.service](integrations/systemd/lifecontext.service) | Hardened Linux unit (`User=lifecontext_mcp`, `ProtectSystem=strict`) |
| Caddy | [integrations/caddy/Caddyfile](integrations/caddy/Caddyfile) | HTTPS reverse proxy (single host or Tailscale upstream) |
| restic | [integrations/restic/backup.sh](integrations/restic/backup.sh) | Zero-lock `pg_dump -Fc` + `restic` backup over `blob_dir/sha256` |
| Rauthy | [integrations/rauthy/client.json](integrations/rauthy/client.json) | Public PKCE `S256` + `EdDSA` OIDC client JSON (CI-validated) |
| Pocket ID | [integrations/pocket-id/README.md](integrations/pocket-id/README.md) | Public PKCE `S256` OIDC client fields and `[auth.oidc]` snippet |

See [docs/setup.md](../docs/setup.md) for the installation and operations guide.
