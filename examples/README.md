# Examples

Copy and adapt what fits your stack (see [docs/setup.md](../docs/setup.md) for setup steps):

- [config/config.toml](config/config.toml) - server config (`/etc/lifecontext/config.toml`, CI-validated)
- [integrations/docker/docker-compose.yml](integrations/docker/docker-compose.yml) - Docker Compose stack and Dockerfile
- [integrations/systemd/lifecontext.service](integrations/systemd/lifecontext.service) - hardened systemd unit
- [integrations/caddy/Caddyfile](integrations/caddy/Caddyfile) - HTTPS reverse proxy
- [integrations/restic/backup.sh](integrations/restic/backup.sh) - `pg_dump -Fc` + `restic` backup script
- [integrations/rauthy/client.json](integrations/rauthy/client.json) - Rauthy OIDC client (CI-validated)
- [integrations/pocket-id/README.md](integrations/pocket-id/README.md) - Pocket ID OIDC setup fields
