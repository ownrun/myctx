# Deployment examples

Start with the [installation guide](../docs/setup.md). Use the files from the same revision as your binary or container image. Replace `ctx.example.com` consistently in the server configuration, proxy, and identity provider.

[Try the local demo](demo/README.md) with Docker Compose, or run just the database examples in a terminal.

## Choose a deployment

| Deployment | Files to use |
| --- | --- |
| Docker Compose | [Setup helper](integrations/docker/prepare.py), [Compose stack](integrations/docker/docker-compose.yml), [database initialization](integrations/docker/init-db.sh), and the [Dockerfile](integrations/docker/Dockerfile) for local builds |
| Local Rauthy external AS | [Turnkey Rauthy stack](integrations/rauthy-external-as/README.md) (`lifecontext` + Rauthy v0.38.2 + PostgreSQL 18 + `pi`) |
| NixOS | [Host module](integrations/nixos/host.nix) for Docker, Caddy and the [Compose setup](../docs/setup.md#nixos-host) |
| Linux host | [systemd unit](integrations/systemd/lifecontext.service) for `/usr/local/bin/lifecontext` running as `lifecontext_mcp` |

All three use [config.toml](config/config.toml). Bind to `0.0.0.0:8090` inside the container or `127.0.0.1:8090` on a host with a local proxy. Keep database URLs, OIDC secrets, and connector keys outside the TOML file.

## Connect the surrounding services

- **HTTPS.** The [Caddyfile](integrations/caddy/Caddyfile) forwards the site to port 8090. Check the request size limits against your upload settings. For self-hosted Rauthy on a public edge, use the default-deny [Caddyfile.rauthy](integrations/caddy/Caddyfile.rauthy) allowlist.
- **Sign-in & External AS.** Follow the [Rauthy external-AS stack](integrations/rauthy-external-as/README.md), adapt the [Rauthy Web Console client](integrations/rauthy/client.json), or review the [Pocket ID notes](integrations/pocket-id/README.md). Use the same callback URL on both sides.
- **Backups.** Read the [backup procedure](../docs/operations.md#back-up-the-instance) before scheduling the [restic script](integrations/restic/backup.sh). Check the paths and retention policy for your deployment.
- **Encrypted S3 stores.** Apply the matching bucket lifecycle rule from [lifecycle-versioned.json](integrations/s3/lifecycle-versioned.json) or [lifecycle-r2.json](integrations/s3/lifecycle-r2.json) alongside the [S3 operations guide](../docs/operations.md#operate-encrypted-s3-blob-stores).
