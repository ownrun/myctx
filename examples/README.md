# Deployment examples

Start with the [installation guide](../docs/setup.md). Use the files from the same revision as your binary or container image. Replace `ctx.example.com` consistently in the server configuration, proxy, and identity provider.

[Try the local demo](demo/README.md) with Docker Compose, or run just the database examples in a terminal. Both check [access to a shared PDF](demo/README.md#try-a-shared-pdf) and [multilingual search](demo/README.md#try-a-multilingual-search).

## Choose a deployment

| Deployment | Files to use |
| --- | --- |
| Docker Compose | [Setup helper](integrations/docker/prepare.py), [Compose stack](integrations/docker/docker-compose.yml), [database initialization](integrations/docker/init-db.sh), and the [Dockerfile](integrations/docker/Dockerfile) for local builds |
| Local Rauthy external AS | [Turnkey Rauthy stack](integrations/rauthy-external-as/README.md) |
| NixOS | [Host module](integrations/nixos/host.nix) for Docker, Caddy and the [Compose setup](../docs/setup.md#nixos-host) |
| Linux host | [systemd unit](integrations/systemd/lifecontext.service) for `/usr/local/bin/lifecontext` running as `lifecontext_mcp` |

Use the [configuration template](config/config.toml) for host and Compose deployments. The Rauthy sandbox has its [own configuration](integrations/rauthy-external-as/lifecontext.toml).

For optional PDF text and OCR, follow the [local extractor setup](../docs/operations.md#index-pdf-text-and-scans). For optional semantic search, see [Compose setup](../docs/setup.md#compose-with-semantic-search) or [host setup](../docs/operations.md#optional-semantic-search).

## Connect the surrounding services

- **HTTPS.** The [Caddyfile](integrations/caddy/Caddyfile) forwards the site to port 8090. Check the request size limits against your upload settings. For self-hosted Rauthy on a public edge, use the default-deny [Caddyfile.rauthy](integrations/caddy/Caddyfile.rauthy) allowlist.
- **Sign-in & External AS.** Follow the [Rauthy external-AS stack](integrations/rauthy-external-as/README.md), adapt the [Rauthy Web Console client](integrations/rauthy/client.json), or review the [Pocket ID notes](integrations/pocket-id/README.md). Use the same callback URL on both sides.
- **Backups.** Read the [backup procedure](../docs/operations.md#back-up-the-instance) before scheduling the [restic script](integrations/restic/backup.sh). Check the paths and retention policy for your deployment.
- **Encrypted S3 stores.** Apply the matching bucket lifecycle rule from [lifecycle-versioned.json](integrations/s3/lifecycle-versioned.json) or [lifecycle-r2.json](integrations/s3/lifecycle-r2.json) alongside the [S3 operations guide](../docs/operations.md#operate-encrypted-s3-blob-stores).
