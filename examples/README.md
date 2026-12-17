# Examples

[Documentation map](../docs/README.md) | [User guide](../docs/using.md) | [Install](../docs/setup.md)

<!-- contents -->
**Contents** &nbsp; [1. Local demos and experiments](#1-local-demos-and-experiments) | [2. Deployment templates](#2-deployment-templates) | [3. Surrounding services and add-ons](#3-surrounding-services-and-add-ons)
<!-- /contents -->

<a name="choose-a-local-experiment"></a>

## 1. Local demos and experiments

Fictional data only; keep demo services on loopback.

- [Read-only preview](demo/README.md#read-only-preview): zero-install snapshot of sharing boundaries.
- [Browser demo (Dex)](demo/README.md#browser-demo): Web Console, PDFs, semantic search; no MCP clients.
- [MCP agent demo (Rauthy)](integrations/rauthy-external-as/README.md): Compose stack for real agents over OAuth 2.1.
- [Database-only runner](demo/README.md#database-only): [stories.sql](demo/stories.sql) RLS stories on temporary PostgreSQL 18.

<a name="choose-a-deployment"></a>

## 2. Deployment templates

Start with the [installation guide](../docs/setup.md). Use templates from your release's commit or tag; replace `ctx.example.com` across server config, proxy, and identity provider.

- [Docker Compose](../docs/setup.md#generate-the-local-files) (recommended): [prepare.py](integrations/docker/prepare.py), [docker-compose.yml](integrations/docker/docker-compose.yml), [init-db.sh](integrations/docker/init-db.sh), [Dockerfile](integrations/docker/Dockerfile)
- [NixOS with Compose](../docs/setup.md#nixos-host): [host.nix](integrations/nixos/host.nix)
- [Linux with systemd](../docs/setup.md#linux-with-systemd): [config.toml](config/config.toml), [lifecontext.service](integrations/systemd/lifecontext.service)

<a name="connect-the-surrounding-services"></a>

## 3. Surrounding services and add-ons

- [Identity provider](../docs/setup.md#register-the-oidc-client): [Rauthy client](integrations/rauthy/client.json), [Pocket ID](integrations/pocket-id/README.md)
- [HTTPS reverse proxy](../docs/setup.md#enable-https): [Caddyfile](integrations/caddy/Caddyfile), [Caddyfile.rauthy](integrations/caddy/Caddyfile.rauthy)
- [PDF search (OCR)](../docs/operations/search.md#index-pdf-text-and-scans): [compose.pdf.yaml](integrations/docker/compose.pdf.yaml), [PDF extractor](integrations/pdf/)
- [Semantic search](../docs/operations/search.md#optional-semantic-search) (`pgvector`): [compose.embeddings.yaml](integrations/docker/compose.embeddings.yaml), [enable-vector.sql](integrations/docker/enable-vector.sql)
- [Encrypted S3 blobs](../docs/operations/storage.md#operate-encrypted-s3-blob-stores): [compose.s3.yaml](integrations/docker/compose.s3.yaml), [versioned lifecycle](integrations/s3/lifecycle-versioned.json), [R2 lifecycle](integrations/s3/lifecycle-r2.json)
- [Backups](../docs/operations/backup-and-restore.md#back-up-the-instance): [restic backup.sh](integrations/restic/backup.sh)
