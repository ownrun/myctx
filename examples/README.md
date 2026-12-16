# Examples

[Component map](../docs/README.md) | [User guide](../docs/using.md)

<!-- contents -->
**Contents** &nbsp; [1. Choose a local experiment](#1-choose-a-local-experiment) | [2. Choose a deployment](#2-choose-a-deployment) | [3. Connect the surrounding services](#3-connect-the-surrounding-services)
<!-- /contents -->

<a name="choose-a-local-experiment"></a>

## 1. Choose a local experiment

Use fictional data. Keep these services on loopback.

| Goal | Run | What to check |
| --- | --- | --- |
| Explore without a server | [Read-only preview](demo/README.md#read-only-preview) | Switch readers to see what sharing changes |
| Try the web console | [Docker Compose demo](../README.md#run-the-demo) | [Search by meaning](demo/README.md#try-semantic-search), [open a PDF](demo/README.md#try-a-shared-pdf) and switch accounts |
| Connect a local MCP client | [Rauthy sandbox](integrations/rauthy-external-as/README.md) | Sign in through OAuth and [use the same note in two chats](../README.md#try-it-in-two-chats) |
| Test permissions with PostgreSQL alone | [Terminal demo](demo/README.md#database-only) | Read the results of the [SQL stories](demo/stories.sql) before rollback |

<a name="choose-a-deployment"></a>

## 2. Choose a deployment

Start with the [installation guide](../docs/setup.md). Use templates from the same revision as your binary or image. Replace `ctx.example.com` consistently in the server configuration, proxy and identity provider.

| Deployment | Files | Instructions |
| --- | --- | --- |
| Docker Compose | [Setup helper](integrations/docker/prepare.py), [stack](integrations/docker/docker-compose.yml), [database initialization](integrations/docker/init-db.sh), [local build](integrations/docker/Dockerfile) | [Generate local files](../docs/setup.md#generate-the-local-files) |
| NixOS with Compose | [Host module](integrations/nixos/host.nix) | [Prepare NixOS](../docs/setup.md#nixos-host) |
| Linux services | [Configuration](config/config.toml), [systemd unit](integrations/systemd/lifecontext.service) | [Install on the host](../docs/setup.md#linux-with-systemd) |

<a name="connect-the-surrounding-services"></a>

## 3. Connect the surrounding services

| Task | Example files | Guide |
| --- | --- | --- |
| Sign in | [Rauthy client](integrations/rauthy/client.json), [Pocket ID](integrations/pocket-id/README.md) | [Register the client](../docs/setup.md#register-the-oidc-client) |
| Serve HTTPS | [Caddy site](integrations/caddy/Caddyfile), [separate Rauthy site](integrations/caddy/Caddyfile.rauthy) | [Enable HTTPS](../docs/setup.md#enable-https) |
| Search PDF pages | [Compose overlay](integrations/docker/compose.pdf.yaml), [local extractor](integrations/pdf/) | [Text and OCR](../docs/operations.md#index-pdf-text-and-scans) |
| Search by meaning | [Compose overlay](integrations/docker/compose.embeddings.yaml), [pgvector initialization](integrations/docker/enable-vector.sql) | [Embeddings setup](../docs/setup.md#embeddings-and-semantic-search) |
| Store files in S3 | [Compose overlay](integrations/docker/compose.s3.yaml), lifecycle rules for [versioned buckets](integrations/s3/lifecycle-versioned.json) or [R2](integrations/s3/lifecycle-r2.json) | [S3 setup](../docs/setup.md#encrypted-s3-storage) |
| Back up data | [restic script](integrations/restic/backup.sh) | [Backup order and recovery](../docs/operations.md#back-up-the-instance) |
