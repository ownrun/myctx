# Run your own server

These are the files for a permanent installation. To try myctx with fictional data first, start the [demo](../demo/README.md).

<a name="choose-a-deployment"></a>

## 1. Ways to install

Start with the [installation guide](../docs/server-installation.md). Use templates from your release's commit or tag; replace `ctx.example.com` across server config, proxy, and identity provider.

- [Without a checkout](installer/README.md): an installer for a Linux server, cloud-init, and templates for Dokploy, Coolify and Railway
- [Docker Compose](../docs/server-installation.md#generate-the-local-files) (recommended): [prepare.py](docker/prepare.py), [docker-compose.yml](docker/docker-compose.yml), [init-db.sh](docker/init-db.sh), [Dockerfile](docker/Dockerfile)
- [NixOS with Compose](../docs/server-installation.md#nixos-host): [host.nix](nixos/host.nix)
- [Linux with systemd](../docs/server-installation.md#linux-with-systemd): [config.toml](config.toml), [myctx.service](systemd/myctx.service), daily [myctx-gc.service](systemd/myctx-gc.service) and [timer](systemd/myctx-gc.timer)

<a name="connect-the-surrounding-services"></a>

## 2. Surrounding services and add-ons

- [Identity provider](../docs/server-installation.md#register-the-oidc-client): [Rauthy client](rauthy/client.json), [Pocket ID](pocket-id/README.md)
- [HTTPS reverse proxy](../docs/server-installation.md#enable-https): [Caddyfile](caddy/Caddyfile), [Caddyfile.rauthy](caddy/Caddyfile.rauthy)
- [Semantic search](../docs/operations/search.md#optional-semantic-search) (`pgvector`): [compose.embeddings.yaml](docker/compose.embeddings.yaml), [enable-vector.sql](docker/enable-vector.sql)
- [Encrypted S3 blobs](../docs/operations/storage.md#operate-encrypted-s3-blob-stores): [compose.s3.yaml](docker/compose.s3.yaml), [versioned lifecycle](s3/lifecycle-versioned.json), [R2 lifecycle](s3/lifecycle-r2.json)
- [Backups](../docs/operations/backup-and-restore.md#back-up-the-instance): [restic backup.sh](restic/backup.sh)
