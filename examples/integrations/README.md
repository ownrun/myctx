# Deploy myctx

Choose a guide to install from published images without cloning the repository. If you need a sign-in provider, start with a Linux VM and bundle Rauthy and Caddy.

## 1. Choose a host

[![Docker Compose](buttons/compose.svg)](one-click/README.md#1-linux-vm)
[![Hetzner Cloud](buttons/hetzner.svg)](one-click/README.md#2-hetzner-cloud)
[![Railway](buttons/railway.svg)](one-click/README.md#5-railway)

Use Docker Compose on an existing VM or cloud-init on a new Hetzner server. Railway currently uses a staged import. The [native Railway template](one-click/railway/README.md) is in development.

## 2. Use an existing platform

[![Dokploy](buttons/dokploy.svg)](one-click/README.md#4-dokploy-and-coolify)
[![Coolify](buttons/coolify.svg)](one-click/README.md#4-dokploy-and-coolify)
[![Portainer or Dockge](buttons/stacks.svg)](one-click/README.md#3-portainer-and-dockge)

[Register your OIDC client](../../docs/setup.md#register-the-oidc-client) before importing a template. After deployment, [verify access and sign in](one-click/README.md#6-first-access-and-recovery).

## 3. Other installation paths

- [Manual installation](../../docs/setup.md) covers reverse proxies, systemd and optional features.
- [Snapshot builders](one-click/README.md#7-snapshot-builders-and-template-maintenance) are starting points for private images on Hetzner, DigitalOcean and Vultr.
- [Local sign-in demo](rauthy-external-as/README.md) uses public test accounts. Keep it on your own computer.
