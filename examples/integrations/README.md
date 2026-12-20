# Deploy myctx

These links open installation guides. Check [image compatibility](one-click/README.md#image-compatibility) before renting a server. For a released version without template support, use [manual setup](../../docs/setup.md).

## 1. Install on a Linux server

[![Docker Compose](buttons/compose.svg)](one-click/README.md#1-linux-vm)
[![Cloud-init](buttons/cloud-init.svg)](one-click/README.md#2-cloud-init)

Use Compose on an existing server or cloud-init when creating a VM. Both paths can set up sign-in with Rauthy and automatic HTTPS with Caddy. You can also bring an existing sign-in provider.

## 2. Import into an existing platform

[![Dokploy](buttons/dokploy.svg)](one-click/README.md#4-dokploy-and-coolify)
[![Coolify](buttons/coolify.svg)](one-click/README.md#4-dokploy-and-coolify)
[![Portainer or Dockge](buttons/stacks.svg)](one-click/README.md#3-portainer-and-dockge)

These Compose imports need an [OIDC client](../../docs/setup.md#register-the-oidc-client) and a public HTTPS route. After deployment, [verify access and sign in](one-click/README.md#6-first-access-and-recovery).

## 3. Other options

- [Railway](one-click/README.md#5-railway) is in development. There is no hosted deployment link yet.
- [Snapshot builders](one-click/README.md#7-snapshot-builders-and-template-maintenance) are starting points for private images.
- [Local sign-in demo](rauthy-external-as/README.md) uses public test accounts. Keep it on your own computer.
