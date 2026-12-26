# Deploy myctx without a checkout

Start with empty volumes. Choose a guide below. These stacks run a dedicated PostgreSQL container. For pgvector, follow [manual setup](../docs/setup.md#embeddings-and-semantic-search).

**Linux server.** Use an existing OIDC provider or bundle Rauthy and Caddy for sign-in and automatic HTTPS.

[![Docker Compose](buttons/compose.svg)](#1-linux-vm)
[![Cloud-init](buttons/cloud-init.svg)](#2-cloud-init)

**Platform imports.** Bring your own sign-in provider and HTTPS route.

[![Dokploy](buttons/dokploy.svg)](#4-dokploy-and-coolify)
[![Coolify](buttons/coolify.svg)](#4-dokploy-and-coolify)
[![Portainer or Dockge](buttons/stacks.svg)](#3-portainer-and-dockge)

**Before you start**

- **A hostname** for myctx, such as `ctx.example.com`, that [points at the server](../docs/setup.md#prepare-the-host-and-dns). With cloud-init, set DNS after the server has an address.
- **Sign-in.** For bundled sign-in, point a second hostname at the same server, such as `auth.example.com`. For your own provider, [register a public client](../docs/setup.md#register-the-oidc-client) and create the `myctx` group and the scopes listed there.
- **A Linux server** with [Docker Engine and Compose](https://docs.docker.com/engine/install/), Python 3 and curl. Cloud-init installs these for you. Platform imports do not need this step.
- **Open ports.** Allow inbound TCP 80 and 443, unless you use your own HTTPS proxy.

Replace the example names and email in every command.

## 1. Linux VM

On a dedicated Linux host with Docker Engine, current Docker Compose, curl and Python 3, download [install.py](install.py) into a new private directory. Inspect it before running it. For a reviewed revision, replace `main` in the URL with a commit and pass the same value as `--ref`. The script uses adjacent YAML files when present.

```sh
mkdir -m 700 deployment && cd deployment
curl -fsSLO https://raw.githubusercontent.com/ownrun/myctx/main/one-click-deploy/install.py
```

Run **one** command. The bundled option configures Rauthy with a console client, group and agent scopes. Assistants register themselves through [CIMD](../docs/setup.md#register-the-oidc-client). An assistant that supports only dynamic client registration cannot sign in to the bundled provider.

```sh
python3 install.py ctx.example.com --login auth.example.com --email alice@example.com
```

With existing sign-in, use your exact issuer and public client ID. Append `--external-proxy` to omit Caddy if you already operate the [HTTPS proxy](../docs/setup.md#enable-https).

```sh
python3 install.py ctx.example.com --issuer https://id.example.com --client myctx-console
```

The installer writes the stack to a new private directory `myctx/` and starts it. Run all later commands in that directory:

```sh
cd myctx
docker compose ps -a
```

To review the files first, add `--prepare-only`. Then start the stack in `myctx/` with `docker compose up -d --wait`.

**Pin the version after the first start.** The stack uses the `latest` image. If you pull a newer one and start it, the setup job upgrades the database at once, even without a backup. This saves the version you have now:

```sh
tag=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' ghcr.io/ownrun/myctx:latest) &&
  echo "MYCTX_IMAGE=ghcr.io/ownrun/myctx:$tag" >> .env
```

To change the version later, follow the [upgrade guide](../docs/operations.md#upgrade).

## 2. Cloud-init

Download [cloud-init.yaml](cloud-init.yaml) and edit the final command. For existing sign-in replace the login and email arguments with `--issuer https://id.example.com --client myctx-console`. To pin the installer and templates together, set `ref` to a reviewed commit. User data is visible to the provider. Keep credentials out of it.

Supply the file as user data when creating an Ubuntu 24.04 VM on [Hetzner Cloud](https://docs.hetzner.com/cloud/servers/getting-started/creating-a-server/), [DigitalOcean](https://docs.digitalocean.com/products/droplets/how-to/provide-user-data/) or [Vultr](https://docs.vultr.com/how-to-deploy-a-vultr-server-with-cloudinit-userdata/). No custom image is needed. Creating a server incurs charges.

For example, with an authenticated Hetzner CLI and a registered SSH key, choose an available server type and location and run

```sh
hcloud server create --name myctx --image ubuntu-24.04 --type cx33 --location fsn1 --ssh-key my-key --user-data-from-file cloud-init.yaml
```

Set DNS to the assigned addresses. SSH in, run `cloud-init status --wait --long` and check `/var/log/cloud-init-output.log` on failure. The deployment lives in `/opt/myctx`. Continue with [first access](#6-first-access-and-recovery).

## 3. Portainer and Dockge

For a standalone Docker endpoint, paste [compose.yaml](compose.yaml) into the stack editor. Supply the following stack variables or load the generated environment from the external-proxy installation with `--prepare-only` (omit the Compose project and file selectors). Use Compose with completed-job dependencies. Swarm stacks lack this startup ordering.

| Input | Value |
| --- | --- |
| `PUBLIC_URL` | HTTPS origin without a trailing slash, such as `https://ctx.example.com` |
| `OIDC_ISSUER`, `OIDC_CLIENT_ID` | Registered issuer and client |
| `POSTGRES_PASSWORD`, `CONTEXT_OWNER_PASSWORD`, `MYCTX_MCP_PASSWORD` | Run `openssl rand -hex 32` independently for each and save the values privately |

Route the host's loopback port from the [proxy](../docs/setup.md#enable-https). For a containerized proxy, use a shared private network with the app service and remove the host port mapping. For Dockge on a dedicated VM you can also prepare the bundled stack inside its stacks directory and import the directory with its Compose file selection intact.

## 4. Dokploy and Coolify

These are manual imports for an existing sign-in provider. Route only the `myctx` service. Apply the [proxy requirements](../docs/setup.md#enable-https), including blocking public readiness. Configure the final HTTPS domain before starting. The bootstrap job should exit successfully. Exclude it from ongoing platform health monitoring.

- **Dokploy**. Paste [docker-compose.yml](providers/dokploy/blueprints/myctx/docker-compose.yml) into a Compose project and set the [stack variables](#3-portainer-and-dockge). Enable HTTPS on the domain and keep `PUBLIC_URL` in sync. For a [catalog import](#7-template-maintenance), use the exported blueprint. It generates independent database passwords. Fill in the blank issuer and client fields.
- **Coolify**. Paste [myctx.yaml](providers/coolify/myctx.yaml) into a Docker Compose Empty service. Assign the domain to the app's internal port shown in the template. Set `OIDC_ISSUER` and `OIDC_CLIENT_ID`. Check the [generated variables](https://coolify.io/docs/services/configuration/docker-compose) for an HTTPS origin without the internal port and distinct passwords before deploying.

## 5. Railway

The [Railway definition and draft guide](providers/railway/README.md) are for maintainers preparing a hosted template. The database and app each need a persistent volume. Only the app gets a public domain. A verified share link is pending.

## 6. First access and recovery

Go to the directory that holds `compose.yaml` and `.env`. This is `myctx/` after the installer. After cloud-init it is `/opt/myctx`, which only root can open. In `docker compose ps -a`, `bootstrap` must show `Exited (0)`. If not, read `docker compose logs bootstrap`. The [database setup job](../docs/setup.md#database-bootstrap) runs once before the restricted app starts. The app reads its public configuration inline. Anyone with Docker or platform environment access can inspect credentials. Protect that access and keep `.env` private.

For bundled sign-in, retrieve the initial password privately from `RAUTHY_ADMIN_PASSWORD` in `.env`. Visit `https://auth.example.com/auth/v1/account` and enroll a passkey. Open `https://auth.example.com/auth/v1/admin`, change the initial password and assign the `myctx` group to the account you will use. The login site includes the admin UI. Keep admin MFA enabled. Configure mail delivery before relying on email recovery. No demo users are created. To add other people, see [manage people](../docs/operations.md#manage-people-and-sessions).

Secret fields are off at first. To store passwords or door codes, use a version newer than v0.1.9, which stores them in readable form, and [enable secrets](../docs/operations/secrets.md#23-standalone-stack).

[Verify the public endpoint](../docs/setup.md#42-verify-the-public-endpoint) and complete [first sign-in](../docs/setup.md#first-sign-in). The supplied Caddy overlay handles certificates and readiness filtering. It does not limit the request rate. See the [proxy requirements](../docs/setup.md#41-reverse-proxy-requirements).

If startup was interrupted, fix the cause and run `docker compose up -d --wait` from the same directory. For a changed issuer or client, recreate the app with the updated configuration. Preserve the project name and volumes. Never delete volumes to retry. Follow [backup and restore](../docs/operations/backup-and-restore.md) and [upgrade](../docs/operations.md#upgrade). To list or disable accounts or check the database, see [administration commands](../docs/operations.md#run-administration-commands).

## 7. Template maintenance

From the repository root, edit the [Compose template](templates/compose.template) or [public settings](templates/config.toml.in). Regenerate the standalone and provider files with Python 3.11 or newer and commit them together.

```sh
python3 one-click-deploy/templates/render.py
python3 -B -m unittest discover -s one-click-deploy/tests
bash one-click-deploy/tests/verify_compose.sh
```

The Compose test needs Docker and a compatible image. It checks local TLS, database bootstrap and restart. For Railway, follow the [local checks](providers/railway/README.md#2-verify-locally).

To prepare a catalog submission, export to a new directory outside the checkout. The export verifies the generated files and copies the [shared icon](../server/myctx/assets/icon.svg) into each catalog. It runs locally and publishes nothing.

```sh
python3 one-click-deploy/templates/render.py --export ../myctx-catalogs
```

Use the contents of the exported `dokploy/` or `coolify/` directory with the corresponding [Dokploy](https://github.com/Dokploy/templates/blob/main/CONTRIBUTING.md) or [Coolify](https://coolify.io/docs/contribute/service) catalog. Test imports on the target platform before submitting.
