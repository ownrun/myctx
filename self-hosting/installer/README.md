# Deploy myctx without a checkout

**Install the last release, v0.2.0.** The files on `main` can have settings that its image does not know. So go on in [the guide of v0.2.0](https://github.com/ownrun/myctx/blob/v0.2.0/self-hosting/installer/README.md), which also links to its files. Only for cloud-init, take [this file](cloud-init.yaml), because the one of v0.2.0 loads the files of `main`.

Start with empty volumes. Choose a guide below. These stacks run a dedicated PostgreSQL container. For pgvector, follow [manual setup](../../docs/server-installation.md#embeddings-and-semantic-search).

**Linux server.** Use an existing OIDC provider or bundle Rauthy and Caddy for sign-in and automatic HTTPS.

[![Docker Compose](buttons/compose.svg)](#1-linux-vm)
[![Cloud-init](buttons/cloud-init.svg)](#2-cloud-init)

**Platform imports.** Bring your own sign-in provider and HTTPS route.

[![Dokploy](buttons/dokploy.svg)](#4-dokploy-and-coolify)
[![Coolify](buttons/coolify.svg)](#4-dokploy-and-coolify)
[![Portainer or Dockge](buttons/stacks.svg)](#3-portainer-and-dockge)

<a name="image-compatibility"></a>

**Check the image before provisioning.** Run `docker run --rm --pull always ghcr.io/ownrun/myctx:latest serve --help` locally. Look for `MYCTX_CONFIG_TOML`. If missing, use [manual installation](../../docs/server-installation.md) until a compatible release is available. The installer checks this before starting the stack. For a platform import, check the image yourself.

Follow [host and DNS preparation](../../docs/server-installation.md#prepare-the-host-and-dns) up to the Git step. For existing sign-in, complete [OIDC registration](../../docs/server-installation.md#register-the-oidc-client) with a public client and the group and scopes in the linked configuration. For bundled sign-in, point a second name at the same host. Replace the example names and email throughout.

## 1. Linux VM

On a dedicated Linux host with Docker Engine, current Docker Compose, curl and Python 3, download [install.py](install.py) into a new private directory. Inspect it before running it. It loads the YAML files of the last release, or uses adjacent ones when present. For a reviewed revision, replace `main` in the URL with a commit and pass the same value as `--ref`.

```sh
mkdir -m 700 deployment && cd deployment
curl -fsSLO https://raw.githubusercontent.com/ownrun/myctx/main/self-hosting/installer/install.py
```

Run **one** command. The bundled option configures Rauthy with a console client, group and agent scopes. It enables CIMD for agent registration. Use a client that supports CIMD.

```sh
python3 install.py ctx.example.com --login auth.example.com --email alice@example.com
```

With existing sign-in, use your exact issuer and public client ID. Append `--external-proxy` to omit Caddy if you already operate the [HTTPS proxy](../../docs/server-installation.md#enable-https).

```sh
python3 install.py ctx.example.com --issuer https://id.example.com --client myctx-console
```

The installer writes a private `myctx/` directory and starts Compose. With the templates of this version, it sets `MYCTX_CREATE_DATABASE_KEY=1` in the new `.env`. On an empty database the setup job writes a key on the private volume. Pass `--no-database-key` to leave that setting out, for example to supply your own key. With a custom key use `--prepare-only` too and set `server.database_key` and its mount before starting.

Use `--prepare-only` to review files or set `MYCTX_IMAGE` in the generated `.env` to a reviewed release tag or digest before starting. With the files of the last release, the installer writes the image of the same release there, so nothing upgrades on its own. With `--ref` or adjacent files, the default is `ghcr.io/ownrun/myctx:latest`.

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
| `MYCTX_CREATE_DATABASE_KEY` | Set to `1` only for a new installation with empty volumes that needs a generated key. Do not add it during upgrades or for keys you supply. Any nonempty value enables it. |
| `PUBLIC_URL` | HTTPS origin without a trailing slash, such as `https://ctx.example.com` |
| `OIDC_ISSUER`, `OIDC_CLIENT_ID` | Registered issuer and client |
| `POSTGRES_PASSWORD`, `CONTEXT_OWNER_PASSWORD`, `MYCTX_MCP_PASSWORD` | Run `openssl rand -hex 32` independently for each and save the values privately |

Route the host's loopback port from the [proxy](../../docs/server-installation.md#enable-https). For a containerized proxy, use a shared private network with the app service and remove the host port mapping. For Dockge on a dedicated VM you can also prepare the bundled stack inside its stacks directory and import the directory with its Compose file selection intact.

## 4. Dokploy and Coolify

These are manual imports for an existing sign-in provider. For a fresh database use the [same key setting](#3-portainer-and-dockge) as for Portainer. Route only the `myctx` service. Apply the [proxy requirements](../../docs/server-installation.md#enable-https), including blocking public readiness. Configure the final HTTPS domain before starting. The bootstrap job should exit successfully. Exclude it from ongoing platform health monitoring.

- **Dokploy**. Paste [docker-compose.yml](providers/dokploy/blueprints/myctx/docker-compose.yml) into a Compose project and set the [stack variables](#3-portainer-and-dockge). Enable HTTPS on the domain and keep `PUBLIC_URL` in sync. For a [catalog import](#7-template-maintenance), use the exported blueprint. It generates independent database passwords. Fill in the blank issuer and client fields.
- **Coolify**. Paste [myctx.yaml](providers/coolify/myctx.yaml) into a Docker Compose Empty service. Assign the domain to the app's internal port shown in the template. Set `OIDC_ISSUER` and `OIDC_CLIENT_ID`. Check the [generated variables](https://coolify.io/docs/services/configuration/docker-compose) for an HTTPS origin without the internal port and distinct passwords before deploying.

## 5. Railway

The [Railway definition and draft guide](providers/railway/README.md) are for maintainers preparing a hosted template. The database and app each need a persistent volume. Only the app gets a public domain. A verified share link is pending.

## 6. First access and recovery

Run commands inside the deployment directory. Check `docker compose ps -a` and `docker compose logs bootstrap`. The [database setup job](../../docs/server-installation.md#database-bootstrap) runs once before the restricted app starts. The app reads its configuration inline, with the password of its database login. Anyone with Docker or platform environment access can inspect credentials. Protect that access and keep `.env` private.

For bundled sign-in, retrieve the initial password privately from `RAUTHY_ADMIN_PASSWORD` in `.env`. Visit `https://auth.example.com/auth/v1/account` and enroll a passkey. Open `https://auth.example.com/auth/v1/admin`, change the initial password and assign the `myctx` group to the account you will use. The login site includes the admin UI. Keep admin MFA enabled. Configure mail delivery before relying on email recovery. No demo users are created.

After setup [save an offline copy of the database key](../../docs/operations/secrets.md#turn-on-encryption) apart from backups. To enable sensitive records, [prove the copy](../../docs/operations/secrets.md#test-the-recovery-key) and restart. Keep `MYCTX_CREATE_DATABASE_KEY` if the installer set it. It also tells the app where to read the key. On later starts the job checks the file. If the file is missing, restore the copy. A stack from before v0.2.0 [goes through v0.2.0 first](../../docs/operations/secrets.md#secret-fields).

The worker deletes overdue records and unused files daily. Remove any old `gc` service before upgrading.

[Verify the public endpoint](../../docs/server-installation.md#42-verify-the-public-endpoint) and complete [first sign-in](../../docs/server-installation.md#first-sign-in). Add rate limiting at the edge as described in setup. The supplied Caddy overlay handles certificates and readiness filtering.

If startup was interrupted, fix the cause and run `docker compose up -d --wait` from the same directory. For a changed issuer or client, recreate the app with the updated configuration. Preserve the project name and volumes. Never delete volumes to retry. Follow [backup and restore](../../docs/operations/backup-and-restore.md) and [upgrade](../../docs/operations.md#upgrade). For owner commands, use a separate administration job with the owner connection from your secret store.

## 7. Template maintenance

From the repository root, edit the [Compose template](templates/compose.template) or the [settings](templates/config.toml.in). Regenerate the standalone and provider files with Python 3.11 or newer and commit them together.

```sh
python3 self-hosting/installer/templates/render.py
python3 -B -m unittest discover -s self-hosting/installer/tests
```

For Railway, follow the [local checks](providers/railway/README.md#2-verify-locally).

To prepare a catalog submission, export to a new directory outside the checkout. The export verifies the generated files and copies the [shared icon](../../crates/myctx-web-server/assets/icon.svg) into each catalog. It runs locally and publishes nothing.

```sh
python3 self-hosting/installer/templates/render.py --export ../myctx-catalogs
```

Use the contents of the exported `dokploy/` or `coolify/` directory with the corresponding [Dokploy](https://github.com/Dokploy/templates/blob/main/CONTRIBUTING.md) or [Coolify](https://coolify.io/docs/contribute/service) catalog. Test imports on the target platform before submitting.
