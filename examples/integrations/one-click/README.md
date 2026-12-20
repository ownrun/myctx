# Deploy myctx without a checkout

Start with empty volumes. Choose a **dedicated VM** for bundled sign-in and automatic HTTPS, or use an **existing OIDC provider** on a VM or managed platform. These stacks run a dedicated PostgreSQL container. For pgvector, follow [manual setup](../../../docs/setup.md#embeddings-and-semantic-search).

<!-- contents -->
**Contents** &nbsp; [1. Linux VM](#1-linux-vm) | [2. Cloud-init](#2-cloud-init) | [3. Portainer and Dockge](#3-portainer-and-dockge) | [4. Dokploy and Coolify](#4-dokploy-and-coolify) | [5. Railway](#5-railway) | [6. First access and recovery](#6-first-access-and-recovery) | [7. Snapshot builders and template maintenance](#7-snapshot-builders-and-template-maintenance)
<!-- /contents -->

<a name="image-compatibility"></a>

**Check the image before provisioning.** Run `docker run --rm --pull always ghcr.io/ownrun/myctx:latest serve --help` locally. Look for `MYCTX_CONFIG_TOML`. If missing, use [manual installation](../../../docs/setup.md) until a compatible release is available. The installer checks this before starting the stack. For a platform import, check the image yourself.

Follow [host and DNS preparation](../../../docs/setup.md#prepare-the-host-and-dns) up to the Git step. For existing sign-in, complete [OIDC registration](../../../docs/setup.md#register-the-oidc-client) with a public client and the group and scopes in the linked configuration. For bundled sign-in, point a second name at the same host. Replace the example names and email throughout.

## 1. Linux VM

On a dedicated Linux host with Docker Engine, current Docker Compose, curl and Python 3, download [install.py](install.py) into a new private directory. Inspect it before running it. For a reviewed revision, replace `main` in the URL with a commit and pass the same value as `--ref`. The script uses adjacent YAML files when present.

```sh
mkdir -m 700 deployment && cd deployment
curl -fsSLO https://raw.githubusercontent.com/ownrun/myctx/main/examples/integrations/one-click/install.py
```

Run **one** command. The bundled option configures Rauthy with a console client, group and agent scopes. It enables CIMD for agent registration. Use a client that supports CIMD.

```sh
python3 install.py ctx.example.com --login auth.example.com --email alice@example.com
```

With existing sign-in, use your exact issuer and public client ID. Append `--external-proxy` to omit Caddy if you already operate the [HTTPS proxy](../../../docs/setup.md#enable-https).

```sh
python3 install.py ctx.example.com --issuer https://id.example.com --client myctx-console
```

The installer writes a private `myctx/` directory and starts Compose. Use `--prepare-only` to review files or set `MYCTX_IMAGE` in the generated `.env` to a reviewed release tag or digest before starting. By default both the bootstrap job and server use `ghcr.io/ownrun/myctx:latest`.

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

Route the host's loopback port from the [proxy](../../../docs/setup.md#enable-https). For a containerized proxy, use a shared private network with the app service and remove the host port mapping. For Dockge on a dedicated VM you can also prepare the bundled stack inside its stacks directory and import the directory with its Compose file selection intact.

## 4. Dokploy and Coolify

These are manual imports for an existing sign-in provider. Route only the `myctx` service. Apply the [proxy requirements](../../../docs/setup.md#enable-https), including blocking public readiness. Configure the final HTTPS domain before starting. The bootstrap job should exit successfully. Exclude it from ongoing platform health monitoring.

- **Dokploy**. Paste [docker-compose.yml](dokploy/blueprints/myctx/docker-compose.yml) into a Compose project and set the [stack variables](#3-portainer-and-dockge). Enable HTTPS on the domain and keep `PUBLIC_URL` in sync. If you maintain a [template catalog](https://github.com/Dokploy/templates/blob/main/CONTRIBUTING.md), import [blueprints/myctx](dokploy/blueprints/myctx/) to generate independent database passwords and fill in the blank issuer and client fields.
- **Coolify**. Paste [myctx.yaml](coolify/myctx.yaml) into a Docker Compose Empty service, or copy it and [the icon](coolify/svgs/myctx.svg) into the corresponding catalog directories. Assign the domain to the app's internal port shown in the template. Set `OIDC_ISSUER` and `OIDC_CLIENT_ID`. Check the [generated variables](https://coolify.io/docs/services/configuration/docker-compose) for an HTTPS origin without the internal port and distinct passwords before deploying.

## 5. Railway

The [Railway definition and draft guide](railway/README.md) are for maintainers preparing a hosted template. The database and app each need a persistent volume. Only the app gets a public domain. A verified share link is pending.

## 6. First access and recovery

Run commands inside the deployment directory. Check `docker compose ps -a` and `docker compose logs bootstrap`. The [database setup job](../../../docs/setup.md#database-bootstrap) runs once before the restricted app starts. The app reads its public configuration inline. Anyone with Docker or platform environment access can inspect credentials. Protect that access and keep `.env` private.

For bundled sign-in, retrieve the initial password privately from `RAUTHY_ADMIN_PASSWORD` in `.env`. Visit `https://auth.example.com/auth/v1/account` and enroll a passkey. Open `https://auth.example.com/auth/v1/admin`, change the initial password and assign the `myctx` group to the account you will use. The login site includes the admin UI. Keep admin MFA enabled. Configure mail delivery before relying on email recovery. No demo users are created.

[Verify the public endpoint](../../../docs/setup.md#42-verify-the-public-endpoint) and complete [first sign-in](../../../docs/setup.md#first-sign-in). Add rate limiting at the edge as described in setup. The supplied Caddy overlay handles certificates and readiness filtering.

If startup was interrupted, fix the cause and run `docker compose up -d --wait` from the same directory. For a changed issuer or client, recreate the app with the updated configuration. Preserve the project name and volumes. Never delete volumes to retry. Follow [backup and restore](../../../docs/operations/backup-and-restore.md) and [upgrade](../../../docs/operations.md#upgrade). For owner commands, use a separate administration job with the owner connection from your secret store.

## 7. Snapshot builders and template maintenance

The [Hetzner app](hetzner/apps/hetzner/myctx/) follows the [hetznercloud/apps](https://github.com/hetznercloud/apps) build layout. Copy that directory to `apps/hetzner/myctx` there and run `./build.sh myctx amd64` with the provider token set. For [DigitalOcean and Vultr](marketplace/template.pkr.hcl) keep the relative layout for the shared [provisioner](hetzner/apps/hetzner/myctx/scripts/install.sh). Run these from this guide's directory with Packer and the selected provider's credentials. Use a reviewed published commit for `REF` and a current Ubuntu 24.04 OS ID for Vultr.

```sh
packer init marketplace
packer validate -syntax-only marketplace
# Choose one paid build.
packer build -only=digitalocean.myctx -var "ref=$REF" marketplace
packer build -only=vultr.myctx -var "ref=$REF" -var "vultr_os_id=$OS_ID" marketplace
```

These are snapshot scaffolds. Test fresh SSH host keys, cloud-init, firewall policy and provider image checks before submission. The build stages Docker and the installer without initializing data. On a new instance run `myctx-install --directory /opt/myctx` with the host and arguments from section 1, or pass that command through cloud-init.

For contributors, change the templates and run `python3 render.py` with Python 3.11 or newer. Commit the generated outputs together. From the repository root run `bash tests/verify_one_click.sh` to check rendering, Compose inputs, local TLS, database bootstrap and restart.
