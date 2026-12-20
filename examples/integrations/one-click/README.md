# Deploy myctx without a checkout

Start with empty volumes. Choose a **dedicated VM** for bundled sign-in and automatic HTTPS, or use an **existing OIDC provider** on a VM or managed platform. These are importable templates. Marketplace publication is separate.

Follow [host and DNS preparation](../../../docs/setup.md#prepare-the-host-and-dns) up to the Git step. For existing sign-in, complete [OIDC registration](../../../docs/setup.md#register-the-oidc-client) with a public client and the group and scopes in the linked configuration. For bundled sign-in, point a second name at the same host. Replace the example names and email throughout.

<!-- contents -->
**Contents** &nbsp; [1. Linux VM](#1-linux-vm) | [2. Hetzner Cloud](#2-hetzner-cloud) | [3. Portainer and Dockge](#3-portainer-and-dockge) | [4. Dokploy and Coolify](#4-dokploy-and-coolify) | [5. Railway](#5-railway) | [6. First access and recovery](#6-first-access-and-recovery) | [7. Snapshot builders and template maintenance](#7-snapshot-builders-and-template-maintenance)
<!-- /contents -->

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

The installer writes a private `myctx/` directory and starts Compose. Use `--prepare-only` to review files or set `MYCTX_IMAGE` in the generated `.env` to a reviewed release tag or digest before starting. By default both the migration job and server use `ghcr.io/ownrun/myctx:latest`.

## 2. Hetzner Cloud

Download [cloud-init.yaml](hetzner/cloud-init.yaml) and edit the arguments on the last line. For existing sign-in substitute `--issuer, https://id.example.com, --client, myctx-console` for the login and email arguments. User data is visible to the provider. Keep credentials out of it. Use the cloud console's cloud-init field or run this with an authenticated hcloud CLI and a registered SSH key. Creating a server incurs charges.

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

These templates rely on platform routing and an existing provider. Route only the `myctx` service. Apply the [proxy requirements](../../../docs/setup.md#enable-https), including blocking public readiness. Configure the final HTTPS domain before starting. Both setup jobs should exit successfully. Exclude them from ongoing platform health monitoring.

- **Dokploy**. Copy [blueprints/myctx](dokploy/blueprints/myctx/) into a [Dokploy template catalog](https://github.com/Dokploy/templates#how-to-add-a-new-template) and import the generated template. Enable HTTPS on the domain and keep `PUBLIC_URL` in sync. Fill in the blank issuer and client fields. The blueprint generates independent database passwords. For direct Compose import use the same inputs as Portainer.
- **Coolify**. Paste [myctx.yaml](coolify/myctx.yaml) into a Docker Compose Empty service, or copy it and [the icon](coolify/svgs/myctx.svg) into the corresponding catalog directories. Assign the domain to the app's internal port shown in the template. Set `OIDC_ISSUER` and `OIDC_CLIENT_ID`. Check the [generated variables](https://coolify.io/docs/services/configuration/docker-compose) for an HTTPS origin without the internal port and distinct passwords before deploying.

## 5. Railway

For the upcoming image, see the [native Railway template and local tests](railway/README.md). The current published image needs the staged path below.

Use [Compose import](https://docs.railway.com/builds/dockerfiles#docker-compose) to stage [railway/compose.yaml](railway/compose.yaml) in an empty project. Railway has service-local volumes and does not guarantee Compose job ordering. This path requires a config upload and staged deploys.

1. Check the private database name, volume mounts and commands before applying changes. Keep the database and jobs private. Supply the password inputs from section 3 using service references, or [template secret functions](https://docs.railway.com/templates/create#template-variable-functions) for repeat deployments. Resolve each Compose placeholder on its service. Keep administrator and owner credentials off the app.
2. Deploy PostgreSQL, then run `bootstrap` once with the template's Bash command. Preserve the multiline argument as one script with Compose dollar escapes decoded once. Run `migrate` with start command `/usr/local/bin/myctx migrate` after bootstrap exits successfully. Disable automatic restart on both jobs.
3. Edit the public URL, issuer and client ID in [config.toml](railway/config.toml). Select the myctx service and its state volume in the linked Railway CLI project. [Upload the file](https://docs.railway.com/volumes#manage-volume-files) with `railway volume files upload ./config.toml /config.toml`. The template requests root inside this container for Railway's root-owned volume. Keep the runtime database login restricted.
4. Deploy the app, route HTTPS to its internal HTTP port through an edge satisfying [setup](../../../docs/setup.md#enable-https), and verify it. When saving a reusable Railway template, replace installation-specific secrets with generators. Repeat the config upload on new volumes.

## 6. First access and recovery

Run commands inside the deployment directory. Check `docker compose ps -a` and `docker compose logs bootstrap migrate`. The [bootstrap](bootstrap.sh.in) installs [database roles](../../../server/myctx/sql/roles.sql) and extensions in one transaction, verifies the saved passwords and writes public configuration. The owner runs migrations before the restricted service starts. Database passwords remain unchanged on restart. Anyone with Docker or platform environment access can inspect credentials. Protect that access and keep `.env` private.

For bundled sign-in, retrieve the initial password privately from `RAUTHY_ADMIN_PASSWORD` in `.env`. Visit `https://auth.example.com/auth/v1/account` and enroll a passkey. Open `https://auth.example.com/auth/v1/admin`, change the initial password and assign the `myctx` group to the account you will use. The login site includes the admin UI. Keep admin MFA enabled. Configure mail delivery before relying on email recovery. No demo users are created.

[Verify the public endpoint](../../../docs/setup.md#42-verify-the-public-endpoint) and complete [first sign-in](../../../docs/setup.md#first-sign-in). Add rate limiting at the edge as described in setup. The supplied Caddy overlay handles certificates and readiness filtering.

If startup was interrupted, fix the cause and run `docker compose up -d --wait` from the same directory. For a changed issuer or client, recreate the app after bootstrap writes the config. Preserve the project name and volumes. Never delete volumes to retry. Follow [backup and restore](../../../docs/operations/backup-and-restore.md) and [upgrade](../../../docs/operations.md#upgrade). Include the deployment files, Rauthy data and matching encryption key in a protected backup. Stop Rauthy for a consistent volume copy. For owner commands substitute `docker compose run --rm --no-deps migrate` for the manual stack's admin service.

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
