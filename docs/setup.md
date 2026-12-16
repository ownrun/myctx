# Install lifecontext

[Component map](README.md) | [Deployment examples](../examples/README.md#choose-a-deployment) | [Operations](operations.md)

For one Linux server, use **Docker Compose** for lifecontext and PostgreSQL, and **Caddy** on the host for HTTPS. You'll need a domain and an existing OpenID Connect (OIDC) provider. For a basic install, follow [host preparation](#prepare-the-host-and-dns) and [sign-in configuration](#register-the-oidc-client), choose [Compose](#docker-compose) or [systemd](#linux-with-systemd), then go straight to [HTTPS](#enable-https) and [first sign-in](#first-sign-in).

<!-- contents -->
| Contents | Jump to |
| --- | --- |
| [1. Prepare the host and DNS](#1-prepare-the-host-and-dns) | [1.1 NixOS host](#11-nixos-host) |
| [2. Register the OIDC client](#2-register-the-oidc-client) |  |
| [3. Docker Compose](#3-docker-compose) | [3.1 Generate the local files](#31-generate-the-local-files) &middot; [3.2 Choose an image](#32-choose-an-image) &middot; [3.3 Choose optional services](#33-choose-optional-services) &middot; [3.4 Start PostgreSQL and lifecontext](#34-start-postgresql-and-lifecontext) |
| [4. Linux with systemd](#4-linux-with-systemd) | [4.1 Prepare PostgreSQL](#41-prepare-postgresql) &middot; [4.2 Start the service](#42-start-the-service) |
| [5. Embeddings and semantic search](#5-embeddings-and-semantic-search) | [5.1 Compose with semantic search](#51-compose-with-semantic-search) &middot; [5.2 Host with systemd](#52-host-with-systemd) &middot; [5.3 Enroll and verify](#53-enroll-and-verify) |
| [6. Encrypted S3 storage](#6-encrypted-s3-storage) | [6.1 Prepare the store](#61-prepare-the-store) &middot; [6.2 Connect and initialize](#62-connect-and-initialize) &middot; [6.3 Verify file storage](#63-verify-file-storage) |
| [7. Enable HTTPS](#7-enable-https) |  |
| [8. First sign-in](#8-first-sign-in) |  |
<!-- /contents -->

![DNS resolves the hostname. Caddy handles HTTPS and forwards to lifecontext. The application connects to the identity provider for sign-in and stores records in a private PostgreSQL database.](assets/setup.svg)

<a name="prepare-the-host-and-dns"></a>

## 1. Prepare the host and DNS

Start from a checkout of the release you plan to run. Replace `ctx.example.com` throughout. For a server already in use, see [operations](operations.md).

| Path | Install on the host | What it provides |
| --- | --- | --- |
| [Compose](#docker-compose) | [Docker Engine with Compose](https://docs.docker.com/engine/install/), [Caddy](https://caddyserver.com/docs/install), Python 3 and curl | Compose runs the app and PostgreSQL 18. The setup helper writes the configuration. |
| [NixOS](#nixos-host) | Import the host example below | NixOS installs Docker, Caddy and the setup tools. Use the same Compose stack. |
| [systemd](#linux-with-systemd) | Caddy, curl, the release binary and PostgreSQL 18 with `pg_trgm` and `unaccent` | The app and database run as host services. |

At your DNS provider, create an **A** record for `ctx` pointing to the server's public IPv4 address. Add **AAAA** only if the same server accepts IPv6. Check the returned addresses with `getent ahosts ctx.example.com`.

Allow inbound TCP **80** and **443** through the host and cloud firewalls. Forward those ports to Caddy if the host sits behind a router. Keep the app port and database private. Caddy [obtains and renews the certificate](https://caddyserver.com/docs/automatic-https) when the site is configured.

<a name="nixos-host"></a>

### 1.1 NixOS host

Copy [host.nix](../examples/integrations/nixos/host.nix) and the [Caddyfile](../examples/integrations/caddy/Caddyfile) into your NixOS configuration as `nixos/host.nix` and `caddy/Caddyfile`. Set `host` in the module and add `./nixos/host.nix` to your existing `imports` list. Review the firewall and Caddy changes, then apply with `sudo nixos-rebuild switch`.

The module starts Caddy and Docker. Keep the app checkout and generated secrets outside your Nix configuration. Run the Compose steps as an operator with Docker access.

<a name="register-the-oidc-client"></a>

## 2. Register the OIDC client

`lifecontext` delegates MCP OAuth 2.1 and Web Console sign-in to an external MCP-capable Authorization Server / OIDC provider. See the [Rauthy external-AS stack](../examples/integrations/rauthy-external-as/README.md), [Rauthy client template](../examples/integrations/rauthy/client.json), or [Pocket ID notes](../examples/integrations/pocket-id/README.md).

| Field | Value |
| --- | --- |
| Redirect URI | `https://ctx.example.com/oauth/callback` |
| Flow | Authorization code with PKCE S256 |
| Scopes | `openid profile email groups` |

Copy the **issuer URL** (for example `https://auth.example.com/auth/v1`) and the **client ID**. The provider must support discovery and sign tokens with EdDSA, ES256 or RS256.

**For MCP clients**, also check RFC 8707 resource and audience binding, client registration (CIMD or DCR) and the [configured scopes](../examples/config/config.toml). Group-based registration needs the group claim in the access token. A successful browser login alone does not test these features.

<a name="docker-compose"></a>

## 3. Docker Compose

<a name="generate-the-local-files"></a>

### 3.1 Generate the local files

Run from the repository root. Substitute the hostname, issuer and public client ID in that order. Use this only for a fresh install. Check for existing Compose volumes with `docker volume ls` first. For an existing instance, use [operations](operations.md).

```sh
cd examples/integrations/docker
docker compose version
python3 prepare.py ctx.example.com https://id.example.com lifecontext-console
docker compose config -q
```

[prepare.py](../examples/integrations/docker/prepare.py) writes `config.toml`, a Caddy site, a private `.env` and separate connection files under `secrets/`. It refuses to overwrite existing files. Keep these files together. The template uses `registration = "group"`. Check the configured group claim, allowed group, provider label and requested scopes against your issuer before signing in. The [database initializer](../examples/integrations/docker/init-db.sh) sets passwords only on the first start of an empty database.

<a name="choose-an-image"></a>

### 3.2 Choose an image

The [stack](../examples/integrations/docker/docker-compose.yml) defaults to the latest release. To pin it, set `LIFECONTEXT_IMAGE=ghcr.io/ykhrustalev/lifecontext:<release-tag>` in `.env` using your checkout's release tag. Public GHCR images support anonymous pulls. If the registry is unavailable, use the matching [release](https://github.com/ykhrustalev/lifecontext/releases) archive or build locally.

<details>
<summary>Load a release archive without a registry login</summary>

Choose `amd64` or `arm64` to match the Linux host. From `examples/integrations/docker` in a tagged checkout, run the following commands with curl, Docker and GitHub CLI. Keep only one `LIFECONTEXT_IMAGE` setting in `.env`.

```sh
tag=$(git describe --tags --exact-match)
arch=amd64
archive="lifecontext-image-linux-$arch.tar.gz"
curl -fLO "https://github.com/ykhrustalev/lifecontext/releases/download/$tag/$archive" &&
  gh attestation verify "$archive" --repo ykhrustalev/lifecontext &&
  docker load --input "$archive" &&
  echo "LIFECONTEXT_IMAGE=lifecontext:$tag" >> .env
```

Downloading a public archive and loading it locally need no registry account. The separate [provenance check](../SECURITY.md#verify-a-linux-binary) may require GitHub CLI authentication.

</details>

<details>
<summary>Build the image locally</summary>

From `examples/integrations/docker`, run the following commands. Skip this if you chose a release image.

```sh
docker build -f Dockerfile -t lifecontext:local ../../.. &&
  echo 'LIFECONTEXT_IMAGE=lifecontext:local' >> .env
```

</details>

<a name="compose-overlays"></a>

### 3.3 Choose optional services

**Before first startup**, decide whether to add [embeddings](#embeddings-and-semantic-search) or [encrypted S3 storage](#encrypted-s3-storage). The base stack uses [PostgreSQL keyword search](operations.md#choose-search-languages) and stores files on local disk.

On Linux, list the selected overlays in **one** `COMPOSE_FILE` line in the generated `.env`. Start with `docker-compose.yml` and append each filename separated by a colon. For both options together, use `COMPOSE_FILE=docker-compose.yml:compose.embeddings.yaml:compose.s3.yaml`. Keep this setting for upgrades. Run `docker compose config -q` after any change.

<a name="start-postgresql-and-lifecontext"></a>

### 3.4 Start PostgreSQL and lifecontext

Run each command after the previous one succeeds. With S3, [initialize the store](#encrypted-s3-storage) before starting the application.

```sh
docker compose up -d --wait postgres
docker compose run --rm admin migrate
docker compose run --rm admin check
```

If you configured S3, run the [storage check](#verify-file-storage) now. Then start the app.

```sh
docker compose up -d --wait lifecontext
curl -fsS http://127.0.0.1:8090/readyz
```

Only the one-off `admin` container mounts the database owner connection. The running app uses `lifecontext_mcp`. PostgreSQL data lives in the `pgdata` volume and local uploaded files live in `lifecontext_state`. Continue to [HTTPS](#enable-https).

<a name="linux-with-systemd"></a>

## 4. Linux with systemd

Install the [verified release binary](../SECURITY.md#verify-a-linux-binary) as `/usr/local/bin/lifecontext` with mode `0755`. Install PostgreSQL 18 and its extension packages. The commands below assume local peer authentication on `/run/postgresql`. Create matching system accounts if they do not exist.

```sh
sudo useradd --system --user-group --no-create-home context
sudo useradd --system --user-group --no-create-home lifecontext_mcp
```

<a name="prepare-postgresql"></a>

### 4.1 Prepare PostgreSQL

Run the following once on a fresh cluster. The `postgres` administrator creates the database, extensions, and [cluster roles](../crates/lifecontext/sql/roles.sql). The `context` owner runs migrations.

```sh
sudo -u postgres createdb context
sudo -u postgres psql -d context -v ON_ERROR_STOP=1 <<'SQL'
CREATE EXTENSION pg_trgm;
CREATE EXTENSION unaccent;
SQL
lifecontext roles-sql | sudo -u postgres psql -d context -v ON_ERROR_STOP=1
sudo -u postgres psql -d context -v ON_ERROR_STOP=1 <<'SQL'
ALTER DATABASE context OWNER TO context;
ALTER ROLE context SET search_path = public;
SQL
```

If you are [restoring a backup](operations.md#restore-a-backup), return to the restore procedure before running migrations. For a new installation, apply and check the schema.

```sh
owner_url='postgresql:///context?host=/run/postgresql'
sudo -u context env DATABASE_URL="$owner_url" /usr/local/bin/lifecontext migrate
sudo -u context env DATABASE_URL="$owner_url" /usr/local/bin/lifecontext check
```

<a name="start-the-service"></a>

### 4.2 Start the service

From the repository root, install the configuration and [systemd unit](../examples/integrations/systemd/lifecontext.service). Set `server.public_base_url` to your HTTPS address and configure `[auth.provider]` (or `[[auth.providers]]`) and `[auth.external_as]`. Keep the loopback bind address. For a confidential client, set `client_auth` and `client_secret_env` (passing the secret via env or `*_FILE`, never in TOML).

```sh
sudo install -D -m 0644 examples/config/config.toml /etc/lifecontext/config.toml
sudoedit /etc/lifecontext/config.toml
sudo install -m 0644 examples/integrations/systemd/lifecontext.service /etc/systemd/system/
```

Before starting the service, configure any [embeddings](#embeddings-and-semantic-search) or [encrypted S3 storage](#encrypted-s3-storage). For either option, enable the unit's `EnvironmentFile` line, put the variables in `/etc/lifecontext/env` and restrict access to that file. Supply the same environment to offline checks.

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now lifecontext.service
```

<a name="embeddings-and-semantic-search"></a>

## 5. Embeddings and semantic search

Optional. Use this when you want an agent or a person to [find a note by meaning](../examples/demo/README.md#try-semantic-search). Review [what leaves the server](operations.md#optional-semantic-search) before choosing an encoder. Keyword search and agent-supplied aliases work without one.

In `config.toml`, uncomment `[embeddings]` and its mode in the [template](../examples/config/config.toml). Start with `fallback` to try semantic search when keyword search returns nothing. See [how hybrid ranking works](architecture.md#semantic-search).

<a name="compose-with-semantic-search"></a>

### 5.1 Compose with semantic search

For a **new database only**, the [optional overlay](../examples/integrations/docker/compose.embeddings.yaml) selects a PostgreSQL image with pgvector and passes the encoder settings to the app. For an existing database, [back up first](operations.md#back-up-the-instance) and install pgvector for your current PostgreSQL build. Keep your existing volume and image configuration until you have tested the upgrade on a restore.

Add `compose.embeddings.yaml` to [the Compose file list](#compose-overlays). For a self-hosted encoder, add the [provider settings](operations.md#choose-one-provider) to the generated `.env`.

Loopback points to the app container itself. Use an HTTPS endpoint reachable from that container. For bearer authentication, uncomment the token path and both secret sections in the overlay. Check file ownership and permissions inside the container. For Cloudflare, replace the self-hosted variables in the overlay with the settings from the same provider guide and mount its token the same way.

Run `docker compose config -q`, then follow [normal startup](#start-postgresql-and-lifecontext). The overlay [enables pgvector](../examples/integrations/docker/enable-vector.sql) during database initialization.

### 5.2 Host with systemd

Install pgvector for the running PostgreSQL version. From the checkout root, enable it in the application database.

```sh
sudo -u postgres psql -d context -v ON_ERROR_STOP=1 < examples/integrations/docker/enable-vector.sql
```

Set [one provider](operations.md#choose-one-provider) in the [service environment](#start-the-service). A self-hosted encoder can run on loopback. A hosted encoder needs a reachable service and credentials.

<a name="enroll-and-verify"></a>

### 5.3 Enroll and verify

After [first sign-in](#first-sign-in), [enroll a consenting account or circle](operations.md#manage-enrollment) as the database owner. Enabling the provider alone leaves new installations unenrolled. For example, replace `alice` with a real username in the Compose command.

```sh
docker compose run --rm admin embeddings enable --user alice
```

[Check indexing](operations.md#check-indexing) and repeat a search using words absent from the note. Keep PDF indexing separate. [Text extraction and OCR](operations.md#index-pdf-text-and-scans) read attachment contents.

<a name="encrypted-s3-storage"></a>

## 6. Encrypted S3 storage

Optional. S3 holds uploaded files. PostgreSQL still holds notes, permissions, search indexes and any [extracted PDF text](operations.md#index-pdf-text-and-scans). Review the [encryption boundary](architecture.md#blob-encryption) and [backup order](operations.md#back-up-the-instance).

### 6.1 Prepare the store

1. Choose a dedicated bucket prefix. Use the `myb2` store in the [configuration template](../examples/config/config.toml). Uncomment `[files]`, set `default_store = "myb2"` and enable both `[files.stores.myb2]` and its encryption section. Leave the generated key metadata commented. Supply your endpoint, bucket, region, prefix and addressing style.
2. Use separate post-quantum `age` identities for the server and for offline recovery. With an `age-keygen` that supports `-pq`, run `age-keygen -pq -o blobs-pq.key` in a private directory for the server. Generate the recovery identity separately offline. Put only the two **public recipients** in `recipients`. Keep the recovery key off the server.
3. [Protect credentials and check the inline threshold](operations.md#protect-store-credentials). Existing files stay in their original stores. Keep those stores configured until you [migrate and verify](operations.md#migrate-verify-and-collect-blobs) them.

### 6.2 Connect and initialize

**Compose.** From `examples/integrations/docker`, add [compose.s3.yaml](../examples/integrations/docker/compose.s3.yaml) to [the Compose file list](#compose-overlays). Put the access key ID, secret key and server identity in `secrets/s3_access_key_id`, `secrets/s3_secret_access_key` and `secrets/blobs-pq.key` respectively. Make each file readable only by the container's service user. Check ownership on the actual mounts. Compose file secrets can retain host permissions.

Run these commands once for a fresh store, before starting the web service. Stop if qualification fails.

```sh
docker compose config -q
docker compose run --rm --no-deps lifecontext s3-qualify --store myb2
docker compose run --rm --no-deps lifecontext keys --store myb2 init
```

**Host with systemd.** Set the three `LIFECONTEXT_STORE_MYB2_*_FILE` paths from the template in the [service environment](#start-the-service). Run the [host qualification and initialization commands](operations.md#qualify-a-bucket-and-initialize-keys) with the same configuration and credentials.

<a name="verify-file-storage"></a>

### 6.3 Verify file storage

Replace the bootstrap encryption section with the printed configuration. Save that configuration with your recovery material. Apply the [bucket lifecycle rules](operations.md#qualify-a-bucket-and-initialize-keys). After the database is migrated, run `docker compose run --rm lifecontext doctor` or the [host equivalent](operations.md#check-the-service) before serving traffic.

Start the application, upload a fictional PDF privately and download it again. Compare the file bytes and check that a new encrypted object appeared under the intended prefix. Test recovery before committing irreplaceable data.

<a name="enable-https"></a>

## 7. Enable HTTPS

Use the generated `Caddyfile` in the Compose directory. For systemd, copy the [example](../examples/integrations/caddy/Caddyfile) and replace `ctx.example.com`. For the NixOS module, skip directly to the checks below.

On a fresh host with the packaged Caddy service, run these commands from the directory containing your site file. If Caddy already serves other sites, merge this site into the existing configuration instead of replacing it.

```sh
caddy validate --config Caddyfile
sudo install -m 0644 Caddyfile /etc/caddy/Caddyfile
sudo systemctl enable --now caddy
sudo systemctl reload caddy
```

Caddy forwards the whole site to `127.0.0.1:8090`, including the console, OAuth callbacks, file transfers and `/mcp`. Keep invitation links, file links and callback parameters out of access logs.

When upgrading an existing proxy, compare its upload routes with the [Caddy template](../examples/integrations/caddy/Caddyfile). A previously generated site file stays unchanged. If an upload returns HTTP 413, check the proxy limit for that route and the server file limit. Allow room for multipart framing at the proxy.

| Check | Expected | If it fails |
| --- | --- | --- |
| On the host, `curl -fsS http://127.0.0.1:8090/readyz` | HTTP 200 | Check the app logs, database and writable state directory. |
| From another network, `curl -fsS https://ctx.example.com/healthz` | HTTP 200 with a trusted certificate | Check DNS, ports and `journalctl -u caddy`. A 502 usually means Caddy cannot reach the app. |
| Open `https://ctx.example.com/readyz` | HTTP 404 | The readiness check should stay local. Check the proxy rules. |

<a name="first-sign-in"></a>

## 8. First sign-in

- With `registration = "group"` (recommended for self-hosted IdPs such as Rauthy) or `registration = "anyone"`, open your HTTPS address and sign in with an eligible identity provider account. `lifecontext` auto-provisions a flat peer user on the first Web Console login or `/mcp` call.
- With `registration = "invite_only"`, pre-create the user and print a one-time `/invite/` link offline using `lifecontext users add` and `lifecontext users invite` (see `lifecontext users --help`), then open the link to bind your identity.

If you configured embeddings, [enroll and verify](#enroll-and-verify) after signing in.

Confirm that the console opens at your HTTPS address and **Settings > Account** shows your linked identity and active browser session. Then [check the service](operations.md#check-the-service), [schedule backups](operations.md#back-up-the-instance), and [connect a client](agent-setup.md).
