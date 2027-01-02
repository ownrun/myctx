# Install myctx on your own server

This guide sets up a persistent instance with Docker Compose on Linux. Start with a fresh deployment directory. For an existing installation, follow the [upgrade guide](operations.md#upgrade).

**Prefer a deployment template?** [Install without a checkout](../self-hosting/installer/README.md) using published images. You can bundle Rauthy and Caddy or bring an existing sign-in provider. Follow that guide instead of the checkout and startup steps below.

**Check sign-in first.** For the manual installation below, Compose runs myctx and PostgreSQL. You supply a stable HTTPS address and an [OpenID Connect (OIDC) provider that supports MCP](#register-the-oidc-client). Confirm that your provider meets those requirements before renting a VM.

![DNS points to an HTTPS reverse proxy in front of myctx. The app uses an identity provider and private PostgreSQL. For semantic search, an optional embedding service converts text and queries into vectors that myctx compares using pgvector.](assets/setup.svg)

<a name="prepare-the-host-and-dns"></a>

## 1. Prepare the host and DNS

If you're installing for someone, confirm the SSH target and sign-in provider first. Keep credentials out of chat and let the user complete browser sign-in.

Choose a hostname and use it everywhere this guide says `ctx.example.com`, including the sign-in callback.

| What you have | What to do |
| --- | --- |
| Public IP, no domain | Claim a free hostname such as `my-notes.duckdns.org` at [DuckDNS](https://www.duckdns.org/). Point it at the server's public IP and [update it](https://www.duckdns.org/spec.jsp) if the IP changes. |
| Public IP and your own domain | Point an A record at the server. Add an AAAA record only if the proxy accepts IPv6. |
| Domain on Cloudflare, no inbound web ports | Use a [Cloudflare Tunnel](#cloudflare-tunnel) in step 4. Skip direct DNS and port setup. |

For direct HTTPS, check the addresses with `getent ahosts ctx.example.com`. Allow inbound TCP **443** at the proxy and **80** for HTTP redirects or certificate issuance. [Caddy](https://caddyserver.com/docs/automatic-https) handles certificates automatically. Keep myctx and PostgreSQL private in every setup.

Install Git, [Docker Engine with Compose](https://docs.docker.com/engine/install/), Python 3 and curl on the server. Replace `vX.Y.Z` with the exact [release tag](https://github.com/ownrun/myctx/releases), including any prerelease suffix.

```sh
git clone --branch vX.Y.Z --depth 1 https://github.com/ownrun/myctx.git
cd myctx
```

Continue with this guide in the `docs/` folder of that checkout so the instructions match the image and database roles.

<a name="11-nixos-host"></a>
<a name="nixos-host"></a>

<details>
<summary>NixOS host configuration</summary>

Copy [`host.nix`](../self-hosting/nixos/host.nix) into your NixOS configuration as `nixos/host.nix`. For its built-in Caddy example, copy the [`Caddyfile`](../self-hosting/caddy/Caddyfile) to `caddy/Caddyfile` and set `host`. With another proxy, omit the `services.caddy` and `let ... in` blocks and adjust the firewall as above.

Import `./nixos/host.nix` and run `sudo nixos-rebuild switch`. Keep the checkout and generated secrets out of that configuration and the Nix store.

</details>

<a name="database-connections"></a>

### 1.1 Database connections

myctx uses a dedicated PostgreSQL 18 database. The administrator creates [three application roles](permissions.md#database-roles). Two can log in. The third, `myctx_request`, is active only inside a transaction for one person. Only the runtime login belongs in the server's configuration. The [Compose files](#docker-compose) set all of this up for you.

| Login | Used for | What it must have | What checks it |
| --- | --- | --- | --- |
| Administrator, such as `postgres` | [`setup.sql`](../crates/myctx-schema/sql/setup.sql) or `myctx db bootstrap`, once | Superuser. Or it owns the empty database and has `CREATEROLE` and `CREATEDB` | The setup, before it changes anything |
| `myctx_owner` | `myctx db` and other administration commands, through `MYCTX_DATABASE_URL` or `MYCTX_DATABASE_URL_FILE` | Owns the database. The setup arranges this. You set how it logs in | Each command |
| `myctx_runtime` | The server, through `db_url` in `[server]` of `config.toml` | Only what the setup and `myctx db migrate` grant. You set how it logs in | The server, at every start |

All three need a direct connection or a pooler in session mode, because myctx uses prepared statements and session locks. The setup limits how many connections the server login may open. The [configuration](../crates/myctx-config/src/) refuses pool sizes above that limit.

**One override per process.** Set `MYCTX_DATABASE_URL` to a complete PostgreSQL URL or `MYCTX_DATABASE_URL_FILE` to the path of a file containing it. Prefer a file for passwords. Setting both is an error. The command determines the login. Services use `server.db_url` by default. Owner commands require the override even with peer authentication. `gc` and `gc-blobs` use `myctx_runtime`. Only `gc --only trash` requires an explicit runtime URL because it needs no config. Keep it out of shared service environments. Commands without a database and the setup job ignore it.

When a command uses stores, keep `server.db_url` in the config even with an override. Before using the stores, myctx checks that both connections see the same live PostgreSQL lock in the same database. Both logins must be able to connect. For peer authentication use `postgresql:///context?host=/run/postgresql` so the system account selects the login. With passwords the service could use `postgresql://myctx_runtime@db.example.com/context` and the migration job `postgresql://myctx_owner@db.example.com/context` with their respective credentials.

**Upgrading an existing installation?** Follow [the role rename and rollback instructions](decisions/0026-clean-up-in-the-worker.md#62-rename-the-roles) before starting the new version. Unprefixed `DATABASE_URL` and `DATABASE_URL_FILE` are ignored. Replace `--database-url` with the prefixed override.

<a name="protect-config"></a>

### 1.2 Who may read `config.toml`

`config.toml` has the address of the database, and the other secrets of the server if you use them: for sign-in, embeddings and S3. The server does not start if everybody on the machine can use the file, also if the address has no password. Give it to the group of myctx:

```sh
# Docker Compose, from self-hosting/docker. The user in the image has the group 65532.
sudo chgrp 65532 config.toml && sudo chmod 640 config.toml

# Host
sudo chgrp myctx_runtime /etc/myctx/config.toml && sudo chmod 640 /etc/myctx/config.toml
```

With rootless Docker or Podman, IDs in the container are other IDs on the host. Use the group that 65532 is mapped to.

The secrets are also in each backup of this file, so encrypt your backups. After you change one, restart the server and the worker.

<a name="register-the-oidc-client"></a>

## 2. Register the OIDC client

If you already have a compatible provider, keep its existing issuer URL. If you host your own provider such as Rauthy on the same VM, give it a separate hostname (for example, `my-login.duckdns.org`) and configure HTTPS for it too. Only use accounts and credentials you control.

Register a public client for the web console. Keep the issuer URL and client ID for the next step.

| Setting | Value |
| --- | --- |
| Redirect URI | `https://ctx.example.com/oauth/callback` |
| Flow | Authorization code with [PKCE S256](https://www.rfc-editor.org/rfc/rfc7636.html) |
| Scopes | `openid profile email groups` |
| Provider | OIDC discovery and EdDSA, ES256 or RS256 signing |

For **agent sign-in**, the provider must support [resource indicators](https://www.rfc-editor.org/rfc/rfc8707.html) and either client ID metadata documents (CIMD) or [dynamic client registration](https://www.rfc-editor.org/rfc/rfc7591.html). The token audience must include `https://ctx.example.com/mcp`. Test this separately from browser sign-in.

The [configuration template](../self-hosting/config.toml) allows members of the `myctx` group. Add your first user and check that the token includes the group. For per-client grants, define the scopes listed under `scopes_supported` in `[auth.external_as]` at your provider. The initial request is read-only.

<details>
<summary>Provider examples and alternatives to custom scopes</summary>

See the [Rauthy client](../self-hosting/rauthy/client.json), [Pocket ID browser setup](../self-hosting/pocket-id/README.md) and [authorization design](decisions/0002-external-authorization.md).

If your provider issues only standard OIDC scopes, set `scopes_supported` and `required_scopes` to those scopes. Set `default_scopes` to the minimum myctx permissions needed by all such clients. These grants [apply only to tokens without myctx scopes](../crates/myctx-identity/src/broker/access_token.rs).

A token needs all of `required_scopes`, so by default an assistant with only `vault:read` cannot connect. To allow assistants that see only files, set `required_scopes` to a scope that all your tokens have. They then have to ask for every other scope themselves.

</details>

For a native Linux service, skip to [systemd](#linux-with-systemd).

<a name="docker-compose"></a>

## 3. Docker Compose

<a name="database-bootstrap"></a>

<details>
<summary>Image-only deployments with a one-shot database job</summary>

Use `myctx db bootstrap` when the platform provides a dedicated PostgreSQL 18 server and can run a setup job before the app. For the manual Compose installation below, skip this job. If you already have a provisioned database, follow the [owner migration procedure](operations.md#upgrade).

**Prepare PostgreSQL.** Start with an empty database and the extensions available in the [PostgreSQL image](https://hub.docker.com/_/postgres). With that image set `POSTGRES_DB=context` on first start. The job expects a database named `context` and an administrator named `postgres`. For other names, use `--database` and `--admin-user`, and replace them in the commands of these guides. The server must not have another myctx installation, because both would share the same roles. The job needs a direct, password-authenticated TCP connection as the administrator, with the [rights of an administrator](#database-connections). A transaction pooler, a socket with peer authentication, a managed service that provides only an owner URL or one that does not accept hashed passwords cannot perform this setup.

**Run the job.** Keep the provisioning names `CONTEXT_OWNER_PASSWORD` for `myctx_owner` and `MYCTX_MCP_PASSWORD` for `myctx_runtime`. These supply passwords to bootstrap. Use the same image as the app. Read `myctx db bootstrap --help` for the inputs. Supply the database administrator's existing password and two independent new passwords for the owner and runtime login. Store them as secrets and pass them to the job through the environment or mounted files. Keep them for retries. With the database named `context` and its Compose service named `postgres`, the command inside the setup container is

```sh
myctx db bootstrap --host postgres
```

With the image entrypoint, use `command: ["db", "bootstrap", "--host", "postgres"]`. Use the database service's private DNS name and container port on a shared network. From a host, use its reachable hostname and published port with `--port`. The job does not use `MYCTX_DATABASE_URL` or the server's runtime URL. For TLS with server verification, mount the issuing CA certificate, set `PGSSLROOTCERT` to its path and pass `--ssl-mode verify-full` with the hostname on the certificate. See [PostgreSQL certificate verification](https://www.postgresql.org/docs/18/libpq-ssl.html).

**Wait for success.** The job first tries to log in as `myctx_owner`. If that is refused, it connects as the administrator, installs the [roles](../crates/myctx-schema/sql/setup.sql) and extensions and hands the database over to `myctx_owner`, all in one transaction. It then tests both logins and migrates and checks the database as `myctx_owner`. Later runs never connect as the administrator, so you can remove `POSTGRES_PASSWORD` from the job after the first success. The server can start before the job is done if you run it with `--wait-for-db-secs`. Give it only the runtime connection as `myctx_runtime` using the [configuration guide](../self-hosting/config.toml).

If the connection times out, check the network and listener from the job's network. If authentication fails, check the role named in the error and its saved secret. Fix the cause and rerun the job. It sets up only an empty database. It never changes a password or enables a login that is disabled. Follow the [upgrade runbook](operations.md#upgrade) for later releases.

</details>

<a name="generate-the-local-files"></a>

### 3.1 Generate the local files

For a fresh installation, start in the repository root. Check `docker volume ls` for an existing deployment first. Substitute your hostname, issuer URL and client ID.

```sh
cd self-hosting/docker
docker compose version
python3 prepare.py ctx.example.com https://id.example.com myctx-console
sudo chgrp 65532 config.toml && sudo chmod 640 config.toml
```

[`prepare.py`](../self-hosting/docker/prepare.py) writes `config.toml`, a private `.env`, `secrets/` and a sample `Caddyfile` without overwriting. The new project name in `.env` keeps its volumes separate from earlier installations. Keep that name when you restart. To supply your own key or run without one, pass `--no-database-key` to `prepare.py` and omit the key option in [step 3.3](#start-postgresql-and-myctx).

`config.toml` has the password of the server for the database, so only you can read it until the last line gives it to the group of myctx. With rootless Docker or Podman the group [has another number](#protect-config). Ignore the sample if you use another proxy. Review `registration`, `groups_claim`, `allowed_groups`, and `[auth.external_as]` scopes before first start. [`init-db.sh`](../self-hosting/docker/init-db.sh) sets role passwords only on an empty database.

<a name="choose-an-image"></a>

### 3.2 Choose an image

Pin the [Compose stack](../self-hosting/docker/docker-compose.yml) to your checkout. Prereleases have their own image tags and leave `latest` unchanged. From the directory above, run this once on a tagged checkout with access to GitHub Container Registry.

```sh
tag=$(git describe --tags --exact-match) &&
  docker pull "ghcr.io/ownrun/myctx:$tag" &&
  echo "MYCTX_IMAGE=ghcr.io/ownrun/myctx:$tag" >> .env
```

Compose requires `MYCTX_IMAGE` for both the server and the administration commands. If the pull fails, choose an alternative below before starting the stack. For an existing installation that relied on the old `latest` fallback, set `MYCTX_IMAGE` to the version you are running before updating the Compose file.

<details>
<summary>Load an image archive or build from source</summary>

To load a [verified](../SECURITY.md#verify-a-linux-binary) release archive, set `arch` to `amd64` or `arm64` for your server. Run this from a tagged checkout with the GitHub CLI installed.

```sh
arch=amd64
archive="myctx-image-linux-$arch.tar.gz"
tag=$(git describe --tags --exact-match) &&
  curl -fLO "https://github.com/ownrun/myctx/releases/download/$tag/$archive" &&
  gh attestation verify "$archive" --repo ownrun/myctx &&
  docker load --input "$archive" &&
  echo "MYCTX_IMAGE=myctx:$tag" >> .env
```

To build locally instead, use a reviewed checkout.

```sh
docker build -f Dockerfile -t myctx:local ../../.. &&
  echo 'MYCTX_IMAGE=myctx:local' >> .env
```

</details>

<a name="33-choose-optional-compose-overlays"></a>
<a name="compose-overlays"></a>

Keyword search and local file storage work without extras. If you want [semantic search](#embeddings-and-semantic-search) or [encrypted S3](operations/storage.md#operate-encrypted-s3-blob-stores), prepare the overlays before starting PostgreSQL.

<details>
<summary>Combine optional Compose overlays</summary>

Combine overlays in one `COMPOSE_FILE` line in `.env`. This example enables embeddings and S3 together.

```sh
COMPOSE_FILE=docker-compose.yml:compose.embeddings.yaml:compose.s3.yaml
```

Keep it across upgrades and run `docker compose config -q` after edits.

</details>

<a name="34-start-postgresql-and-myctx"></a>
<a name="start-postgresql-and-myctx"></a>

### 3.3 Start PostgreSQL and myctx

**For a fresh installation only.** The generated config names a file on the private key volume. The first migration below creates the key for connected accounts. If you used `--no-database-key` or [supply your own key](operations/secrets.md#turn-on-encryption), run `docker compose run --rm admin db migrate` without the file option. For an [upgrade](operations.md#upgrade) or [restore](operations/backup-and-restore.md#restore-a-backup), follow that procedure instead.

With encrypted S3, complete [qualification and key initialization](operations/storage.md#operate-encrypted-s3-blob-stores) before starting `myctx`. Run these commands in order and stop if a check fails.

```sh
docker compose config -q
docker compose up -d --wait postgres
docker compose run --rm admin db migrate --create-database-key-file /var/lib/myctx-keys/database_key
docker compose run --rm admin db check
docker compose up -d --wait myctx worker
curl -fsS http://127.0.0.1:8090/readyz
```

After setup [save an offline copy of the database key](operations/secrets.md#turn-on-encryption). To enable sensitive records, [prove your copy](operations/secrets.md#test-the-recovery-key) and restart.

Only the one-off `admin` container mounts `secrets/owner_url`. Both services use `myctx_runtime`. The worker runs the [background jobs](operations.md#background-jobs), including daily clean-up.

<a name="enable-https"></a>

## 4. Enable HTTPS

Use any HTTPS reverse proxy that supports streaming, such as nginx, Traefik, HAProxy or Caddy. Configure it for the origin in `server.public_base_url` (here `https://ctx.example.com`) and arrange certificate renewal.

### 4.1 Reverse proxy requirements

- Serve myctx at the domain root. Forward requests to `http://127.0.0.1:8090` from the same host. A proxy in another container or on another host needs a private route to myctx. Its own loopback points back to the proxy.
- Let only the proxy reach the myctx port. myctx serves HTTP/1.1 and has no connection-level header, keep-alive or write timeout and no connection limit of its own, so make sure the proxy has header-read and idle timeouts. Caddy has both by default.
- Block `/readyz` and `/readyz/*` at the public edge. Forward the rest, including `/.well-known/`, `/oauth/` and `/mcp`, preserving the host, method, path and query string.
- Pass through `Authorization`, `Origin`, cookies, MCP headers and response headers including `Set-Cookie` and `WWW-Authenticate`. Let clients receive the original 401 challenge. Disable shared caching.
- For `/mcp`, allow GET, POST and DELETE. Disable response buffering and allow long-lived event streams. For uploads, allow the configured file size plus multipart overhead. If your proxy limits the size of requests, copy the routes and limits from the [example proxy rules](../self-hosting/caddy/Caddyfile).
- Limit the request rate per client address, at least for `/login` and `/oauth/`. On these routes myctx limits concurrent requests, not their rate. The Caddy template does not do this: stock Caddy needs a rate-limit plugin or a limiter in front of it.
- Omit or redact sensitive URLs in all proxy and load balancer logs. Protected file, upload, invite and draft links (`/f/`, `/u/`, `/invite/`, `/api/connected-accounts/draft/`) can contain tokens. The `/oauth/callback` query can contain a sign-in code.

<a name="42-optional-caddy-example"></a>

<details>
<summary>Direct HTTPS with Caddy</summary>

If you chose [Caddy](https://caddyserver.com/docs/install), use the generated `Caddyfile` or edit the [template](../self-hosting/caddy/Caddyfile) with your hostname. With the NixOS example, skip to verification. On a shared host, merge the site block into the existing configuration. Run the following only on a dedicated host, from the directory containing the file.

```sh
caddy validate --config Caddyfile
sudo install -m 0644 Caddyfile /etc/caddy/Caddyfile
sudo systemctl enable --now caddy
sudo systemctl reload caddy
```

</details>

<a name="cloudflare-tunnel"></a>

<details>
<summary>Cloudflare Tunnel with Caddy on the same VM</summary>

Cloudflare terminates HTTPS. Keep `server.public_base_url` set to the public HTTPS URL. Use a [named tunnel](https://developers.cloudflare.com/tunnel/get-started/) so the sign-in callback stays valid across restarts.

1. In the generated `Caddyfile`, replace the opening `ctx.example.com {` line with the following lines, substituting your hostname. Keep the existing proxy rules and closing brace.

   ```caddyfile
   http://ctx.example.com:8088 {
       bind 127.0.0.1
   ```

2. Validate and install the Caddyfile as in the direct HTTPS example. Require HTTPS at Cloudflare and bypass caching for this hostname.
3. Run `cloudflared` on the host and route the public hostname to `http://127.0.0.1:8088`. Preserve the public Host header. Keep the tunnel token private. Leave discovery and the MCP authentication challenge accessible without a separate Cloudflare Access login.

</details>

<a name="43-verify-the-public-endpoint"></a>

### 4.2 Verify the public endpoint

From another network, check TLS, discovery and the readiness restriction through your proxy.

```sh
curl -fsS https://ctx.example.com/healthz
curl -fsS https://ctx.example.com/.well-known/oauth-protected-resource/mcp
curl -sS -D - -o /dev/null https://ctx.example.com/mcp
curl -sS -o /dev/null -w '%{http_code}\n' https://ctx.example.com/readyz
```

- Health returns 200. Discovery includes `"resource": "https://ctx.example.com/mcp"`. If discovery returns 503, run `myctx doctor` in the service environment to check OIDC issuer connectivity.
- An unauthenticated MCP request returns 401 with a `WWW-Authenticate` header pointing to the discovery document.
- Public readiness is blocked (404 in the example). The private [startup check](#start-postgresql-and-myctx) still succeeds.

<a name="first-sign-in"></a>

## 5. First sign-in

With `registration = "group"` or `"anyone"`, signing in at `https://ctx.example.com` creates your account. With `"invite_only"`, the database owner first runs `myctx users add` and `myctx users invite` (see `myctx users --help`); open the `/invite/` link.

Confirm your identity in **Settings > Account**. [Connect an agent](connect-assistant.md) and run `orient`. Check that the username matches and review the granted permissions. The template starts with read access. To try a read-only search, [upload a fictional file](using.md#first-document) first.

If you configured embeddings, [enroll your account](#enroll-and-verify). Before storing real data, [check the service](operations.md#check-the-service) and [test backup and restore](operations/backup-and-restore.md#back-up-the-instance).

<a name="linux-with-systemd"></a>

## 6. Linux with systemd

<details>
<summary>Install the binary and run PostgreSQL on the same host without Docker</summary>

Use the [verified release binary](../SECURITY.md#verify-a-linux-binary) or [build from reviewed source](build-and-test.md). Place the binary at `/usr/local/bin/myctx` (`0755`). Install your distribution's system CA certificates (`ca-certificates` on Debian). The server needs a trust store at startup to initialize HTTPS for sign-in, even if the CLI works without one.

Install PostgreSQL 18 with `pg_trgm` and `unaccent`, using peer authentication on `/run/postgresql`. Create the service accounts.

```sh
sudo useradd --system --user-group --no-create-home myctx_owner
sudo useradd --system --user-group --no-create-home myctx_runtime
```

<a name="prepare-postgresql"></a>

### 6.1 Prepare PostgreSQL

The database needs a UTF-8 character type (`LC_CTYPE` other than `C` or `POSIX`; `psql -l` shows it). With `LC_CTYPE` `C`, `pg_trgm` extracts no trigrams from non-ASCII text and typo-tolerant search finds nothing for it. The builtin `C.UTF-8` locale provider does not change this on its own; set `LC_CTYPE` as well.

[`setup.sql`](../crates/myctx-schema/sql/setup.sql) creates the roles and extensions and makes `myctx_owner` the owner. It checks first that the [administrator](#database-connections) has enough rights and changes nothing if something is missing:

```sh
sudo -u postgres createdb context
myctx db setup-sql | sudo -u postgres psql -d context -v ON_ERROR_STOP=1
```

For semantic search, [install pgvector](#systemd-embeddings) before migrating.

[Restoring a backup](operations/backup-and-restore.md#restore-a-backup)? Return to that runbook now. Otherwise:

```sh
owner_url='postgresql:///context?host=/run/postgresql'
sudo -u myctx_owner env MYCTX_DATABASE_URL="$owner_url" /usr/local/bin/myctx db migrate
sudo -u myctx_owner env MYCTX_DATABASE_URL="$owner_url" /usr/local/bin/myctx db check
```

<a name="start-the-service"></a>

### 6.2 Start the service

Install [`self-hosting/config.toml`](../self-hosting/config.toml) and the [systemd unit](../self-hosting/systemd/myctx.service). Set `server.public_base_url`, `[auth.provider]` (or `[[auth.providers]]`), and `[auth.external_as]`; confidential clients add `client_auth` and `client_secret`.

`config.toml` has the address of the database in `server.db_url`, the secrets of sign-in, the tokens of embeddings and the keys of S3 stores, so only its group may read it. The address in the template fits the login without a password from above. For connected accounts or sensitive records, [set a database key](operations/secrets.md#turn-on-encryption). For encrypted settings, [give the service its main key](operations/secrets.md#encrypted-settings).

```sh
sudo install -D -m 0640 -g myctx_runtime self-hosting/config.toml /etc/myctx/config.toml
sudoedit /etc/myctx/config.toml
sudo install -m 0644 self-hosting/systemd/myctx.service /etc/systemd/system/
sudoedit /etc/systemd/system/myctx.service
```

Commands that read `config.toml`, such as `doctor` and `backup-manifest`, run as `myctx_runtime` or root. The database owner cannot read it, so [pass the settings on](operations/search.md#give-the-settings-to-owner-commands) for its commands.

For embeddings, [configure the provider and search mode](#embeddings-and-semantic-search) before starting the service.

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now myctx.service
```

<a name="systemd-worker"></a>

The [background jobs](operations.md#background-jobs) run in a second service. Make its unit from the one you just edited. Repeat this when you change that unit.

```sh
sed -e 's/^Description=.*/Description=myctx Worker\nPartOf=myctx.service/' -e 's/myctx serve/myctx worker/' \
  /etc/systemd/system/myctx.service | sudo tee /etc/systemd/system/myctx-worker.service
sudo systemctl daemon-reload
sudo systemctl enable --now myctx-worker.service
```

Stopping or restarting `myctx` also stops or restarts the worker. After a stop, start both.

<a name="systemd-gc"></a>

The worker [empties the trash daily](operations.md#daily-clean-up). When upgrading, disable the old `myctx-gc.timer` and wait for any running job to finish before starting the worker.

Then [enable HTTPS](#enable-https) and [sign in](#first-sign-in).

</details>

<a name="optional-features"></a>

## 7. Optional features

<a name="embeddings-and-semantic-search"></a>

<details>
<summary>Configure semantic search, choose an encoder and enroll users</summary>

### 7.1 Embeddings and semantic search

Semantic search needs pgvector, an embedding provider and explicit enrollment. The [Compose database image](../self-hosting/docker/docker-compose.yml) includes pgvector with the extension disabled by default. Start with one provider. For a staged switch, see [managing models](operations/search.md#manage-embedding-models).

In the [configuration](../self-hosting/config.toml), uncomment both `[embeddings]` and `mode = "fallback"`. This calls the encoder for queries when keyword search misses. Use `"hybrid"` to combine both kinds of results. Leave the section commented for keyword search alone.

**Choose who runs the model.** The recommended model is BGE-M3, and [several companies host it](research/embedding-hosts.md). Each receives the text of enrolled notes and queries, so read its privacy terms first. Name the host and give it a key:

```toml
[embeddings.profiles.default]
provider = "bge-m3"
host = "deepinfra" # or novita, openrouter, ovhcloud, siliconflow
token = "..."
```

For [Cloudflare Workers AI](https://developers.cloudflare.com/workers-ai/platform/data-usage/), use your account ID and an account-scoped token instead:

```toml
[embeddings.profiles.default]
provider = "cloudflare"
account_id = "0123456789abcdef0123456789abcdef"
token = "..."
```

You can [change host](operations/search.md#change-host) later without indexing again.

**Any other model.** For an OpenAI-compatible encoder, including a local one, set the full endpoint, the served model name and its exact output width. The server must accept batches and return indexed floating-point vectors. Replace these example values with yours.

```toml
[embeddings.profiles.default]
provider = "compatible"
url = "https://encoder.example.com/v1/embeddings"
model = "all-MiniLM-L6-v2"
dimensions = 384
token = "..." # leave it out if the encoder needs none
```

Use HTTPS without credentials, query or fragment. HTTP works only on loopback. In Compose, `127.0.0.1` belongs to the app container unless it shares a network namespace with the encoder.

<a name="compose-with-semantic-search"></a>

### 7.2 Compose with semantic search

If you already have data, [back up and test the upgrade](operations/search.md#compose-with-semantic-search) before changing the live deployment. Use the startup commands in that runbook after steps 1-3.

1. In `self-hosting/docker`, edit the generated `config.toml` as above. Set `COMPOSE_FILE=docker-compose.yml:compose.embeddings.yaml` in `.env`, [combining overlays](#compose-overlays) if needed.
2. Put the provider into the same file, as above.
3. For a fresh database, run `docker compose config -q` and [start PostgreSQL and myctx](#start-postgresql-and-myctx). On an empty volume the embeddings overlay runs [`enable-vector.sql`](../self-hosting/docker/enable-vector.sql) automatically.

Check that the query returns `vector` and the service passes its configuration checks.

```sh
docker compose exec -T postgres psql -U myctx_owner -d context -c "SELECT to_regtype('public.vector');"
docker compose run --rm myctx doctor
```

<a name="systemd-embeddings"></a>

### 7.3 systemd with semantic search

Install pgvector for your PostgreSQL version. From the checkout root, enable it in the application database as the PostgreSQL administrator.

```sh
sudo -u postgres psql -d context -v ON_ERROR_STOP=1 < self-hosting/docker/enable-vector.sql
```

On a fresh installation, continue with [database migrations](#prepare-postgresql). When [installing the service](#start-the-service), set the mode and the provider in `/etc/myctx/config.toml`.

<a name="enroll-and-verify"></a>

### 7.4 Enroll and verify

After [sign-in](#first-sign-in), choose who can use embeddings. Nobody is enrolled automatically. The encoder receives eligible queries, record titles and passages, including archived documents and imported content. [Sensitive](sharing.md#sensitive) records are left out. Before enrolling, tag everything else that the provider should not get `no-embed`, and consider an [embedding budget](operations/quotas.md#set-limits).

New enrollments include ordinary filenames and [indexed file text](operations/search.md#index-pdf-text-and-scans). Existing notes-only enrollments keep their coverage until the operator [upgrades them](operations/search.md#manage-enrollment). Never put passwords or codes in queries, titles or filenames.

<a name="local-encoder"></a>

To make sure that no text leaves the server, use a local encoder. Set `trusted_local = true` in its profile. The server requires a loopback address and bypasses proxies and redirects. Verify the encoder keeps inputs on the host before designating it local. A loopback address can point at a forwarding service.

Replace `alice` with your username. For shared content, also enroll the circle and its participating users. Skip the circle command for personal use.

```sh
docker compose run --rm admin embeddings enable --user alice
docker compose run --rm admin embeddings enable --circle family
docker compose run --rm admin embeddings
```

With systemd, run the same commands as the database owner using [the owner URL](#prepare-postgresql). This example enrolls one user.

```sh
sudo -u myctx_owner env MYCTX_DATABASE_URL="$owner_url" /usr/local/bin/myctx embeddings enable --user alice
```

Save a fictional record such as "The bicycle is locked beside the station." Wait for the worker to index it and [check passage counts](operations/search.md#check-indexing). Try a paraphrase such as "parked bike" that has no keyword or alias match. `doctor` does not call the encoder. See [manage enrollment](operations/search.md#manage-enrollment) to withdraw access or purge stored vectors.

</details>

<a name="encrypted-s3-storage"></a>
<a name="verify-file-storage"></a>

### 7.5 Storage and other features

- Set [server and per-user quotas](operations/quotas.md) for documents, files and embedding requests.
- Enable [storage encryption](operations/storage.md).
- Connect [IMAP and Paperless-ngx](operations.md#enable-imap-or-paperless-ngx).
