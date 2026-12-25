# Install myctx on your own server

This guide sets up a persistent instance with Docker Compose on Linux. Start with a fresh deployment directory. For an existing installation, follow the [upgrade guide](operations.md#upgrade).

**Choose a path.** myctx has no sign-in passwords of its own. People sign in through a separate sign-in provider that supports OpenID Connect (OIDC).

| Your situation | Path |
| --- | --- |
| I have no sign-in provider | Use the [bundled install](../one-click-deploy/README.md#1-linux-vm). It sets up myctx, PostgreSQL, HTTPS and a sign-in provider (Rauthy). You need two hostnames that point at the server. |
| I have a sign-in provider | Check that it [meets the requirements](#register-the-oidc-client) before you rent a server. Then [install without a checkout](../one-click-deploy/README.md) or follow this guide. |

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

Continue with `docs/setup.md` from that checkout so the instructions match the image and database roles.

<a name="11-nixos-host"></a>
<a name="nixos-host"></a>

<details>
<summary>NixOS host configuration</summary>

Copy [`host.nix`](../examples/integrations/nixos/host.nix) into your NixOS configuration as `nixos/host.nix`. For its built-in Caddy example, copy the [`Caddyfile`](../examples/integrations/caddy/Caddyfile) to `caddy/Caddyfile` and set `host`. With another proxy, omit the `services.caddy` and `let ... in` blocks and adjust the firewall as above.

Import `./nixos/host.nix` and run `sudo nixos-rebuild switch`. Keep the checkout and generated secrets out of that configuration and the Nix store.

</details>

<a name="register-the-oidc-client"></a>

## 2. Register the OIDC client

If you already have a compatible provider, keep its existing issuer URL. If you host your own provider such as Rauthy on the same VM, give it a separate hostname (for example, `my-login.duckdns.org`) and configure HTTPS for it too. Only use accounts and credentials you control.

Register the web console as a public client. This is an app entry without a password. Keep its client ID and the issuer URL, which is the exact HTTPS address of your provider, for the next step.

| Setting | Value |
| --- | --- |
| Redirect URI | `https://ctx.example.com/oauth/callback` |
| Flow | Authorization code with [PKCE S256](https://www.rfc-editor.org/rfc/rfc7636.html) |
| Scopes | `openid profile email groups` |
| Provider | OIDC discovery and EdDSA, ES256 or RS256 signing |

Each AI assistant is a client too and registers itself. For this **agent sign-in**, the provider must support [resource indicators](https://www.rfc-editor.org/rfc/rfc8707.html) and either client ID metadata documents (CIMD) or [dynamic client registration](https://www.rfc-editor.org/rfc/rfc7591.html). It must issue access tokens as signed JWTs, because myctx cannot read opaque tokens. The token audience must include `https://ctx.example.com/mcp`. Test this separately from browser sign-in.

The [configuration template](../examples/config/config.toml) allows members of the `myctx` group. Add your first user and check that both the ID token and the access token include the group. For per-client grants, define the scopes listed under `scopes_supported` in `[auth.external_as]` at your provider. The initial request is read-only.

<details>
<summary>Provider examples and alternatives to custom scopes</summary>

See the [Rauthy client](../examples/integrations/rauthy/client.json), [Pocket ID browser setup](../examples/integrations/pocket-id/README.md) and [authorization design](decisions/0002-external-authorization.md).

If your provider issues only standard OIDC scopes, set `scopes_supported` and `required_scopes` to those scopes. Set `default_scopes` to the minimum myctx permissions needed by all such clients. These grants [apply only to tokens without myctx scopes](../server/myctx-oauth/src/broker/oidc.rs).

</details>

For a native Linux service, skip to [systemd](#linux-with-systemd).

<a name="docker-compose"></a>

## 3. Docker Compose

<a name="database-bootstrap"></a>

<details>
<summary>Image-only deployments with a one-shot database job</summary>

Use `myctx db bootstrap` when the platform provides a dedicated PostgreSQL 18 server and can run a setup job before the app. For the manual Compose installation below, skip this job. If you already have a provisioned database, follow the [owner migration procedure](operations.md#upgrade).

**Prepare PostgreSQL.** Start with an empty `context` database owned by `postgres` and the extensions available in the [PostgreSQL image](https://hub.docker.com/_/postgres). With that image set `POSTGRES_DB=context` on first start. The job needs a direct, password-authenticated TCP connection as `postgres`. That role must be a superuser or have `CREATEROLE` and `CREATEDB`. A transaction pooler, a socket with peer authentication, a managed service that provides only an owner URL or one that does not accept hashed passwords cannot perform this setup.

**Run the job.** Use the same image as the app. Read `myctx db bootstrap --help` for the inputs. Supply the database administrator's existing password and two independent new passwords for the owner and runtime login. Store them as secrets and pass them to the job through the environment or mounted files. Keep them for retries. With the database named `context` and its Compose service named `postgres`, the command inside the setup container is

```sh
myctx db bootstrap --host postgres
```

With the image entrypoint, use `command: ["db", "bootstrap", "--host", "postgres"]`. Use the database service's private DNS name and container port on a shared network. From a host, use its reachable hostname and published port with `--port`. The job does not use `DATABASE_URL` or the server's runtime URL. For TLS with server verification, mount the issuing CA certificate, set `PGSSLROOTCERT` to its path and pass `--ssl-mode verify-full` with the hostname on the certificate. See [PostgreSQL certificate verification](https://www.postgresql.org/docs/18/libpq-ssl.html).

**Wait for success.** The job first tries to log in as `context`. If that is refused, it connects as `postgres`, installs the [roles](../server/myctx/sql/roles.sql) and extensions and hands the database over to `context`, all in one transaction. It then tests both logins and migrates and checks the database as `context`. Later runs never connect as `postgres`, so you can remove `POSTGRES_PASSWORD` from the job after the first success. Give the server only the runtime connection as `myctx_mcp` using the [configuration guide](../examples/config/config.toml).

If the connection times out, check the network and listener from the job's network. If authentication fails, check the role named in the error and its saved secret. Fix the cause and rerun the job. It sets up only an empty database. It never changes a password or enables a login that is disabled. Follow the [upgrade runbook](operations.md#upgrade) for later releases.

</details>

<a name="generate-the-local-files"></a>

### 3.1 Generate the local files

For a fresh installation, start in the repository root. Check `docker volume ls` for an existing deployment first. Substitute your hostname, issuer URL and client ID.

```sh
cd examples/integrations/docker
docker compose version
python3 prepare.py ctx.example.com https://id.example.com myctx-console
```

[`prepare.py`](../examples/integrations/docker/prepare.py) writes `config.toml`, a private `.env`, `secrets/` and a sample `Caddyfile` without overwriting. Ignore the sample if you use another proxy. [`init-db.sh`](../examples/integrations/docker/init-db.sh) sets role passwords only on an empty database.

Before the first start, check `config.toml`:

- `display_name` is the provider name on the sign-in button. Change it if your provider is not Rauthy. Leave `id` and `provider` as they are, or change both to the same value.
- `groups_claim` is the token field that lists a person's groups. `allowed_groups` and `scopes_supported` must match the group and scopes from [step 2](#register-the-oidc-client).

<a name="choose-an-image"></a>

### 3.2 Choose an image

Pin the [Compose stack](../examples/integrations/docker/docker-compose.yml) to your checkout. Prereleases have their own image tags and leave `latest` unchanged. From the directory above, run this once on a tagged checkout with access to GitHub Container Registry.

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

If the release lacks attestations, build locally from a reviewed checkout.

```sh
docker build -f Dockerfile -t myctx:local ../../.. &&
  echo 'MYCTX_IMAGE=myctx:local' >> .env
```

</details>

<a name="33-choose-optional-compose-overlays"></a>
<a name="compose-overlays"></a>

Keyword search and local file storage work without extras. If you want [semantic search](#embeddings-and-semantic-search), [PDF text extraction](operations/search.md#index-pdf-text-and-scans) or [encrypted S3](operations/storage.md#operate-encrypted-s3-blob-stores), prepare the overlays before starting PostgreSQL.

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

With encrypted S3, complete [qualification and key initialization](operations/storage.md#operate-encrypted-s3-blob-stores) before starting `myctx`. Run these commands in order and stop if a check fails.

```sh
docker compose config -q
docker compose up -d --wait postgres
docker compose run --rm admin db migrate
docker compose run --rm admin db check
docker compose up -d --wait myctx
curl -fsS http://127.0.0.1:8090/readyz
```

Only the one-off `admin` container mounts `secrets/owner_url`. The service runs as unprivileged `myctx_mcp`.

<a name="enable-https"></a>

## 4. Enable HTTPS

Use any HTTPS reverse proxy that supports streaming, such as nginx, Traefik, HAProxy or Caddy. Configure it for the origin in `server.public_base_url` (here `https://ctx.example.com`) and arrange certificate renewal.

### 4.1 Reverse proxy requirements

- Serve myctx at the domain root. Forward requests to `http://127.0.0.1:8090` from the same host. A proxy in another container or on another host needs a private route to myctx. Its own loopback points back to the proxy.
- Let only the proxy reach the myctx port. myctx serves HTTP/1.1 and has no connection-level header, keep-alive or write timeout and no connection limit of its own, so make sure the proxy has header-read and idle timeouts. Caddy has both by default.
- Block `/readyz` and `/readyz/*` at the public edge. Forward the rest, including `/.well-known/`, `/oauth/` and `/mcp`, preserving the host, method, path and query string.
- Pass through `Authorization`, `Origin`, cookies, MCP headers and response headers including `Set-Cookie` and `WWW-Authenticate`. Let clients receive the original 401 challenge. Disable shared caching.
- For `/mcp`, allow GET, POST and DELETE. Disable response buffering and allow long-lived event streams. For uploads, allow the configured file size plus multipart overhead. The [example proxy rules](../examples/integrations/caddy/Caddyfile) show which routes need larger limits.
- Recommended for a public server: limit the request rate per client address for `/login` and `/oauth/`. myctx limits only how many requests run at once, so one client can block sign-in for others. nginx (`limit_req`), Traefik (`RateLimit`) and Cloudflare (rate limiting rules) can do this. Stock Caddy cannot, so the Caddy setups in this guide have no rate limit. myctx also runs without one.
- Omit or redact sensitive URLs in all proxy and load balancer logs. Protected file, upload, invite and draft links (`/f/`, `/u/`, `/invite/`, `/api/draft/`) can contain tokens. The `/oauth/callback` query can contain a sign-in code.

<a name="42-optional-caddy-example"></a>

<details>
<summary>Direct HTTPS with Caddy</summary>

If you chose [Caddy](https://caddyserver.com/docs/install), use the generated `Caddyfile` or edit the [template](../examples/integrations/caddy/Caddyfile) with your hostname. With the NixOS example, skip to verification. On a shared host, merge the site block into the existing configuration. Run the following only on a dedicated host, from the directory containing the file.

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

- Health returns 200. Discovery includes `"resource": "https://ctx.example.com/mcp"`. If discovery returns 503, [run `doctor`](operations.md#check-the-service) to check the connection to your sign-in provider.
- An unauthenticated MCP request returns 401 with a `WWW-Authenticate` header pointing to the discovery document.
- Public readiness is blocked (404 in the example). The private [startup check](#start-postgresql-and-myctx) still succeeds.

<a name="first-sign-in"></a>

## 5. First sign-in

With `registration = "group"` or `"anyone"`, signing in at `https://ctx.example.com` creates your account. With `"invite_only"`, first [create the account and an invitation](operations.md#manage-people-and-sessions), then open the printed link. To add other people later, see [manage people](operations.md#manage-people-and-sessions).

Confirm your identity in **Settings > Account**. [Connect an agent](agent-setup.md) and run `orient`. Check that the username matches and review the granted permissions. The template starts with read access and secret tools disabled. To try a read-only search, [upload a fictional file](using.md#first-document) first.

If you configured embeddings, [enroll your account](#enroll-and-verify). Before storing real data, [check the service](operations.md#check-the-service) and [test backup and restore](operations/backup-and-restore.md#back-up-the-instance).

<a name="linux-with-systemd"></a>

## 6. Linux with systemd

<details>
<summary>Install the binary and run PostgreSQL on the same host without Docker</summary>

Use the [verified release binary](../SECURITY.md#verify-a-linux-binary) or [build from reviewed source](../CONTRIBUTING.md#build-and-test). Place the binary at `/usr/local/bin/myctx` (`0755`). Install your distribution's system CA certificates (`ca-certificates` on Debian). The server needs a trust store at startup to initialize HTTPS for sign-in, even if the CLI works without one.

Install PostgreSQL 18 with `pg_trgm` and `unaccent`, using peer authentication on `/run/postgresql`. Create the service accounts.

```sh
sudo useradd --system --user-group --no-create-home context
sudo useradd --system --user-group --no-create-home myctx_mcp
```

<a name="prepare-postgresql"></a>

### 6.1 Prepare PostgreSQL

On a fresh cluster, create the database with a UTF-8 character type. You cannot change it later without a dump and restore. With `C` or `POSIX`, typo-tolerant search finds nothing in text with non-ASCII letters, and no error tells you.

```sh
sudo -u postgres createdb --template=template0 --encoding=UTF8 --lc-ctype=en_US.UTF-8 context
sudo -u postgres psql -Atc "SELECT datctype FROM pg_database WHERE datname = 'context'"
```

The second command must not print `C` or `POSIX`. If the locale name is invalid, choose a UTF-8 locale from `locale -a`.

Install the extensions and [roles](../server/myctx/sql/roles.sql):

```sh
sudo -u postgres psql -d context -v ON_ERROR_STOP=1 <<'SQL'
CREATE EXTENSION pg_trgm;
CREATE EXTENSION unaccent;
SQL
myctx db roles-sql | sudo -u postgres psql -d context -v ON_ERROR_STOP=1
sudo -u postgres psql -d context -v ON_ERROR_STOP=1 <<'SQL'
ALTER DATABASE context OWNER TO context;
ALTER ROLE context SET search_path = public;
SQL
```

For semantic search, [install pgvector](#systemd-embeddings) before migrating.

[Restoring a backup](operations/backup-and-restore.md#restore-a-backup)? Return to that runbook now. Otherwise:

```sh
owner_url='postgresql:///context?host=/run/postgresql'
sudo -u context env DATABASE_URL="$owner_url" /usr/local/bin/myctx db migrate
sudo -u context env DATABASE_URL="$owner_url" /usr/local/bin/myctx db check
```

<a name="start-the-service"></a>

### 6.2 Start the service

Install [`examples/config/config.toml`](../examples/config/config.toml) and the [systemd unit](../examples/integrations/systemd/myctx.service). Set `server.public_base_url`, `[auth.provider]` (or `[[auth.providers]]`), and `[auth.external_as]`; confidential clients add `client_auth` and `client_secret_env`.

```sh
sudo install -D -m 0644 examples/config/config.toml /etc/myctx/config.toml
sudoedit /etc/myctx/config.toml
sudo install -m 0644 examples/integrations/systemd/myctx.service /etc/systemd/system/
```

With a public client you need no secrets file. For a client secret, [secret fields](operations/secrets.md#enable-secrets), mail sources or embeddings, put the variables in a private file, never in `config.toml`. The first command keeps a file that is already there.

```sh
sudo test -e /etc/myctx/env || sudo install -m 0600 /dev/null /etc/myctx/env
sudoedit /etc/myctx/env
sudoedit /etc/systemd/system/myctx.service # uncomment EnvironmentFile
```

Check the path. systemd does not report a missing file.

For embeddings, [configure the provider and search mode](#embeddings-and-semantic-search) before starting the service.

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now myctx.service
```

Then [enable HTTPS](#enable-https) and [sign in](#first-sign-in).

</details>

<a name="optional-features"></a>

## 7. Optional features

<a name="embeddings-and-semantic-search"></a>

<details>
<summary>Configure semantic search, choose an encoder and enroll users</summary>

### 7.1 Embeddings and semantic search

Semantic search needs pgvector, an embedding provider and explicit enrollment. The [Compose database image](../examples/compose.postgres.yaml) includes pgvector with the extension disabled by default. Start with one provider. For a staged switch, see [managing models](operations/search.md#manage-embedding-models).

In the [configuration](../examples/config/config.toml), uncomment both `[embeddings]` and `mode = "fallback"`. This calls the encoder for queries when keyword search misses. Use `"hybrid"` to combine both kinds of results. Leave the section commented for keyword search alone.

**Choose who runs the model.** The recommended model is BGE-M3, and [several companies host it](research/embedding-hosts.md). Each receives the text of enrolled notes and queries, so read its privacy terms first. Name the host and give it a key:

```sh
# deepinfra, novita, openrouter, ovhcloud or siliconflow
MYCTX_EMBEDDING_PROVIDER=deepinfra
MYCTX_EMBEDDING_TOKEN_FILE=/etc/myctx/encoder_token
```

For [Cloudflare Workers AI](https://developers.cloudflare.com/workers-ai/platform/data-usage/), use your account ID and an account-scoped token instead:

```sh
MYCTX_CLOUDFLARE_ACCOUNT_ID=0123456789abcdef0123456789abcdef
MYCTX_WORKERS_AI_TOKEN_FILE=/etc/myctx/encoder_token
```

You can [change host](operations/search.md#change-host) later without indexing again.

**Any other model.** For an OpenAI-compatible encoder, including a local one, set the full endpoint, the served model name and its exact output width. The server must accept batches and return indexed floating-point vectors. Replace these example values with yours.

```sh
MYCTX_EMBEDDING_URL=https://encoder.example.com/v1/embeddings
MYCTX_EMBEDDING_MODEL=all-MiniLM-L6-v2
MYCTX_EMBEDDING_DIMENSIONS=384
```

Use HTTPS without credentials, query or fragment. HTTP works only on loopback. In Compose, `127.0.0.1` belongs to the app container unless it shares a network namespace with the encoder. For bearer authentication, set `MYCTX_EMBEDDING_TOKEN_FILE` to the absolute token path inside the service.

When a token is required, store it in a file owned by the service user with mode `0400` or `0600`. Keep the token value out of TOML and Compose configuration.

<a name="compose-with-semantic-search"></a>

### 7.2 Compose with semantic search

If you already have data, [back up and test the upgrade](operations/search.md#compose-with-semantic-search) before changing the live deployment. Use the startup commands in that runbook after steps 1-3.

1. In `examples/integrations/docker`, edit the generated `config.toml` as above. Set `COMPOSE_FILE=docker-compose.yml:compose.embeddings.yaml` in `.env`, [combining overlays](#compose-overlays) if needed.
2. For an OpenAI-compatible encoder, append the three provider settings above to `.env`. For a named host or Workers AI, replace the three provider entries under `services.myctx.environment` in [the overlay](../examples/integrations/docker/compose.embeddings.yaml) with its two settings in YAML form (`KEY: "value"`).
3. If using a token, put it in `secrets/encoder_token`. Uncomment both `secrets:` blocks and their contents in the overlay. For OpenAI-compatible authentication also uncomment `MYCTX_EMBEDDING_TOKEN_FILE`. File mounts can retain host permissions. Set ownership for the non-root user in the image, accounting for any UID mapping.
4. For a fresh database, run `docker compose config -q` and [start PostgreSQL and myctx](#start-postgresql-and-myctx). On an empty volume the embeddings overlay runs [`enable-vector.sql`](../examples/integrations/docker/enable-vector.sql) automatically.

Check that the query returns `vector` and the service passes its configuration checks.

```sh
docker compose exec -T postgres psql -U context -d context -c "SELECT to_regtype('public.vector');"
docker compose run --rm myctx doctor
```

<a name="systemd-embeddings"></a>

### 7.3 systemd with semantic search

Install pgvector for your PostgreSQL version. From the checkout root, enable it in the application database as the PostgreSQL administrator.

```sh
sudo -u postgres psql -d context -v ON_ERROR_STOP=1 < examples/integrations/docker/enable-vector.sql
```

On a fresh installation, continue with [database migrations](#prepare-postgresql). When [installing the service](#start-the-service), set the mode in `/etc/myctx/config.toml`, put the selected provider variables in `/etc/myctx/env` and enable `EnvironmentFile` in the unit. Make any token file readable by `myctx_mcp`.

<a name="enroll-and-verify"></a>

### 7.4 Enroll and verify

After [sign-in](#first-sign-in), choose who can use embeddings. Nobody is enrolled automatically. The encoder receives eligible queries, record titles and passages, including archived and imported content. Before enrolling, tag sensitive records `no-embed` and consider an [embedding budget](operations/quotas.md#set-limits).

New enrollments include ordinary filenames and [indexed file text](operations/search.md#index-pdf-text-and-scans). Existing notes-only enrollments keep their coverage until the operator [upgrades them](operations/search.md#manage-enrollment). Never put secret values in queries or titles. A standalone upload uses the filename as the document title.

For protected files and secret field names, use a trusted local encoder with secrets enabled. Set `MYCTX_LOCAL_EMBEDDING_URL` in place of `MYCTX_EMBEDDING_URL` in the provider configuration. In Compose, replace the variable name on both sides of the mapping in the overlay and in your environment file. The server requires a loopback address and bypasses proxies and redirects. Verify the encoder keeps inputs on the host before designating it local. A loopback address can point at a forwarding service. Ordinary endpoints receive no protected indexing inputs, even on loopback. Secret field values are never indexed.

Replace `alice` with your username. For shared content, also enroll the circle and its participating users. Skip the circle command for personal use.

```sh
docker compose run --rm admin embeddings enable --user alice
docker compose run --rm admin embeddings enable --circle family
docker compose run --rm admin embeddings
```

With systemd, run the same commands as the database owner using [the owner URL](#prepare-postgresql). This example enrolls one user.

```sh
sudo -u context env DATABASE_URL="$owner_url" /usr/local/bin/myctx embeddings enable --user alice
```

Save a fictional record such as "The bicycle is locked beside the station." Wait for the worker to index it and [check passage counts](operations/search.md#check-indexing). Try a paraphrase such as "parked bike" that has no keyword or alias match. `doctor` does not call the encoder. See [manage enrollment](operations/search.md#manage-enrollment) to withdraw access or purge stored vectors.

</details>

<a name="encrypted-s3-storage"></a>
<a name="verify-file-storage"></a>

### 7.5 Storage and other features

- Configure [PDF text and OCR](operations/search.md#index-pdf-text-and-scans).
- Set [server and per-user quotas](operations/quotas.md) for records, attachments, and embedding requests.
- Enable [storage encryption](operations/storage.md).
- Connect [IMAP and Paperless-ngx](operations.md#enable-imap-or-paperless-ngx).
