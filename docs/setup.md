# Install lifecontext

This guide takes a new instance through the first administrator sign-in. For an existing instance, use the [operations guide](operations.md). To build from source or run tests, see [Contributing](../CONTRIBUTING.md).

Choose [Docker Compose](#docker-compose) for an application and database in containers or [Linux with systemd](#linux-with-systemd) for a host installation. Both use PostgreSQL 18 with `pg_trgm` and `unaccent`. Replace `ctx.example.com` with your HTTPS hostname throughout.

## Register the OIDC client

Register lifecontext with an OpenID Connect provider that supports discovery, the authorization code flow with PKCE S256, and ID tokens signed with EdDSA, ES256, or RS256.

| Setting | Value |
| --- | --- |
| Redirect URI | `https://ctx.example.com/oauth/callback` |
| Scopes | `openid profile email` |
| Public base URL | `https://ctx.example.com` |

The examples use a public client. See the [provider templates](../examples/README.md). Copy the provider's issuer and client ID into `[auth.oidc]` in the [example configuration](../examples/config/config.toml). Set `server.public_base_url` to the public base URL above. For a confidential client, supply the secret through `LIFECONTEXT_OIDC_CLIENT_SECRET_FILE`.

Configure your HTTPS proxy to forward the site to `127.0.0.1:8090`, including the console, MCP, OAuth, and file routes. The [Caddy example](../examples/integrations/caddy/Caddyfile) shows the routes and request size limits. Keep invitation links, file links, and OAuth callback parameters out of access logs.

## Docker Compose

Run these commands from a checkout matching the image version. The [Compose file](../examples/integrations/docker/docker-compose.yml) mounts initialization SQL from the repository. Keep local config and secret files out of commits.

```sh
cd examples/integrations/docker
cp ../../config/config.toml ./config.toml
mkdir -m 700 secrets
```

1. Apply the OIDC settings above in `config.toml` and set `server.bind_addr = "0.0.0.0:8090"` inside the container. Compose publishes the port on host loopback.
2. In a private `.env` file, set distinct values for `POSTGRES_PASSWORD`, `CONTEXT_OWNER_PASSWORD`, and `LIFECONTEXT_MCP_PASSWORD`. The [initialization script](../examples/integrations/docker/init-db.sh) sets the role passwords on first database creation only.
3. Put `postgresql://lifecontext_mcp:<runtime-password>@postgres:5432/context` in `secrets/db_url`. Use the runtime password from step 2. Make the file readable by the container service user (UID 65532). Percent-encode special characters in URL passwords.
4. In your shell, set `DATABASE_URL` to `postgresql://context:<owner-password>@postgres:5432/context` using the owner password. Export it for the one-off commands below. Compose's `.env` file alone does not export shell variables.

```sh
docker compose up -d --wait postgres
docker compose run --rm -e DATABASE_URL lifecontext migrate
docker compose run --rm -e DATABASE_URL lifecontext check
docker compose run --rm -e DATABASE_URL lifecontext bootstrap --username alice --public-base-url https://ctx.example.com
unset DATABASE_URL
docker compose up -d lifecontext
```

Keep the printed invite private and continue to [first sign-in](#first-sign-in).

## Linux with systemd

Install the [verified release binary](../SECURITY.md#verify-a-linux-binary) as `/usr/local/bin/lifecontext` with mode `0755`. Install PostgreSQL 18 and its extension packages. The commands below assume local peer authentication on `/run/postgresql`. Create matching system accounts if they do not exist.

```sh
sudo useradd --system --user-group --no-create-home context
sudo useradd --system --user-group --no-create-home lifecontext_mcp
```

### Prepare PostgreSQL

Run the following once on a fresh cluster. The `postgres` administrator creates the database, extensions, and [cluster roles](../crates/lifecontext/sql/roles.sql). The `context` owner runs migrations.

```sh
sudo -u postgres createdb context
sudo -u postgres psql -d context -v ON_ERROR_STOP=1 <<'SQL'
CREATE EXTENSION pg_trgm;
CREATE EXTENSION unaccent;
SQL
lifecontext roles-sql | sudo -u postgres psql -d context -v ON_ERROR_STOP=1
sudo -u postgres psql -d context -v ON_ERROR_STOP=1 -c 'ALTER DATABASE context OWNER TO context'
```

For a [restore](operations.md#restore-a-backup), return to the restore instructions here. For a new installation, apply and check the schema.

```sh
owner_url='postgresql:///context?host=/run/postgresql'
sudo -u context env DATABASE_URL="$owner_url" /usr/local/bin/lifecontext migrate
sudo -u context env DATABASE_URL="$owner_url" /usr/local/bin/lifecontext check
```

### Start the service

From the repository root, install the configuration and [systemd unit](../examples/integrations/systemd/lifecontext.service). Edit the installed configuration with the OIDC settings above. Keep the default loopback bind address.

```sh
sudo install -D -m 0644 examples/config/config.toml /etc/lifecontext/config.toml
sudoedit /etc/lifecontext/config.toml
sudo install -m 0644 examples/integrations/systemd/lifecontext.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo -u context env DATABASE_URL="$owner_url" /usr/local/bin/lifecontext bootstrap --username alice --public-base-url https://ctx.example.com
sudo systemctl enable --now lifecontext.service
```

## First sign-in

Open the `/invite/` link printed by `bootstrap` and sign in with the intended administrator identity. See `lifecontext bootstrap --help` for the invitation lifetime. If it expires before any identity is linked, repeat the bootstrap command for the same user with `--force-invite`.

Confirm that the console opens at your HTTPS address and **Settings > People** is visible with the default configuration. Then [check the service](operations.md#check-the-service), [schedule backups](operations.md#back-up-the-instance), and [connect a client](agent-setup.md).
