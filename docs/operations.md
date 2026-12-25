# Operating myctx

<a name="service-and-access"></a>

## 1. Service and access

<a name="check-the-service"></a>

### 1.1 Check the service

`healthcheck` probes local HTTP; `doctor` validates live config, secrets, database roles, blob stores, and OIDC.

Docker Compose (from `examples/integrations/docker/`):

```sh
docker compose exec myctx myctx healthcheck
docker compose exec myctx myctx doctor
```

Host ([systemd unit](../examples/integrations/systemd/myctx.service)):

```sh
sudo systemctl status myctx
sudo -u myctx_mcp /usr/local/bin/myctx healthcheck
sudo systemd-run --quiet --pipe --wait \
  -p User=myctx_mcp -p EnvironmentFile=-/etc/myctx/env \
  -E MYCTX_CONFIG=/etc/myctx/config.toml \
  -E MYCTX_DB_URL='postgresql:///context?host=/run/postgresql' \
  /usr/local/bin/myctx doctor
```

This `doctor` command always reads `/etc/myctx/env`. The service reads it only if `EnvironmentFile` is uncommented in its unit.

Probes skip DNS, TLS, and the proxy; also [verify an MCP connection](agent-setup.md#check-the-connection).

<a name="run-administration-commands"></a>

### 1.2 Run administration commands

Run these commands as the database owner (`context`). See `myctx db --help` for database operations. Existing scripts using the older top-level spellings still work.

With the Compose files from the checkout, run `docker compose run --rm admin users list` to list accounts. Commands that also need `config.toml` or store credentials use a one-off service container. For example, to check encrypted file headers, run

```sh
docker compose run --rm \
  -v "$PWD/secrets/owner_url:/run/secrets/owner_url:ro" \
  -e DATABASE_URL_FILE=/run/secrets/owner_url \
  myctx verify-blobs --all-stores --headers-only
```

The [standalone stack](../one-click-deploy/README.md) has no `admin` service. Reuse its setup job, in the directory that holds `.env`:

```sh
DATABASE_URL="postgresql://context:$(sed -n 's/^CONTEXT_OWNER_PASSWORD=//p' .env)@postgres:5432/context" \
  docker compose run --rm -e DATABASE_URL bootstrap users list
```

On a host with peer authentication, list accounts as follows.

```sh
sudo -u context env DATABASE_URL='postgresql:///context?host=/run/postgresql' \
  /usr/local/bin/myctx users list
```

<a name="manage-people-and-sessions"></a>

### 1.3 Manage people and sessions

Your sign-in provider owns passwords, MFA and groups ([Decision 0002](decisions/0002-external-authorization.md)).

**Add a person with `registration = "group"`.** The setup templates use this mode. You do not need a myctx command.

1. At your sign-in provider, create an account for the person and add it to a group from `allowed_groups`. The templates use `myctx`. For bundled sign-in, use `https://auth.example.com/auth/v1/admin` and set a first password there. It cannot send email until you configure mail delivery.
2. Ask the person to sign in at `https://ctx.example.com`. This creates their myctx account.
3. To share several documents with them, use a [circle](sharing.md#spaces-and-circles).

If they see "Your account is not a member of an authorized group for this server", check the group and let them sign in again.

**Add a person with `registration = "invite_only"`.** Create the account and an invitation, then send them the printed link:

```sh
myctx users add bob --display-name "Bob"
myctx users invite bob --public-base-url https://ctx.example.com
```

More: `myctx users --help`, `myctx ownership --help`, [`config.toml`](../examples/config/config.toml) (JIT provisioning).

- In **Settings > Account > Sessions**, use **Sign out** for one browser. With multiple sessions, select **Sign out all** and confirm with **Sign out all** to invalidate issued tokens too. If the option is hidden, use the account-wide command below.
- AI client: revoke at the Authorization Server; issued tokens last until expiry, unless `introspect` is on.
- Everywhere: `myctx users revoke-sessions bob`. Like **Sign out all**, this does not end the session at the identity provider: a browser still signed in there can sign in to the Console again without a password. To keep an account out, suspend it or end its provider session.
- Suspend: `myctx users disable bob` (undo: `myctx users enable bob`), plus removal from IdP `allowed_groups`.

<a name="enable-imap-or-paperless-ngx"></a>

### 1.4 Enable IMAP or Paperless-ngx

1. Set `enabled = true` under `[sources]` in `config.toml`.
2. Set `MYCTX_SOURCES_KEY_FILE` to a `0600` file holding a random 32-byte key (hex or base64), backed up separately.
3. If a mail or Paperless server has a private address, for example on your local network or Tailscale, add its host to `allowed_private_hosts` under `[sources]`, exactly as users enter it. Every user can then connect to any port on that host.
4. Restart, run `doctor`, and [verify one import](using.md#import) before automatic sync.

<a name="if-the-server-does-not-start"></a>

### 1.5 If the server does not start

Read the last error in the log.

```sh
# Docker Compose:
docker compose logs --tail 30 myctx

# Host:
sudo journalctl -u myctx -n 30 --no-pager
```

| Message | What to do |
| --- | --- |
| `unknown field` | `config.toml` has a setting that this version does not know. The [changelog](../CHANGELOG.md) lists renamed settings. |
| `migration ... is missing, failed or differs in the database` | Run `myctx db migrate` as the [database owner](#run-administration-commands). |
| `the database has migration ..., which this myctx version does not know` | Start the newer version, or use it to [undo the upgrade](#undo-an-upgrade). |
| Anything about secrets | See [secret values](operations/secrets.md#if-the-server-does-not-start). |

`docker compose exec` does not work while the container restarts. Run `docker compose run --rm myctx doctor` instead.

<a name="runbooks"></a>
<a name="index-pdf-text-and-scans"></a>
<a name="optional-semantic-search"></a>
<a name="choose-one-provider"></a>
<a name="back-up-the-instance"></a>
<a name="restore-a-backup"></a>

## 2. Feature and recovery runbooks

[Search](operations/search.md) | [Secrets](operations/secrets.md) | [Storage](operations/storage.md) | [Usage quotas](operations/quotas.md) | [Backup and restore](operations/backup-and-restore.md)

<a name="upgrade"></a>

## 3. Upgrade

Check [`CHANGELOG.md`](../CHANGELOG.md) and [releases](https://github.com/ownrun/myctx/releases) for migration notes first.

1. [Back up](operations/backup-and-restore.md#back-up-the-instance); record the current tag and checksum or image digest.
2. Stop `myctx`, not PostgreSQL. On a host, install the [verified binary](../SECURITY.md#verify-a-linux-binary). On the [standalone stack](../one-click-deploy/README.md), run `docker compose stop myctx`, set `MYCTX_IMAGE` in `.env` to the new version and go to step 3. With the Compose files from the checkout, update the checkout too, because `docker-compose.yml` can change between versions.

   ```sh
   docker compose stop myctx
   git stash # puts your edits aside
   git fetch --depth 1 origin tag vX.Y.Z
   git checkout vX.Y.Z
   ```

   `git stash show -p` lists your edits. Make them again in the new files. Then set `MYCTX_IMAGE` in `.env` to the new version.
3. For an [image-only installation initialized by bootstrap](setup.md#database-bootstrap), run the same setup job with the new image and the saved secrets. For the standalone stack, run `docker compose run --rm bootstrap`. It checks the installation and applies pending migrations. Keep the app stopped until the job succeeds, then continue at step 5. Bootstrap does not pause existing clients or reset roles. Follow any release-specific role changes first.

   For manual installations, re-apply roles as PostgreSQL superuser.

   ```sh
   # Docker Compose:
   docker compose run --rm -T myctx db roles-sql | \
     docker compose exec -T postgres psql -U postgres -d context -v ON_ERROR_STOP=1

   # Host:
   /usr/local/bin/myctx db roles-sql | sudo -u postgres psql -d context -v ON_ERROR_STOP=1
   ```

4. As [database owner](#run-administration-commands), run `myctx db status`, `myctx db migrate`, `myctx db check`.
5. Follow the steps in the [changelog](../CHANGELOG.md) that come after the migration, if there are any.
6. Start `myctx` (with Compose, `docker compose up -d --wait`). Repeat the [checks](#check-the-service). It starts only if the applied migrations are exactly the ones of its version.

<a name="undo-an-upgrade"></a>

### 3.1 Undo an upgrade

Keep writes paused and use the new version, because the old one cannot undo newer migrations.

1. Find the last migration that `myctx db status` showed as applied before the upgrade. For v0.1.9 it is `20261225000001`, and for v0.1.8 `20261224000002`.
2. As the database owner, run `myctx db revert --to VERSION --dry-run`. Without `--to`, only the newest migration is reverted.
3. Repeat it with `--yes` instead of `--dry-run`.
4. Install the old version and restore the `config.toml` that it used. Older versions do not know newer settings.

If a migration cannot be undone, [go back to the backup](operations/backup-and-restore.md#go-back-to-a-backup) from before the upgrade. This is always the case once secret values are encrypted, although `--dry-run` does not say so.

Going back from v0.1.9 to v0.1.8 loses the **Limit new agents** setting and the start and end dates that the upgrade cleared. Each document keeps at most one key, and in a personal space only its owner's key. Restore the backup if you need the exact earlier state.
