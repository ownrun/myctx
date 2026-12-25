# Operating myctx

<!-- contents -->
**Contents** &nbsp; [1. Service and access](#1-service-and-access) | [2. Feature and recovery runbooks](#2-feature-and-recovery-runbooks) | [3. Upgrade](#3-upgrade)
<!-- /contents -->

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
sudo -u myctx_mcp env MYCTX_CONFIG=/etc/myctx/config.toml \
  MYCTX_DB_URL='postgresql:///context?host=/run/postgresql' /usr/local/bin/myctx doctor
```

Probes skip DNS, TLS, and the proxy; also [verify an MCP connection](agent-setup.md#check-the-connection).

<a name="run-administration-commands"></a>

### 1.2 Run administration commands

Run these commands as the database owner (`context`). See `myctx db --help` for database operations. Existing scripts using the older top-level spellings still work.

With Compose, run `docker compose run --rm admin users list` to list accounts. Commands that also need `config.toml` or store credentials use a one-off service container. For example, to check encrypted file headers, run

```sh
docker compose run --rm \
  -v "$PWD/secrets/owner_url:/run/secrets/owner_url:ro" \
  -e DATABASE_URL_FILE=/run/secrets/owner_url \
  myctx verify-blobs --all-stores --headers-only
```

On a host with peer authentication, list accounts as follows.

```sh
sudo -u context env DATABASE_URL='postgresql:///context?host=/run/postgresql' \
  /usr/local/bin/myctx users list
```

<a name="manage-people-and-sessions"></a>

### 1.3 Manage people and sessions

Your IdP owns passwords, MFA, and groups ([Decision 0002](decisions/0002-external-authorization.md)). For `registration = "invite_only"`:

```sh
myctx users add bob --display-name "Bob"
myctx users invite bob --public-base-url https://ctx.example.com
```

More: `myctx users --help`, `myctx ownership --help`, [`config.toml`](../examples/config/config.toml) (JIT provisioning).

- In **Settings > Account > Sessions**, use **Sign out** for one browser. With multiple sessions, select **Sign out all** and confirm **Sign out all browsers** to invalidate issued tokens too. If the option is hidden, use the account-wide command below.
- AI client: revoke at the Authorization Server; issued tokens last until expiry.
- Everywhere: `myctx users revoke-sessions bob`. Like **Sign out all**, this does not end the session at the identity provider: a browser still signed in there can sign in to the Console again without a password. To keep an account out, suspend it or end its provider session.
- Suspend: `myctx users disable bob` (undo: `myctx users enable bob`), plus removal from IdP `allowed_groups`.

<a name="enable-imap-or-paperless-ngx"></a>

### 1.4 Enable IMAP or Paperless-ngx

1. Set `enabled = true` under `[sources]` in `config.toml`.
2. Set `MYCTX_SOURCES_KEY_FILE` to a `0600` file holding a random 32-byte key (hex or base64), backed up separately.
3. Restart, run `doctor`, and [verify one import](using.md#import) before automatic sync.

<a name="runbooks"></a>
<a name="index-pdf-text-and-scans"></a>
<a name="optional-semantic-search"></a>
<a name="choose-one-provider"></a>
<a name="back-up-the-instance"></a>
<a name="restore-a-backup"></a>

## 2. Feature and recovery runbooks

[Search](operations/search.md) | [Storage](operations/storage.md) | [Usage quotas](operations/quotas.md) | [Backup and restore](operations/backup-and-restore.md)

<a name="upgrade"></a>

## 3. Upgrade

Check [`CHANGELOG.md`](../CHANGELOG.md) and [releases](https://github.com/ownrun/myctx/releases) for migration notes first.

1. [Back up](operations/backup-and-restore.md#back-up-the-instance); record the current tag and checksum or image digest.
2. Stop `myctx` (not PostgreSQL); install the [verified binary](../SECURITY.md#verify-a-linux-binary) or update `MYCTX_IMAGE` in `.env`.
3. For an [image-only installation initialized by bootstrap](setup.md#database-bootstrap), run the same setup job with the new image and the saved secrets. It checks the installation and applies pending migrations. Keep the app stopped until the job succeeds, then continue at step 5. Bootstrap does not pause existing clients or reset roles. Follow any release-specific role changes first.

   For manual installations, re-apply roles as PostgreSQL superuser.

   ```sh
   # Docker Compose:
   docker compose run --rm -T myctx db roles-sql | \
     docker compose exec -T postgres psql -U postgres -d context -v ON_ERROR_STOP=1

   # Host:
   /usr/local/bin/myctx db roles-sql | sudo -u postgres psql -d context -v ON_ERROR_STOP=1
   ```

4. As [database owner](#run-administration-commands), run `myctx db status`, `myctx db migrate`, `myctx db check`.
5. Start `myctx`; repeat the [checks](#check-the-service).

<a name="undo-an-upgrade"></a>

### 3.1 Undo an upgrade

Keep writes paused and use the new version, because the old one cannot undo newer migrations.

1. Find the last migration that `myctx db status` showed as applied before the upgrade. For v0.1.8 it is `20261224000002`.
2. As the database owner, run `myctx db revert --to VERSION --dry-run`. Without `--to`, only the newest migration is reverted.
3. Repeat it with `--yes` instead of `--dry-run`, then install the old version.

If a migration is irreversible, restore the backup with its matching release.

Going back from v0.1.9 to v0.1.8 loses the **Limit new agents** setting and the start and end dates that the upgrade cleared. Each document keeps at most one key, and in a personal space only its owner's key. Restore the backup if you need the exact earlier state.
