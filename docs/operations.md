# Operating lifecontext

[Component map](README.md) | [Installation](setup.md) | [User guide](using.md)

<!-- contents -->
**Contents**

- [1. Service and access](#1-service-and-access)
  - [1.1 Check the service](#11-check-the-service)
  - [1.2 Run administration commands](#12-run-administration-commands)
  - [1.3 Manage people and sessions](#13-manage-people-and-sessions)
  - [1.4 Enable IMAP or Paperless-ngx](#14-enable-imap-or-paperless-ngx)
- [2. Feature and recovery runbooks](#2-feature-and-recovery-runbooks)
- [3. Upgrade](#3-upgrade)
<!-- /contents -->

<a name="service-and-access"></a>

## 1. Service and access

<a name="check-the-service"></a>

### 1.1 Check the service

`healthcheck` probes local HTTP; `doctor` validates live config, secrets, database roles, blob stores, and OIDC.

Docker Compose (from `examples/integrations/docker/`):

```sh
docker compose exec lifecontext lifecontext healthcheck
docker compose exec lifecontext lifecontext doctor
```

Host ([systemd unit](../examples/integrations/systemd/lifecontext.service)):

```sh
sudo systemctl status lifecontext
sudo -u lifecontext_mcp /usr/local/bin/lifecontext healthcheck
sudo -u lifecontext_mcp env LIFECONTEXT_CONFIG=/etc/lifecontext/config.toml \
  LIFECONTEXT_DB_URL='postgresql:///context?host=/run/postgresql' /usr/local/bin/lifecontext doctor
```

Probes skip DNS, TLS, and the proxy; also [verify an MCP connection](agent-setup.md#check-the-connection).

<a name="run-administration-commands"></a>

### 1.2 Run administration commands

Runs as database owner (`context`); see `lifecontext --help`.

Docker Compose: `docker compose run --rm admin <command>`, or for commands needing `config.toml` or store secrets:

```sh
docker compose run --rm \
  -v "$PWD/secrets/owner_url:/run/secrets/owner_url:ro" \
  -e DATABASE_URL_FILE=/run/secrets/owner_url \
  lifecontext <command>
```

Host:

```sh
sudo -u context env DATABASE_URL='postgresql:///context?host=/run/postgresql' \
  /usr/local/bin/lifecontext users list
```

<a name="manage-people-and-sessions"></a>

### 1.3 Manage people and sessions

Your IdP owns passwords, MFA, and groups ([Decision 0002](decisions/0002-external-authorization.md)). For `registration = "invite_only"`:

```sh
lifecontext users add bob --display-name "Bob"
lifecontext users invite bob --public-base-url https://ctx.example.com
```

More: `lifecontext users --help`, `lifecontext ownership --help`, [`config.toml`](../examples/config/config.toml) (JIT provisioning).

- In **Settings > Account > Sessions**, use **Sign out** for one browser. With multiple sessions, select **Sign out all** and confirm **Sign out all browsers** to invalidate issued tokens too. If the option is hidden, use the account-wide command below.
- AI client: revoke at the Authorization Server; issued tokens last until expiry.
- Everywhere: `lifecontext users revoke-sessions bob`.
- Suspend: `lifecontext users disable bob` (undo: `lifecontext users enable bob`), plus removal from IdP `allowed_groups`.

<a name="enable-imap-or-paperless-ngx"></a>

### 1.4 Enable IMAP or Paperless-ngx

1. Set `enabled = true` under `[sources]` in `config.toml`.
2. Set `LIFECONTEXT_SOURCES_KEY_FILE` to a `0600` file holding a random 32-byte key (hex or base64), backed up separately.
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

Check [`CHANGELOG.md`](../CHANGELOG.md) and [releases](https://github.com/ykhrustalev/lifecontext/releases) for migration notes first.

1. [Back up](operations/backup-and-restore.md#back-up-the-instance); record the current tag and checksum or image digest.
2. Stop `lifecontext` (not PostgreSQL); install the [verified binary](../SECURITY.md#verify-a-linux-binary) or update `LIFECONTEXT_IMAGE` in `.env`.
3. Re-apply roles as PostgreSQL superuser:

   ```sh
   # Docker Compose:
   docker compose run --rm -T lifecontext roles-sql | \
     docker compose exec -T postgres psql -U postgres -d context -v ON_ERROR_STOP=1

   # Host:
   /usr/local/bin/lifecontext roles-sql | sudo -u postgres psql -d context -v ON_ERROR_STOP=1
   ```

4. As [database owner](#run-administration-commands), run `lifecontext status`, `lifecontext migrate`, `lifecontext check`.
5. Start `lifecontext`; repeat the [checks](#check-the-service).

On failure, keep writes paused and run `lifecontext revert --dry-run`; if irreversible, restore the backup with its matching release.
