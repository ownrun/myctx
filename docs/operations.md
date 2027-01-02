# Operating myctx

<a name="service-and-access"></a>

## 1. Service and access

<a name="check-the-service"></a>

### 1.1 Check the service

`healthcheck` probes local HTTP; `doctor` validates live config, keys, database roles, blob stores, and OIDC.

Docker Compose (from `self-hosting/docker/`):

```sh
docker compose exec myctx myctx healthcheck
docker compose exec myctx myctx doctor
```

Host ([systemd unit](../self-hosting/systemd/myctx.service)):

```sh
sudo systemctl status myctx myctx-worker
sudo -u myctx_runtime /usr/local/bin/myctx healthcheck
sudo systemd-run --quiet --pipe --wait \
  -p User=myctx_runtime \
  -E MYCTX_CONFIG=/etc/myctx/config.toml \
  /usr/local/bin/myctx doctor
```

The [background jobs](#background-jobs) open no port, so `healthcheck` says nothing about them.

This `doctor` command always reads `/etc/myctx/env`. The service reads it only if `EnvironmentFile` is uncommented in its unit.

Probes skip DNS, TLS, and the proxy; also [verify an MCP connection](connect-assistant.md#check-the-connection).

<a name="run-administration-commands"></a>

### 1.2 Run administration commands

Run these commands as the database owner (`myctx_owner`). See `myctx db --help` for database operations. Existing scripts using the older top-level spellings still work.

With Compose, run `docker compose run --rm admin users list` to list accounts. The [standalone stack](../self-hosting/installer/README.md) has no `admin`. Use `bootstrap` instead, also in the other guides. Commands that also need `config.toml` or store credentials use a one-off service container. For example, to check encrypted file headers, run

```sh
docker compose run --rm \
  -v "$PWD/secrets/owner_url:/etc/myctx/owner_url:ro" \
  -e MYCTX_DATABASE_URL_FILE=/etc/myctx/owner_url \
  myctx verify-blobs --all-stores --headers-only
```

On a host with peer authentication, list accounts as follows.

```sh
sudo -u myctx_owner env MYCTX_DATABASE_URL='postgresql:///context?host=/run/postgresql' \
  /usr/local/bin/myctx users list
```

<a name="store-commands-on-a-host"></a>

**Commands for file stores on a host** also need `config.toml`, the private keys and the files. Only `myctx_runtime` may read these.

- **With the database:** `verify-blobs`, `migrate-blobs`, `keys drain-uploads` and `keys rotate-gen --from`. They run as `myctx_owner`, with permission to read the stores:

  ```sh
  sudo systemd-run --quiet --pipe --wait --collect \
    -p User=myctx_owner \
    -p AmbientCapabilities=CAP_DAC_OVERRIDE -p CapabilityBoundingSet=CAP_DAC_OVERRIDE \
    -E MYCTX_CONFIG=/etc/myctx/config.toml \
    -E MYCTX_DATABASE_URL='postgresql:///context?host=/run/postgresql' \
    /usr/local/bin/myctx verify-blobs --all-stores
  ```

  With this right, a command can open every file on the machine, so use it only for these.
- **Without the database:** `local-qualify` and the other `keys` commands, such as `init`, `rewrap` and `rotate-gen --init-only`. Run them as the server: take the same command with `User=myctx_runtime`, and without `AmbientCapabilities`, `CapabilityBoundingSet` and `MYCTX_DATABASE_URL`. `myctx_runtime` must be able to read each key file that you name.

**Then give new files in a local store back to the server.** They belong to the user who ran the command, and the server cannot open those of somebody else. So after `migrate-blobs` and `keys rotate-gen --from`, and after each command that you ran as root or `myctx_owner` instead of `myctx_runtime`, run this, with your own directory if you have another one:

```sh
sudo chown -R myctx_runtime:myctx_runtime /var/lib/myctx
```

<a name="background-jobs"></a>

### 1.3 Background jobs

The worker runs background jobs, including the daily clean-up.

**The worker.** `myctx worker` does the work that no request waits for:

| Work | How it starts |
| --- | --- |
| Make vectors for [semantic search](operations/search.md#optional-semantic-search) | From a queue in PostgreSQL. A save that changes a title or text puts a job there, if somebody is [enrolled](operations/search.md#manage-enrollment) |
| Read the text out of [text files](operations/search.md#index-pdf-text-and-scans) | From a queue in PostgreSQL. A new or replaced text file puts a job there |
| Sync connected accounts | By their schedule |
| Delete expired sessions, links, drafts and unfinished uploads | On a timer |

Search by words is not on this list, because [the save itself](architecture.md#save-and-worker) prepares it. The worker needs the same configuration, secrets and file stores as the server. `myctx serve` does none of this.

- **Compose and systemd:** the worker is its own service, `worker` or `myctx-worker.service`.
- **One process for server and worker:** run `myctx serve --with-worker`. It runs the same jobs with the same settings. The image does this unless you give it another command, so the one-click installations have no `worker` service.

Without a worker, people can still sign in, save, open files and use keyword search. New documents are found by every word, but do not reach semantic search. New files are not searchable by content, and connected accounts sync only on request.

An idle worker looks for new work in PostgreSQL every two seconds. To change that, set `poll_interval` in `[worker]` of [`config.toml`](../self-hosting/config.toml), from `1s` to `30s`. With a longer time, new work waits longer.

You can run several workers. They share the work through PostgreSQL. Together, all servers and workers must stay within the connection limit of the `myctx_runtime` role. Each can open `db_max_connections` plus `db_file_pool_connections`. With the defaults, one server and one worker fit. For more, lower these settings or [raise the limit](decisions/0010-database-setup.md#4-consequences).

<a name="daily-clean-up"></a>

**The daily clean-up.** The worker empties overdue [trash](using.md#delete-and-restore) and deletes unused files under `myctx_runtime`. PostgreSQL selects one worker at a time. The first run is due immediately, then 24 hours after success or one hour after failure. A full manual run with default settings counts too. A partial run or preview leaves the schedule alone.

For a longer rollback window set `clean_up = false` under `[worker]` on every worker and avoid manual collection. Upload expiry still runs hourly. A server started without a worker never schedules collection.

On shutdown the worker stops taking more uploads for clean-up. Give it time to finish the current upload step. The service manager can kill it before the store answers. If that leaves a deletion unconfirmed, clean-up and backups wait for [reconciliation](decisions/0026-clean-up-in-the-worker.md#52-a-deletion-can-outlive-its-ticket).

Without clean-up, nobody can open what was deleted, but it stays on your disk and counts against the quotas. The **Trash** page then tells people that their deleted records wait for the operator. Set the number of days with `trash_days` in [`config.toml`](../self-hosting/config.toml). A change is for what people delete from then on.

```sh
myctx gc --dry-run     # Say what would go
# Trash only, on a host with peer authentication
sudo -u myctx_runtime env MYCTX_DATABASE_URL='postgresql:///context?host=/run/postgresql' \
  /usr/local/bin/myctx gc --only trash
```

Run `myctx gc` and `myctx gc-blobs` as the runtime account. If a store refuses to delete a file, the command prints the file counts and exits with an error. File collection uses `server.db_url` by default. Trash alone requires an explicit runtime URL and reads no settings. PostgreSQL excludes overlapping [backups](operations/backup-and-restore.md#back-up-the-instance). Deleted data can remain in backups and WAL archives.

**Reading the status.** Check `active` in `myctx db maintenance status` before relying on `expires`. During a long purge or scan the displayed expiry can pass while the worker still holds the lock. If the status says `"active": true`, wait and check again. For a [manual backup](operations/backup-and-restore.md#manual-or-third-party-offline-backup), request a pause and wait for it to complete.

**If maintenance stops**, run `myctx db maintenance status` as the owner. For an unconfirmed deletion, request `myctx db maintenance pause`, stop the old process and prevent restart. Check the live references and both local paths, or obtain a definitive S3 result. Follow [the recovery rules](decisions/0026-clean-up-in-the-worker.md#52-a-deletion-can-outlive-its-ticket). Resolve each target separately.

```sh
myctx db maintenance reconcile --request-id "$id" --target "$key" --evidence "$proof" --provider-result refused
myctx db maintenance status
myctx db maintenance resume
```

Omit `--provider-result` for local files. S3 accepts `finished`, `cancelled` or `refused` with evidence. Seeing a key once is insufficient. If the outcome is unknown, keep the block and restore a verified backup into separate stores.

<a name="manage-people-and-sessions"></a>

### 1.4 Manage people and sessions

Your IdP owns passwords, MFA, and groups ([Decision 0002](decisions/0002-external-authorization.md)). For `registration = "invite_only"`:

```sh
myctx users add bob --display-name "Bob"
myctx users invite bob --public-base-url https://ctx.example.com
```

More: `myctx users --help`, `myctx ownership --help`, [`config.toml`](../self-hosting/config.toml) (JIT provisioning).

- In **Settings > Account > Sessions**, use **Sign out** for one browser. With multiple sessions, select **Sign out all** and confirm **Sign out all browsers** to invalidate issued tokens too. If the option is hidden, use the account-wide command below.
- AI client: revoke at the Authorization Server; issued tokens last until expiry.
- Everywhere: `myctx users revoke-sessions bob`. Like **Sign out all**, this does not end the session at the identity provider: a browser still signed in there can sign in to the Console again without a password. To keep an account out, suspend it or end its provider session.
- Suspend: `myctx users disable bob` (undo: `myctx users enable bob`), plus removal from IdP `allowed_groups`.

<a name="enable-imap-or-paperless-ngx"></a>

### 1.4 Enable IMAP or Paperless-ngx

Mailboxes, Paperless servers and [password managers](using.md#password-manager) are connected accounts. They are on as soon as the database has a key. To turn them off, set `enabled = false` under `[connectors]` in `config.toml`.

1. [Set the database key](operations/secrets.md#turn-on-encryption) unless your server already has one. For encrypted settings see [how to supply the main key](operations/secrets.md#encrypted-settings).
2. If one of these servers has a private address, for example on your local network or Tailscale, add its host to `allowed_private_hosts` under `[connectors]`, as users enter it. An IPv6 address matches in every spelling, but an IP address does not allow a name that leads to it. Every user can then connect to any port on that host. Paperless and password managers need `https`, except on these hosts.
3. Restart, run `doctor`, and [verify one import](using.md#import) before automatic sync.

When a mail server refuses a login during sync, the worker skips that mailbox until its owner [changes the login](using.md#import). Other mailboxes keep their schedules. Temporary failures still delay the next try, up to six hours. The command `myctx sync-connected-accounts` is a manual request and can try a refused login again. Before reverting the migration that remembers refused logins, have the owners correct them. The revert stops if an older worker would retry a refused login.

<a name="if-the-server-does-not-start"></a>

### 1.5 If the server does not start

Read the last error in the log.

```sh
# Docker Compose:
docker compose logs --tail 30 myctx worker

# Host:
sudo journalctl -u myctx -u myctx-worker -n 30 --no-pager
```

| Message | What to do |
| --- | --- |
| `unknown field` | `config.toml` has a setting that this version does not know. The [changelog](../CHANGELOG.md) lists renamed settings. |
| `failed to read config file ...: Permission denied` | The user of myctx may not read the file. [Give it to the group of myctx](server-installation.md#protect-config). |
| `... has a secret, but everybody on this machine can use the file` | [Close `config.toml`](server-installation.md#protect-config) for everybody except you and the group of myctx. |
| `migration ... is missing, failed or differs in the database` | Run `myctx db migrate` as the [database owner](#run-administration-commands). |
| `the access rules in the database are not the ones of this myctx version` | Run `myctx db migrate` of the version that you want to start. |
| `the database has migration ..., which this myctx version does not know` | Start the newer version, or use it to [undo the upgrade](#undo-an-upgrade). |
| `the database is from a version before v0.2.0` | [Upgrade it to v0.2.0 first](operations/secrets.md#secret-fields). |
| `waiting_for_key` | [Send the main key](operations/key-from-another-machine.md#transport) to the private listener. |
| The database key is missing or has a different ID | [Restore the matching key](operations/secrets.md#main-key-is-missing). |
| `its mode is ..., so others can use it` | Make the user that runs myctx the owner of the named file, and set mode `0600`. |
| The database still has a sealed key | [Move the existing key](operations/secrets.md#move-database-key) during migration. |

`docker compose exec` does not work while the container restarts. Run `docker compose run --rm myctx doctor` instead.

<a name="runbooks"></a>
<a name="index-pdf-text-and-scans"></a>
<a name="optional-semantic-search"></a>
<a name="choose-one-provider"></a>
<a name="back-up-the-instance"></a>
<a name="restore-a-backup"></a>

## 2. Feature and recovery runbooks

[Search](operations/search.md) | [Keys for sensitive records](operations/secrets.md) | [Storage](operations/storage.md) | [Usage quotas](operations/quotas.md) | [Backup and restore](operations/backup-and-restore.md)

<a name="upgrade"></a>

## 3. Upgrade

Check [`CHANGELOG.md`](../CHANGELOG.md) and [releases](https://github.com/ownrun/myctx/releases) for migration notes first.

**From a version before v0.2.0, [upgrade to v0.2.0 first](operations/secrets.md#secret-fields),** then to this one.

**Upgrading from the old role names.** Use the existing version to back up. Stop and remove the old `gc` job or timer before updating Compose or starting workers. [Rename all three roles](decisions/0026-clean-up-in-the-worker.md#62-rename-the-roles) while clients are stopped. Pair the new backup job before restarting workers.

1. [Back up](operations/backup-and-restore.md#back-up-the-instance) and record the current tag and checksum or image digest.
2. Stop `myctx` with its worker, not PostgreSQL. On a host, run `sudo systemctl stop myctx myctx-worker` and install the [verified binary](../SECURITY.md#verify-a-linux-binary). With Compose, update the checkout too, because `docker-compose.yml` can change between versions.

   ```sh
   docker compose stop myctx worker
   git stash # puts your edits aside
   git fetch --depth 1 origin tag vX.Y.Z
   git checkout vX.Y.Z
   ```

   `git stash show -p` lists your edits. Make them again in the new files. Then set `MYCTX_IMAGE` in `.env` to the new version.

   If the old database has a sealed key, [prepare the key move](operations/secrets.md#move-database-key) before running `db bootstrap` or `db migrate`. Give that command the key options for your installation. [Update encrypted stores](operations/storage.md#protect-store-credentials) before starting the services.

3. For an [image-only installation initialized by bootstrap](server-installation.md#database-bootstrap), run the same setup job with the new image and the saved secrets. It checks the installation and applies pending migrations. Get the new Compose file first, because it can have new services. Keep the app stopped until the job succeeds, then continue at step 5. Bootstrap does not pause existing clients or reset roles. Follow any release-specific role changes first.

   For manual installations, re-apply roles as PostgreSQL superuser, or as the [administrator that ran the setup](server-installation.md#prepare-postgresql).

   ```sh
   # Docker Compose:
   docker compose run --rm -T myctx db setup-sql | \
     docker compose exec -T postgres psql -U postgres -d context -v ON_ERROR_STOP=1

   # Host:
   /usr/local/bin/myctx db setup-sql | sudo -u postgres psql -d context -v ON_ERROR_STOP=1
   ```

4. As [database owner](#run-administration-commands), run `myctx db status`, `myctx db migrate`, `myctx db check`.
5. Follow the steps in the [changelog](../CHANGELOG.md) that come after the migration, if there are any.
6. Start `myctx`, its [worker](#background-jobs) and repeat the [checks](#check-the-service). It starts only if the migrations and access rules in the database are exactly the ones of its version.

<a name="undo-an-upgrade"></a>

### 3.1 Undo an upgrade

Going back to v0.1.9 or earlier only works from [the backup](operations/backup-and-restore.md#go-back-to-a-backup). Going back from a newer version to v0.1.10 works without it only right after the upgrade: once somebody has saved something, or if the upgrade turned secret fields into documents, `myctx db revert` refuses and changes nothing. Keep the server, workers and scheduled jobs stopped until the last step.

**Before undoing the maintenance migration**, run `myctx db maintenance status` as the [owner](#run-administration-commands). Wait for `active` to be false. After stopping a job allow two minutes from its last renewal. Check the [status](#daily-clean-up) again. If `request_id` is set, follow [the recovery procedure](#daily-clean-up). If paused, run `myctx db maintenance resume` only after the job has ended and the request is settled.

A single recorded reconciliation prevents undoing this migration. Keep the evidence and [restore the pre-upgrade backup](operations/backup-and-restore.md#go-back-to-a-backup). A dry run lists migrations without running their checks.

1. Find the last migration that `myctx db status` showed as applied before the upgrade. If the upgrade added none, continue at step 4.
2. As the database owner, run `myctx db revert --to VERSION --dry-run` with the new version, because the old one cannot undo newer migrations. Without `--to`, only the newest migration is reverted.

   If the list includes the [database key migration](operations/secrets.md#move-database-key) and the database has a key, check the proof status with `myctx db key show`. After proving a copy, registering a new key, replacing the key or removing the sealed copy, you must [restore the pre-upgrade backup](operations/backup-and-restore.md#go-back-to-a-backup) with its original keys instead.

3. Repeat it with `--yes` instead of `--dry-run`.
4. If the old version uses `context`, `myctx_mcp` and `myctx_user`, [reverse the role rename](decisions/0026-clean-up-in-the-worker.md#63-roll-back-the-rename) now, while the new SQL scripts are available. Coordinate all databases on the cluster. Restore the old authentication rules and credentials.
5. Install the old version and restore its `config.toml`, Compose file or systemd units and other settings.
6. Run `myctx db migrate` and `myctx db check` as the old version's owner. Run `myctx doctor` as its runtime login before restarting.

If a migration cannot be undone, go back to the backup from before the upgrade.
