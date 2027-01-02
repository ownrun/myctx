# Backup and restore

[Operations hub](../operations.md) | [Storage operations](storage.md) | [Where data lives](../architecture.md#where-data-lives)

Dump PostgreSQL first, then copy files. Uploads can continue because myctx stores each file before committing its database reference.

<a name="back-up-the-instance"></a>

## 1. Back up

Save the settings that go with each backup. **Keep private keys apart from the data they open.** With plain settings, save a separate copy of the database key and each store key. With encrypted settings, save the matching main key separately from the config. A dump and the old restore key alone cannot recover a database after the sealed copy is removed. Keep previous keys and settings for previous backups.

`backup-manifest` reads the paths in the settings without the main key. Check its exclusions and keep the main key and all spare copies outside backup paths. If an inline configuration contains literal private keys, keep it with the separate recovery material. Never dump it into the data backup. Leave the transport key out of backups.

### Scheduled backup with restic

Use [backup.sh](../../self-hosting/restic/backup.sh) with `pg_dump`, `restic`, `jq` and `flock`. The job must read the configuration and each listed path and connect as `myctx_owner`. Give it a private, writable staging directory. Pairing opens `server.db_url` too. Use a configuration file and unset `MYCTX_CONFIG_TOML` for this job.

Keep the owner URL, pairing file and repository password outside all backup paths. Use the same lock for config edits and key changes. The database coordinates clean-up, moves and upload expiry across machines.

**On the [standard Linux host](../server-installation.md#prepare-postgresql)**, peer authentication selects the system account. The owner cannot read the configuration or the stores and the runtime account must not get the owner connection. Use [a paused backup](#manual-or-third-party-offline-backup) with separate database and file steps. You can use restic to store those copies.

Set the following in the backup job. Use an explicit owner connection with host, database and login, for example `postgresql://myctx_owner:PASSWORD@db.example.org/context?sslmode=verify-full`. The job passes any password to the dump process through its environment.

Unset `PGHOSTADDR` and `PGPORT` for the job. Put a nonstandard port in the URL. Pairing and capture reject an inherited host address or a nonstandard default port that could redirect only one connection. With `sslmode=verify-full`, the dump uses system roots unless the URL names a CA file with `sslrootcert`.

```sh
export MYCTX_CONFIG=/etc/myctx/config.toml
export MYCTX_DATABASE_URL_FILE=/etc/myctx-backup/owner_url
export MYCTX_BACKUP_PAIR=/etc/myctx-backup/expected.json
export RESTIC_REPOSITORY=/mnt/backup/myctx
export RESTIC_PASSWORD_FILE=/etc/myctx-backup/restic_password
export BACKUP_STAGING_DIR=/var/backups/myctx
```

For one S3 store set `S3_BACKUP_REMOTE` to the rclone remote and matching bucket and prefix. Check its endpoint when pairing. For a separate mirror or multiple stores set `S3_BACKUP_HOOK` to an executable. It receives the pairing file and the completed dump path after each dump. Compare every entry in `s3` with the mirror destinations. Exit successfully only after all listed stores and their generation keys are safely copied through that dump. Failure leaves the backup ineligible.

1. During setup, run `myctx db maintenance pair`. If the address is encrypted, give this command `--key-file` to open the settings. This checks the owner connection against `server.db_url`. Inspect the new file. Repeat with a new pairing file after any change to the endpoint, repository, stores or restore destination. Keep each endpoint stable. A clone can have the same database name.
2. Schedule `self-hosting/restic/backup.sh` with the same job settings. The helper reads the manifest without unlocking `server.db_url`, checks the pairing and holds a renewable database claim. It passes the dump password only to `pg_dump`. File capture returns the exact pending snapshot ID. Only successful release permits the script to mark it complete.
3. If a job is blocked, inspect [the status](../operations.md#daily-clean-up). If another transaction was using the claim, retry once it finishes. Check that the next backup succeeds. For a lost deletion reply follow [the reconciliation procedure](../operations.md#daily-clean-up). Never relabel a pending snapshot by hand.

### Use a different capture script

Use the same pairing, permissions and job settings as above, including `RESTIC_REPOSITORY` and `BACKUP_STAGING_DIR`. This interface needs a pending snapshot with a stable ID. If your program cannot do this, use [a paused backup](#manual-or-third-party-offline-backup).

1. Keep the lock on settings and keys from before the command through completion. For example, a wrapper around restic can use this Bash script with the same lock as `backup.sh`. Run only a script you trust.

   ```bash
   set -euo pipefail
   umask 077
   exec 9>"${BACKUP_LOCK_FILE:-${MAINT_LOCK_FILE:-$BACKUP_STAGING_DIR/.backup-maintenance.lock}}"
   flock -n 9
   id=$(myctx db maintenance backup --script /etc/myctx-backup/capture.sh)
   unset MYCTX_DATABASE_URL MYCTX_DATABASE_URL_FILE
   [[ $id =~ ^([0-9a-f]{8}|[0-9a-f]{64})$ ]]
   restic tag --set myctx,automated,myctx-complete "$id"
   ```

2. myctx takes the claim, runs `pg_dump` and calls `bash /etc/myctx-backup/capture.sh --capture`. The script must save `$BACKUP_STAGING_DIR/context.dump`, the paths from `myctx backup-manifest` with its exclusions, and every paired S3 store and its generation keys. Follow the [capture step of backup.sh](../../self-hosting/restic/backup.sh). A custom script must handle its own S3 copies.
3. Leave the snapshot pending. Write diagnostics to standard error. Only on success print the one snapshot ID (8 or 64 hexadecimal characters) to standard output and exit zero. myctx checks the pairing again and only returns the ID after it releases the claim. Only then can the wrapper mark that snapshot complete. On any failure, leave it out of restores and retention. Never select by time.

<a name="manual-or-third-party-offline-backup"></a>

### Manual or third-party backup with maintenance paused

Stop old jobs and any other process that changes stores outside myctx. Keep settings and keys unchanged. Current workers and ordinary uploads can continue. A completed pause blocks clean-up, store moves, upload expiry and draining across workers. It still allows backups and verification.

As the [database owner](../operations.md#run-administration-commands), check the current state. If someone already paused maintenance, coordinate with them first. Use the commands for your installation. On the standalone stack replace `admin` with `bootstrap`.

```sh
# Docker Compose
docker compose run --rm admin db maintenance status
docker compose run --rm admin db maintenance pause
docker compose run --rm admin db maintenance status
```

```sh
# Host with peer authentication
owner_url='postgresql:///context?host=/run/postgresql'
sudo -u myctx_owner env MYCTX_DATABASE_URL="$owner_url" /usr/local/bin/myctx db maintenance status
sudo -u myctx_owner env MYCTX_DATABASE_URL="$owner_url" /usr/local/bin/myctx db maintenance pause
sudo -u myctx_owner env MYCTX_DATABASE_URL="$owner_url" /usr/local/bin/myctx db maintenance status
```

Wait for `"pause": "complete"`, `"active": false` and `"request_id": null`. If blocked, follow [the recovery procedure](../operations.md#daily-clean-up). A requested pause alone is insufficient.

A backup holds ordinary notes in [readable form](secrets.md#what-is-encrypted), so encrypt it.

1. Create a private backup directory outside the checkout. Use the command for your deployment and wait for it to finish successfully before copying files. Keep `--no-unlogged-table-data` so pending password-manager sign-ins stay out of logical backups; `UNLOGGED` tables are restored empty.

   ```sh
   # From your Compose deployment directory
   backup=$(mktemp -d "$HOME/myctx-backup.XXXXXXXX") &&
     docker compose exec -T postgres pg_dump -U postgres -Fc --no-unlogged-table-data context > "$backup/context.dump"
   ```

   ```sh
   # Host PostgreSQL with peer authentication
   backup=$(mktemp -d "$HOME/myctx-backup.XXXXXXXX") &&
     sudo -u postgres pg_dump -Fc --no-unlogged-table-data -d context > "$backup/context.dump"
   ```

2. Back up `$backup/context.dump` and the paths from `myctx backup-manifest`. Honor its exclusions. For file-based Compose, run `docker compose run --rm --no-deps -T myctx backup-manifest` and copy the listed paths from the container mounts.

   For the [standalone stack](../../self-hosting/installer/README.md) using file paths for keys, save the resolved configuration in the private backup directory first. It has secrets in it. The manifest requires a real file. Keep the full Compose output private because it contains credentials.

   ```sh
   docker compose config --format json | python3 -c '
   import json, sys
   print(json.load(sys.stdin)["services"]["myctx"]["environment"]["MYCTX_CONFIG_TOML"])
   ' > "$backup/config.toml" &&
     sudo chgrp 65532 "$backup/config.toml" && chmod 640 "$backup/config.toml" &&
     docker compose run --rm --no-deps -T -v "$backup/config.toml:/config.toml:ro" \
       myctx backup-manifest --config /config.toml
   ```

   Copy the volume with the stores only if it contains no private keys. If it includes `transport.key` or other key files, back up only the listed store paths with their exclusions instead. For bundled sign-in, stop Rauthy while you copy its accounts.

   ```sh
   docker compose cp -a myctx:/var/lib/myctx/. - > "$backup/state.tar"
   # Bundled sign-in only:
   docker compose stop rauthy
   docker compose cp -a rauthy:/app/data/. - > "$backup/login_data.tar"
   docker compose start rauthy
   ```

   Save the deployment directory separately. Its `.env` holds passwords and the `RAUTHY_KEY` needed to recover bundled sign-in. Keep the private key volume (`keys`, or `myctx_keys` in `docker-compose.yml`) out of the data backup.

   On a Linux host with a symlinked config, back up the resolved file. Run this as the service user with your actual path.

   ```sh
   myctx backup-manifest --config "$(readlink -f /etc/myctx/config.toml)"
   ```

3. Mirror S3 prefixes append-only (never deletions) with dated `keys/` snapshots, or use a versioned repository.
4. Store separately: the [matching keys](secrets.md#keys), the [two old keys](secrets.md#back-up-the-key) while you keep a backup from before v0.2.0, and each encrypted store's highest issued generation ID.

   Also save the files there that hold passwords or tell myctx which keys to use:

   - Compose: `.env`, `secrets/`, your edited `docker-compose.yml` and overlays.
   - Host: service units, credential sources and any private environment files.

5. After all copies finish, check the status again. Resume only a pause you requested. If a copy failed, keep it out of restores. Wait for the copy job to stop before resuming.

   ```sh
   # Docker Compose (bootstrap in place of admin on the standalone stack)
   docker compose run --rm admin db maintenance resume
   # Or on the host
   sudo -u myctx_owner env MYCTX_DATABASE_URL="$owner_url" /usr/local/bin/myctx db maintenance resume
   ```

<a name="restore-a-backup"></a>

## 2. Restore

A database dump does not contain the roles, and it loads only into an empty database. The steps below prepare both. For other [image-only installations](../server-installation.md#database-bootstrap), do what the [standalone stack](#restore-standalone-stack) does with the bootstrap job.

Drill restores on an isolated same-release host with the matching settings and offline key copies. Put `context.dump` in the working directory and keep myctx stopped until the offline checks pass.

**With the restic script**, use a separate repository per installation. Restore into a new private directory. The script marks a snapshot `myctx-complete` only after restic succeeds and the claim is released. A newer `myctx-pending` snapshot can be incomplete. Automatic retention covers only completed snapshots. Inspect pending ones separately.

```sh
restic restore latest --tag myctx-complete --target ./restored
```

Use the dump and stores from that same snapshot. For an older backup with only the `myctx` and `automated` tags, check that the job succeeded and restore by its exact snapshot ID. Never fall back to an unfiltered `latest`.

**Use the release that wrote the backup.** For a backup from before the role rename, use that release's restore guide, for example [v0.2.0](https://github.com/ownrun/myctx/blob/v0.2.0/docs/operations/backup-and-restore.md#restore-a-backup). Restore as `context` in an isolated cluster with the old roles. For a rollback in the existing cluster follow [the steps below](#go-back-to-a-backup).

For a backup with the new roles, restore as `myctx_owner`, never as `postgres`. A backup can contain code that runs during the restore. `postgres` only loads `pg_trgm` for that login, which one of the search functions needs.

<a name="restore-docker-compose"></a>

### 2.1 Docker Compose

A restore brings back what was deleted after the backup. What was in the trash then goes for good again when its days are over.

Use a clean checkout of the same release, without `pgdata`, `myctx_state` or `myctx_keys` volumes. In `self-hosting/docker/`, restore `config.toml`, `.env`, `secrets/`, your edited `docker-compose.yml` and the overlays. User `65532` must own the key files that you use, with mode `0400` or `0600`. [Give `config.toml` to the right group](../server-installation.md#protect-config) again, because the group can have another number on this machine.

For a new machine, let myctx make a fresh transport key and [update the sending machine](key-from-another-machine.md#transport). If the database key was on the private volume, [put the saved copy back](#restore-key-volume) after step 1, before starting the app. For a [standalone stack](#restore-standalone-stack), complete its extra setup step first. If the key is in encrypted settings, restore those settings instead and give commands that need them `--key-file`. Do not generate replacement keys during a restore.

1. Start only PostgreSQL; do not migrate:

   ```sh
   docker compose up -d --wait postgres
   ```

2. Restore `context.dump`:

   ```bash
   (
     set -euo pipefail
     docker compose exec -T postgres sh -eu -c '
       toc=$(mktemp)
       dump=$(mktemp)
       preload="ALTER ROLE myctx_owner IN DATABASE context"
       trap "rm -f \"\$toc\" \"\$dump\"; psql -Xq -U postgres -c \"\$preload RESET session_preload_libraries\"" EXIT
       cat > "$dump"
       pg_restore --list "$dump" | sed "/ COMMENT - EXTENSION /d" > "$toc"
       psql -Xq -v ON_ERROR_STOP=1 -U postgres -c "$preload SET session_preload_libraries = pg_trgm"
       pg_restore --exit-on-error --single-transaction --no-owner \
         --use-list="$toc" -U myctx_owner -d context "$dump"
     ' < context.dump
   )
   ```

3. Copy every backed-up local store into `myctx_state`, owner `65532:65532`, directories `0700`. Recreate empty `<blob_dir>/.tmp` (`0700`) in each.
4. [Pause the restored database](#post-restore-checks) and complete the offline checks. Stop on any error. Before `resume`, check that the pause is complete, no job is active and no request is open.

   ```sh
   docker compose run --rm admin db maintenance pause
   docker compose run --rm admin db maintenance status
   # Wait for the copied claim to expire. Complete the offline checks before resuming.
   docker compose run --rm admin db check
   # Encrypted stores only:
   # docker compose run --rm \
   #   -v "$PWD/secrets/owner_url:/etc/myctx/owner_url:ro" \
   #   -e MYCTX_DATABASE_URL_FILE=/etc/myctx/owner_url \
   #   myctx verify-blobs --all-stores
   docker compose run --rm myctx gc --dry-run
   docker compose run --rm myctx doctor
   docker compose run --rm admin db maintenance status
   docker compose run --rm admin db maintenance resume
   docker compose up -d --wait myctx worker
   ```

5. Once myctx is running, [test access](#test-access).

<a name="restore-standalone-stack"></a>

#### Standalone stack

Use a server without volumes of an earlier stack. Put back the deployment directory with its `.env`, and set `MYCTX_IMAGE` to the version that made the backup. Restore the private keys that the saved settings name. Do the steps above, with these differences:

- **After step 1,** let the setup job create the roles and make an empty database for the dump. Clear `MYCTX_CREATE_DATABASE_KEY` for this run even if the saved `.env` sets it to `1`. Otherwise bootstrap can make a new key before the dump arrives. Keep the saved `.env` unchanged so the app still looks for its original key.

  ```sh
  MYCTX_CREATE_DATABASE_KEY= docker compose run --rm -T bootstrap
  docker compose exec -T postgres psql -U postgres -d postgres -v ON_ERROR_STOP=1 \
    -c 'ALTER DATABASE context RENAME TO context_empty' \
    -c 'CREATE DATABASE context'
  docker compose run --rm -T bootstrap db setup-sql |
    docker compose exec -T postgres psql -U postgres -d context -v ON_ERROR_STOP=1
  ```

  If you used the key volume, [restore the key now](#restore-key-volume). Then continue with step 2.

- **Instead of step 3,** fill the volumes. The owners of the files stay the same:

  ```sh
  docker compose create
  docker compose cp -a - myctx:/var/lib/myctx < state.tar
  # Bundled sign-in only:
  docker compose cp -a - rauthy:/app/data < login_data.tar
  ```

- **In step 4,** [pause maintenance and check the keys and stores](#post-restore-checks). Stop on any error. Resume only when the pause is complete, no job is active and no request is open.

  ```sh
  docker compose run --rm bootstrap db maintenance pause
  docker compose run --rm bootstrap db maintenance status
  # Wait for the copied claim to expire. Complete the offline checks before resuming.
  docker compose run --rm bootstrap db check
  docker compose run --rm --no-deps myctx gc --dry-run
  docker compose run --rm --no-deps myctx doctor
  docker compose run --rm bootstrap db maintenance status
  docker compose run --rm bootstrap db maintenance resume
  docker compose up -d --wait
  ```

When everything works, run `DROP DATABASE context_empty` as `postgres`.

<a name="restore-key-volume"></a>

#### Restore the database key to the private volume

For the standard path `/var/lib/myctx-keys/database_key`, use the offline copy of the **database key**. The old server key and a recovery key cannot take its place. For a custom path, restore the copy to that path instead.

Run this in the deployment directory. Set `job=admin` for a checkout or `job=bootstrap` for the standalone stack. Creating the stopped job prepares its volume. The helper uses the PostgreSQL image already on this machine with only the key volume attached and no network.

```sh
(
  set -eu
  job=admin
  docker compose create --no-recreate "$job"
  container=$(docker compose --profile admin ps -aq "$job")
  test -n "$container"
  volume=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/var/lib/myctx-keys"}}{{.Name}}{{end}}{{end}}' "$container")
  image=$(docker compose images -q postgres)
  test -n "$volume"
  test -n "$image"
  docker run --rm -i --pull=never --network none --user 65532:65532 \
    --mount "type=volume,src=$volume,dst=/keys" --entrypoint sh "$image" -ec '
    umask 077
    tmp=$(mktemp /keys/restore.XXXXXX)
    trap "rm -f -- \"$tmp\"" EXIT
    cat > "$tmp"
    test -s "$tmp"
    ln -T "$tmp" /keys/database_key
  ' < /private/copy/database_key
)
```

This writes a private file as `65532:65532` with mode `0600`. If the destination already exists, stop and check the volume and the saved copy. The command refuses to replace it.

<a name="restore-host-postgresql"></a>

### 2.2 Host PostgreSQL

1. Follow [Prepare PostgreSQL](../server-installation.md#prepare-postgresql) up to `myctx db setup-sql`. Do not run `myctx db migrate`. For semantic search, install `pgvector` and run [`enable-vector.sql`](../../self-hosting/docker/enable-vector.sql) as `postgres`.
2. Restore `context.dump`:

   ```bash
   (
     set -euo pipefail
     toc=$(sudo -u myctx_owner mktemp)
     preload="ALTER ROLE myctx_owner IN DATABASE context"
     trap 'sudo -u myctx_owner rm -f -- "$toc"; sudo -u postgres psql -Xq -c "$preload RESET session_preload_libraries"' EXIT
     pg_restore --list context.dump | sed '/ COMMENT - EXTENSION /d' | sudo -u myctx_owner tee "$toc" >/dev/null
     sudo -u postgres psql -Xq -v ON_ERROR_STOP=1 -c "$preload SET session_preload_libraries = pg_trgm"
     sudo -u myctx_owner pg_restore --exit-on-error --single-transaction --no-owner \
       --use-list="$toc" -d context < context.dump
   )
   ```

3. Restore local stores, `/etc/myctx/config.toml`, the systemd units and their credentials, and the database and store key files named by the config (`0400` or `0600`). [Give `config.toml` to its group](../server-installation.md#protect-config) again, because the group can have another number on this machine. Recreate `.tmp` as in [2.1](#restore-docker-compose); the service user owns them and each `0700` `<blob_dir>`. Run `sudo systemctl daemon-reload`.
4. Complete the [offline checks](#post-restore-checks). Run `myctx db check` as `myctx_owner`, for encrypted stores also `myctx verify-blobs --all-stores` [with the right to read them](../operations.md#store-commands-on-a-host), and `myctx doctor` as `myctx_runtime`. After they pass, run `myctx db maintenance status` and `myctx db maintenance resume` as the owner. Then start `myctx.service`, `myctx-worker.service` and [test access](#test-access).

<a name="23-post-restore-checks"></a>
<a name="post-restore-checks"></a>

### 2.3 Before starting myctx

**A dump taken while paused restores the pause.** A scheduled backup can instead bring back its own active claim. Keep the restored database and stores isolated. Never point a drill at the live stores. With all writers stopped, upgrade an older dump to the matching schema and run `myctx db maintenance pause` against the restored database. Check `myctx db maintenance status`. Wait for any copied claim to expire, even if the pause already says `complete`. Look for `"active": false` and `"request_id": null`. Do nothing to the original database. A pending request needs [individual reconciliation](../operations.md#daily-clean-up).

Run `myctx gc --dry-run` as the runtime account and check overdue trash, uploads and store mappings. Verify the encrypted stores while paused. If you use pairing, pair the backup job again with a new file. Resume as shown for your installation only after the checks pass, before draining uploads or starting workers. If you need more time, first disable daily collection on all workers. An overdue run can start immediately.

- **Keys and S3:** Restore matching S3 objects and dated `keys/` snapshots; check the key files against `config.toml` ([Storage operations](storage.md)). `min_next_gen` must exceed every generation ID ever issued, even ones retired after the snapshot; never lower it. After resuming, reconcile unfinished S3 uploads as database owner: `myctx keys --store STORE drain-uploads --all-gens`.
- **Database key:** if the source database used one, run `myctx db key show` with the restored settings and check the ID and proof status. Run `myctx doctor` as the runtime user. If the key does not match, [find the right copy](secrets.md#lost-server-key) before you proceed.
- **Embeddings:** Keep `[embeddings]` disabled during drills so nothing reaches an external encoder; review [enrollments](search.md#manage-enrollment) before re-enabling.

<a name="test-access"></a>

### 2.4 After starting myctx

Sign in, download a known file and check that a shared note is visible to the intended recipient. Confirm that an unrelated account cannot read it.

<a name="go-back-to-a-backup"></a>

### 2.5 Go back to a backup on the same server

Use this when [undoing an upgrade](../operations.md#undo-an-upgrade) needs the backup from before it. **Everything saved since that backup is lost.** The steps keep the current database under another name until you drop it. Do not delete the Docker volumes, because `myctx_state` holds the uploaded files.

1. Stop myctx with its worker, and take a new backup.
2. Rename the database and create an empty one.

   ```sh
   # Docker Compose. On a host, replace the first line with: sudo -u postgres psql -d postgres \
   docker compose exec -T postgres psql -U postgres -d postgres -v ON_ERROR_STOP=1 \
     -c 'ALTER DATABASE context RENAME TO context_undone' \
     -c 'CREATE DATABASE context'
   ```

3. If the target release uses `context` as owner, [reverse the rename](../decisions/0026-clean-up-in-the-worker.md#63-roll-back-the-rename) before preparing the empty database. Do this only when every database using these cluster roles can go back together. Otherwise restore in an isolated cluster. Restore the matching login settings and peer mappings.
4. Install the target version, or set `MYCTX_IMAGE` to it. Restore its settings and keys. Use that version's setup and restore instructions.

   - For [v0.2.0](https://github.com/ownrun/myctx/blob/v0.2.0/docs/operations/backup-and-restore.md#restore-a-backup), run its `db setup-sql` and restore as `context`. For [older releases](https://github.com/ownrun/myctx/blob/v0.2.0/docs/operations/backup-and-restore.md#go-back-to-a-backup), follow the steps for `db roles-sql`, extensions and ownership there.
   - For a release with `myctx_owner`, start at step 1 for [Compose](#restore-docker-compose) or a [host](#restore-host-postgresql) with the empty database. Restore as `myctx_owner`.

5. Before starting clients, check the stores and run the matching release's `db check` and `doctor`.

   - Neither `myctx gc` nor `myctx gc-blobs` has run since the backup: leave the stores alone. The uploaded files are still in place.
   - One of them has run, for example the daily worker job: it may have deleted files that the backup needs. Copy those that are missing from the backup of the stores, and delete nothing there. For S3, restore the deleted objects from the mirror or the versions of the bucket.
6. When everything works, run `DROP DATABASE context_undone` as `postgres`. It still holds the newer data.
