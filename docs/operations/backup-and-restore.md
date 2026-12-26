# Backup and restore

[Operations hub](../operations.md) | [Storage operations](storage.md) | [Where data lives](../architecture.md#where-data-lives)

Dump PostgreSQL first, then copy files. Uploads can continue because myctx stores each file before committing its database reference.

<a name="back-up-the-instance"></a>

## 1. Back up

Never run `gc-blobs`, `keys`, `migrate-blobs`, or `config.toml` edits during a backup. On a host, [`backup.sh`](../../examples/integrations/restic/backup.sh) dumps the database and saves it with the local stores and `config.toml` in a restic repository. Its lock file can also guard those commands. Install restic and create the repository once with `restic init` as root, using the same two `RESTIC_` settings. Then run the script as root:

```sh
sudo env RESTIC_REPOSITORY=sftp:backup@backup.example.com:/myctx \
  RESTIC_PASSWORD_FILE=/root/restic-password \
  MYCTX_CONFIG=/etc/myctx/config.toml MYCTX_BIN=/usr/local/bin/myctx \
  bash examples/integrations/restic/backup.sh
```

This command saves neither the keys nor files in S3. Do step 4 as well, and step 3 if a store uses S3.

**Before an upgrade**, protect the new snapshot. Otherwise the next backup on the same day can replace it. As root, with the same two `RESTIC_` settings:

```sh
restic tag --tag myctx --add keep latest
restic snapshots --tag keep
```

Note the ID that the second command shows. When you no longer need the snapshot, delete it with `restic forget ID --prune`.

1. Create a private backup directory outside the checkout. Use the command for your deployment and wait for it to finish successfully before copying files.

   ```sh
   # From your Compose deployment directory
   backup=$(mktemp -d "$HOME/myctx-backup.XXXXXXXX") &&
     docker compose exec -T postgres pg_dump -U postgres -Fc context > "$backup/context.dump"
   ```

   ```sh
   # Host PostgreSQL with peer authentication
   backup=$(mktemp -d "$HOME/myctx-backup.XXXXXXXX") &&
     sudo -u postgres pg_dump -Fc -d context > "$backup/context.dump"
   ```

2. Back up `$backup/context.dump` and the paths from `myctx backup-manifest`. Honor its exclusions. For file-based Compose, run `docker compose exec -T myctx myctx backup-manifest` and copy the listed paths from the container mounts.

   For the [standalone stack](../../one-click-deploy/README.md), save the resolved public configuration in the private backup directory first. The manifest requires a real file. Keep the full Compose output private because it contains credentials.

   ```sh
   docker compose config --format json | python3 -c '
   import json, sys
   print(json.load(sys.stdin)["services"]["myctx"]["environment"]["MYCTX_CONFIG_TOML"])
   ' > "$backup/config.toml" &&
     chmod 644 "$backup/config.toml" &&
     docker compose run --rm --no-deps -T -v "$backup/config.toml:/config.toml:ro" \
       myctx backup-manifest --config /config.toml
   ```

   Copy the listed store paths from the app volume. Protect the deployment files and `.env` separately. For bundled sign-in, stop Rauthy while copying its data volume and keep the matching encryption key for restore.

   On a Linux host with a symlinked config, run this as the service user with your actual path. Back up the resolved file.

   ```sh
   myctx backup-manifest --config "$(readlink -f /etc/myctx/config.toml)"
   ```

3. Mirror S3 prefixes append-only (never deletions) with dated `keys/` snapshots, or use a versioned repository.
4. Store separately: private `age` identities (offline recovery key included), the [key for secrets](secrets.md#back-up-the-key), `MYCTX_SOURCES_KEY_FILE`, the restic password and the login for its repository, IdP/S3 credentials, and each encrypted store's highest issued generation ID.

   Also save the files there that hold passwords or tell myctx which keys to use:

   - Compose: `.env`, `secrets/`, your edited `docker-compose.yml` and overlays.
   - Host: `/etc/myctx/env` and `/etc/systemd/system/myctx.service`.

<a name="restore-a-backup"></a>

## 2. Restore

For [image-only installations](../setup.md#database-bootstrap), keep the bootstrap job stopped during a logical restore. It would apply migrations before the dump loads. A database dump alone does not recreate cluster roles. Use one of the manual restore procedures below to prepare the roles and empty database, then use owner commands for future migrations. The bootstrap job can run them too, if its saved passwords are the ones of the restored `context` and `myctx_mcp` roles.

Drill restores on an isolated same-release host with the offline recovery identity. Put `context.dump` in the working directory and keep myctx stopped until the offline checks pass.

From a `backup.sh` repository, run `restic snapshots --tag myctx` as root with the same two `RESTIC_` settings and choose a snapshot. To undo an upgrade, that is the one from before it, not the latest. Then run `restic restore ID --target /root/restore`. The dump is then `/root/restore/var/backups/myctx/context.dump`. Copy it to the working directory and make your user its owner.

On the [standalone stack](../../one-click-deploy/README.md), these things differ from the Compose steps:

- Use `docker compose run --rm --no-deps -T myctx db roles-sql`. Without `--no-deps`, Compose starts the setup job on the empty database, and it fails.
- There is no `admin` service. Run `db check` with the [owner command](../operations.md#run-administration-commands).
- On a new server, restore the YAML files and `.env`, then run `docker compose run --rm bootstrap` once to create the roles. Start at step 2 of [Go back to a backup](#go-back-to-a-backup). Before you start myctx, also copy the uploaded files into the `state` volume, as in step 3 of [2.1](#restore-docker-compose).
- With bundled sign-in on a new server, also copy the saved Rauthy data into the `login_data` volume. Without it, people cannot sign in to their accounts. The restored `.env` holds its encryption key. Then run `docker compose up -d rauthy caddy` before `doctor`, which checks the sign-in provider.

Always restore as `context`, never as `postgres`. A backup can contain code that runs during the restore. `postgres` only loads `pg_trgm` for that login, which one of the search functions needs.

<a name="restore-docker-compose"></a>

### 2.1 Docker Compose

Use a clean checkout of the same release, without `pgdata` or `myctx_state` volumes. In `examples/integrations/docker/`, restore `config.toml`, `.env`, `secrets/`, your edited `docker-compose.yml` and the overlays. User `65532` must own the key files that you use, such as `secrets/secrets_key`, with mode `0400` or `0600`.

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
       preload="ALTER ROLE context IN DATABASE context"
       trap "rm -f \"\$toc\" \"\$dump\"; psql -Xq -U postgres -c \"\$preload RESET session_preload_libraries\"" EXIT
       cat > "$dump"
       pg_restore --list "$dump" | sed "/ COMMENT - EXTENSION /d" > "$toc"
       psql -Xq -v ON_ERROR_STOP=1 -U postgres -c "$preload SET session_preload_libraries = pg_trgm"
       pg_restore --exit-on-error --single-transaction --no-owner \
         --use-list="$toc" -U context -d context "$dump"
     ' < context.dump
   )
   ```

3. Copy every backed-up local store into `myctx_state`, owner `65532:65532`, directories `0700`. Recreate empty `<blob_dir>/.tmp` (`0700`, every local store) and `<blob_dir>/.maintenance.lock` (`0600`, encrypted stores).
4. Complete the [offline checks](#post-restore-checks). Run these commands in order, stopping on any error.

   ```sh
   docker compose run --rm admin db check
   # Encrypted stores only:
   # docker compose run --rm \
   #   -v "$PWD/secrets/owner_url:/run/secrets/owner_url:ro" \
   #   -e DATABASE_URL_FILE=/run/secrets/owner_url \
   #   myctx verify-blobs --all-stores
   docker compose run --rm myctx doctor
   docker compose up -d --wait myctx
   ```

5. Once myctx is running, [test access](#test-access).

<a name="restore-host-postgresql"></a>

### 2.2 Host PostgreSQL

1. Follow [Prepare PostgreSQL](../setup.md#prepare-postgresql) through `ALTER ROLE context SET search_path = public;` but skip `myctx db migrate`. For semantic search, install `pgvector` and run [`enable-vector.sql`](../../examples/integrations/docker/enable-vector.sql) as `postgres`.
2. Restore `context.dump`:

   ```bash
   (
     set -euo pipefail
     toc=$(sudo -u context mktemp)
     preload="ALTER ROLE context IN DATABASE context"
     trap 'sudo -u context rm -f -- "$toc"; sudo -u postgres psql -Xq -c "$preload RESET session_preload_libraries"' EXIT
     pg_restore --list context.dump | sed '/ COMMENT - EXTENSION /d' | sudo -u context tee "$toc" >/dev/null
     sudo -u postgres psql -Xq -v ON_ERROR_STOP=1 -c "$preload SET session_preload_libraries = pg_trgm"
     sudo -u context pg_restore --exit-on-error --single-transaction --no-owner \
       --use-list="$toc" -d context < context.dump
   )
   ```

3. Restore local stores, `/etc/myctx/config.toml`, `/etc/myctx/env`, the systemd unit, `secrets_key`, `sources_key`, and private `age` identities (`0400` or `0600`). Recreate `.tmp` and `.maintenance.lock` as in [2.1](#restore-docker-compose); the service user owns them and each `0700` `<blob_dir>`. Run `sudo systemctl daemon-reload`.
4. Complete the [offline checks](#post-restore-checks). Run `myctx db check` (and `myctx verify-blobs --all-stores` for encrypted stores) as `context` and `myctx doctor` as `myctx_mcp`. After they pass, start `myctx.service` and [test access](#test-access).

<a name="23-post-restore-checks"></a>
<a name="post-restore-checks"></a>

### 2.3 Before starting myctx

- **Keys and S3:** Restore matching S3 objects and dated `keys/` snapshots; verify envelopes against `config.toml` ([Storage operations](storage.md)). `min_next_gen` must exceed every generation ID ever issued, even ones retired after the snapshot; never lower it. Reconcile unfinished S3 uploads as database owner: `myctx keys --store STORE drain-uploads --all-gens`.
- **Embeddings:** Keep `[embeddings]` disabled during drills so nothing reaches an external encoder; review [enrollments](search.md#manage-enrollment) before re-enabling.

<a name="test-access"></a>

### 2.4 After starting myctx

Sign in, download a known attachment and check that a shared note is visible to the intended recipient. Confirm that an unrelated account cannot read it.

<a name="go-back-to-a-backup"></a>

### 2.5 Go back to a backup on the same server

Use this when [undoing an upgrade](../operations.md#undo-an-upgrade) needs the backup from before it. **Everything saved since that backup is lost.** The steps keep the current database under another name until you drop it. Do not delete the Docker volumes, because `myctx_state` holds the uploaded files.

1. Stop myctx and take a new backup. With `backup.sh`, first check that the snapshot from before the upgrade [is protected](#back-up-the-instance).
2. Rename the database and create an empty one.

   ```sh
   # Docker Compose. On a host, replace the first line with: sudo -u postgres psql -d postgres \
   docker compose exec -T postgres psql -U postgres -d postgres -v ON_ERROR_STOP=1 \
     -c 'ALTER DATABASE context RENAME TO context_undone' \
     -c "CREATE DATABASE context TEMPLATE template0 ENCODING 'UTF8' LC_CTYPE 'en_US.UTF-8'"
   ```

   On a host, use the locale from [Prepare PostgreSQL](../setup.md#prepare-postgresql).

3. Install the old version, or set `MYCTX_IMAGE` to it, and restore the `config.toml` that it used.
4. Prepare the empty database. For semantic search, also run [`enable-vector.sql`](../../examples/integrations/docker/enable-vector.sql) as `postgres`.

   ```sh
   # Docker Compose:
   docker compose run --rm -T myctx db roles-sql |
     docker compose exec -T postgres psql -U postgres -d context -v ON_ERROR_STOP=1
   docker compose exec -T postgres psql -U postgres -d context -v ON_ERROR_STOP=1 \
     -c 'CREATE EXTENSION pg_trgm' -c 'CREATE EXTENSION unaccent' \
     -c 'ALTER DATABASE context OWNER TO context'

   # Host:
   /usr/local/bin/myctx db roles-sql | sudo -u postgres psql -d context -v ON_ERROR_STOP=1
   sudo -u postgres psql -d context -v ON_ERROR_STOP=1 \
     -c 'CREATE EXTENSION pg_trgm' -c 'CREATE EXTENSION unaccent' \
     -c 'ALTER DATABASE context OWNER TO context'
   ```

5. Continue at step 2 of the restore for [Compose](#restore-docker-compose) or a [host](#restore-host-postgresql). Skip step 3, because the uploaded files are still in place.
6. When everything works, run `DROP DATABASE context_undone` as `postgres`. It still holds the newer data.
