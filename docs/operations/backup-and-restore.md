# Backup and restore

[Operations hub](../operations.md) | [Storage operations](storage.md) | [Where data lives](../architecture.md#where-data-lives)

Dump PostgreSQL first (`T0`), then snapshot files (`T1 >= T0`); blobs publish before their database references commit, so uploads continue.

<!-- contents -->
| Contents | Jump to |
| --- | --- |
| [1. Back up](#1-back-up) |  |
| [2. Restore](#2-restore) | [2.1 Docker Compose](#21-docker-compose) &middot; [2.2 Host PostgreSQL](#22-host-postgresql) &middot; [2.3 Post-restore checks](#23-post-restore-checks) |
<!-- /contents -->

<a name="back-up-the-instance"></a>

## 1. Back up

Never run `gc-blobs`, `keys`, `migrate-blobs`, or `config.toml` edits during a backup. For hosts, [`backup.sh`](../../examples/integrations/restic/backup.sh) provides a shared `flock`.

1. Dump PostgreSQL (`T0`) and let it finish:

   ```sh
   # Docker Compose (from examples/integrations/docker/):
   docker compose exec -T postgres pg_dump -U postgres -Fc context > context.dump

   # Host PostgreSQL (peer auth):
   sudo -u postgres pg_dump -Fc -d context -f context.dump
   ```

2. Snapshot `context.dump` and the paths `lifecontext backup-manifest` prints (`T1`), honoring its exclusions.
3. Mirror S3 prefixes append-only (never deletions) with dated `keys/` snapshots, or use a versioned repository.
4. Store separately: private `age` identities (offline recovery key included), `LIFECONTEXT_SOURCES_KEY_FILE`, IdP/S3 credentials, and each encrypted store's highest issued generation ID.

<a name="restore-a-backup"></a>

## 2. Restore

Drill restores on an isolated same-release host with the offline recovery identity. Keep `lifecontext` stopped until the end.

<a name="restore-docker-compose"></a>

### 2.1 Docker Compose

In a clean same-release checkout of `examples/integrations/docker/` without `pgdata` or `lifecontext_state` volumes, restore `config.toml`, `.env`, `secrets/*`, and `COMPOSE_FILE` overlays.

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
       trap "rm -f \"$toc\" \"$dump\"" EXIT
       cat > "$dump"
       pg_restore --list "$dump" | sed "/ COMMENT - EXTENSION /d" > "$toc"
       PGOPTIONS="-c session_preload_libraries=pg_trgm" \
         pg_restore --exit-on-error --single-transaction --no-owner --role=context \
         --use-list="$toc" -U postgres -d context "$dump"
     ' < context.dump
   )
   ```

3. Copy every backed-up local store into `lifecontext_state`, owner `65532:65532`, directories `0700`. Recreate empty `<blob_dir>/.tmp` (`0700`, every local store) and `<blob_dir>/.maintenance.lock` (`0600`, encrypted stores).
4. Complete [post-restore checks](#post-restore-checks), then:

   ```sh
   docker compose run --rm admin check
   # Encrypted stores only:
   # docker compose run --rm \
   #   -v "$PWD/secrets/owner_url:/run/secrets/owner_url:ro" \
   #   -e DATABASE_URL_FILE=/run/secrets/owner_url \
   #   lifecontext verify-blobs --all-stores
   docker compose run --rm lifecontext doctor
   docker compose up -d --wait lifecontext
   ```

<a name="restore-host-postgresql"></a>

### 2.2 Host PostgreSQL

1. Follow [Prepare PostgreSQL](../setup.md#prepare-postgresql) through `ALTER ROLE context SET search_path = public;` but skip `lifecontext migrate`. For semantic search, install `pgvector` and run [`enable-vector.sql`](../../examples/integrations/docker/enable-vector.sql) as `postgres`.
2. Restore `context.dump`:

   ```bash
   (
     set -euo pipefail
     toc=$(sudo -u postgres mktemp)
     trap 'sudo -u postgres rm -f -- "$toc"' EXIT
     pg_restore --list context.dump | sed '/ COMMENT - EXTENSION /d' | sudo -u postgres tee "$toc" >/dev/null
     sudo -u postgres env PGOPTIONS='-c session_preload_libraries=pg_trgm' \
       pg_restore --exit-on-error --single-transaction --no-owner --role=context \
       --use-list="$toc" -d context < context.dump
   )
   ```

3. Restore local stores, `/etc/lifecontext/config.toml`, `sources_key`, and private `age` identities (`0400` or `0600`). Recreate `.tmp` and `.maintenance.lock` as in [2.1](#restore-docker-compose); the service user owns them and each `0700` `<blob_dir>`.
4. Complete [post-restore checks](#post-restore-checks), run `lifecontext check` (and `lifecontext verify-blobs --all-stores` for encrypted stores) as `context` and `lifecontext doctor` as `lifecontext_mcp`, then start `lifecontext.service`.

<a name="post-restore-checks"></a>

### 2.3 Post-restore checks

- **Keys and S3:** Restore matching S3 objects and dated `keys/` snapshots; verify envelopes against `config.toml` ([Storage operations](storage.md)). `min_next_gen` must exceed every generation ID ever issued, even ones retired after the snapshot; never lower it. Reconcile unfinished S3 uploads as database owner: `lifecontext keys --store STORE drain-uploads --all-gens`.
- **Embeddings:** Keep `[embeddings]` disabled during drills so nothing reaches an external encoder; review [enrollments](search.md#manage-enrollment) before re-enabling.
- **Smoke test:** Sign in, download a known attachment, and check sharing.
