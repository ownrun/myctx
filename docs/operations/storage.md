# Encrypted blob storage

[Operations hub](../operations.md) | [Blob encryption design](../decisions/0003-blob-encryption.md) | [Trust boundaries](../architecture.md#trust-boundaries)

Server-side `LCB2` file encryption for local and S3-compatible stores. To limit how much each account can store, see [storage quotas](quotas.md#what-counts).

<!-- contents -->
**Contents**

- [1. Protect store credentials](#1-protect-store-credentials)
- [2. Local stores](#2-local-stores)
- [3. S3 stores](#3-s3-stores)
- [4. Maintenance](#4-maintenance)
  - [4.1 Change recipients](#41-change-recipients)
  - [4.2 Key compromise](#42-key-compromise)
  - [4.3 Lost identity](#43-lost-identity)
  - [4.4 Migrate, verify, collect](#44-migrate-verify-collect)
<!-- /contents -->

<a name="protect-store-credentials"></a>

## 1. Protect store credentials

- Generate separate server and offline recovery identities (`age-keygen -pq -o blobs-pq.key`); put both public recipients in `config.toml`. Never keep private keys in `blob_dir` or beside encrypted backups.
- Deliver identities and S3 credentials as owner-only (`0400`/`0600`) `*_FILE` paths; keep `config.toml` read-only.
- Set `default_store` to an encrypted store and leave `files.inline_threshold_bytes` unset or `0` so small uploads stay encrypted; check with `lifecontext doctor`.
- `default_store` only directs new uploads; keep old stores configured until you [migrate and verify](#migrate-verify-and-collect-blobs).

<a name="operate-encrypted-local-blob-stores"></a>
<a name="qualify-initialize-and-recover-interrupted-setup"></a>

## 2. Local stores

Give each store its own absolute directory on a persistent local filesystem, never a network share, FUSE mount, or the plaintext directory (`/var/lib/lifecontext/blobs/sha256` in the [container image](../../examples/integrations/docker/Dockerfile)).

Uncomment `local_enc` in [`examples/config/config.toml`](../../examples/config/config.toml), set its directory and both public recipients, then:

```sh
lifecontext local-qualify --store local_enc
lifecontext keys --store local_enc init
```

Replace the bootstrap `[files.stores.local_enc.encryption]` block with the printed snippet, archive a copy with your recovery material, run `lifecontext doctor`, and start the service.

After an interrupted `init` or a lost snippet:

- **No `keys/gen-1.age`:** re-run `init`.
- **`keys/gen-1.age` without `.lifecontext-store`:** run `lifecontext keys --store local_enc init --recover-existing --identity /path/to/identity.key`.
- **Both:** run `lifecontext keys --store local_enc inspect --gen 1 --identity /path/to/identity.key` to reprint the snippet. Never overwrite pinned commitments.

<a name="operate-encrypted-s3-blob-stores"></a>
<a name="qualify-a-bucket-and-initialize-keys"></a>

## 3. S3 stores

1. Uncomment `myb2` in [`examples/config/config.toml`](../../examples/config/config.toml); set `default_store = "myb2"`, the connection fields, a dedicated prefix, and both public recipients. Leave generated key metadata commented.
2. **Docker Compose:** add [`compose.s3.yaml`](../../examples/integrations/docker/compose.s3.yaml) to `COMPOSE_FILE` in `examples/integrations/docker/.env`. Keep `secrets/s3_access_key_id`, `secrets/s3_secret_access_key`, and `secrets/blobs-pq.key` readable only by UID `65532`, checked on the actual mounts (Compose secrets can retain host permissions).
3. **systemd:** set the three `LIFECONTEXT_STORE_MYB2_*_FILE` paths in `/etc/lifecontext/env`, including for offline commands.
4. Before first start (stop if qualification fails):

   ```sh
   lifecontext s3-qualify --store myb2
   lifecontext keys --store myb2 init
   ```

   Docker Compose (from `examples/integrations/docker/`): run `docker compose config -q`, then prefix both with `docker compose run --rm --no-deps`.
5. Replace the bootstrap encryption block with the printed snippet; archive a copy.
6. Apply [`lifecycle-versioned.json`](../../examples/integrations/s3/lifecycle-versioned.json) (versioned buckets) or [`lifecycle-r2.json`](../../examples/integrations/s3/lifecycle-r2.json) (unversioned). Match `Prefix` to your store and keep `DaysAfterInitiation` strictly longer than `files.multipart_session_ttl_secs`.
7. Run `lifecontext doctor`, start the service, and test an upload and offline recovery before storing irreplaceable files.

<a name="maintain-encrypted-stores"></a>

## 4. Maintenance

Never overlap maintenance with [backups](backup-and-restore.md#back-up-the-instance) or garbage collection; local stores serialize writes through `.maintenance.lock`.

<a name="change-recipients"></a>

### 4.1 Change recipients

Routine rotation, no suspected leak:

1. Add the new public recipient to `config.toml`, keep the old identity mounted, and run:

   ```sh
   lifecontext keys --store STORE rewrap --all --verify-identity /path/to/new-server.key
   ```

   `--verify-identity` must hold only the new identity. If interrupted, retry with the original.
2. Switch the service to the new identity alone, run `lifecontext doctor`, restart, and download an attachment.
3. Remove the retired recipient, re-run `rewrap` and `doctor`, restart. Keep recovery access for older backups.

<a name="respond-to-a-key-compromise"></a>

### 4.2 Key compromise

Rewrapping cannot revoke a copied key. In every affected store:

1. Identify affected generations (a leaked identity exposes all it could decrypt). On a trusted host, replace the compromised recipient, keeping old keys readable and a working recovery recipient.
2. Run `lifecontext keys --store STORE rotate-gen --init-only`. Add the new generation and commitment to `config.toml` as `active_gen`, advance `min_next_gen` past it, and record that high-water mark outside the backup. Keep prior generations for reads. Run `doctor`; restart every writer.
3. For each affected `OLD` (`NEW` is active), as the [database owner](../operations.md#run-administration-commands), stopping on any error (local stores skip both `drain-uploads`):

   ```sh
   lifecontext keys --store STORE drain-uploads --gen OLD
   lifecontext keys --store STORE rotate-gen --from OLD --to NEW
   lifecontext verify-blobs --store STORE --headers-only --forbid-gen OLD
   lifecontext keys --store STORE drain-uploads --gen OLD
   ```

4. If interrupted, resume until nothing live or archived references `OLD` and no unfinished uploads remain. Then remove those generations from `config.toml`, and the compromised identity once every store is done. Run `doctor`, restart, verify reads.
5. Purge old envelopes, orphaned objects, backups, and noncurrent S3 versions; a delete marker alone leaves them readable.

<a name="recover-a-lost-server-identity"></a>

### 4.3 Lost identity

Lost, with no evidence of disclosure:

1. Generate a server identity; add its public recipient to `config.toml`.
2. Temporarily mount the offline recovery identity and rewrap:

   ```sh
   lifecontext keys --store STORE rewrap --all --identity /path/to/recovery.key --verify-identity /path/to/new-server.key
   ```

3. Unmount it immediately, switch the service to the new identity, run `lifecontext doctor`, and start it.

<a name="migrate-verify-and-collect-blobs"></a>

### 4.4 Migrate, verify, collect

As the [database owner](../operations.md#run-administration-commands), outside backup and key-maintenance windows:

- `lifecontext migrate-blobs` repoints database references; sources stay until garbage collection, so keep both stores configured. `--verify` reads back destinations. Roll back by migrating in reverse before collecting.
- `lifecontext verify-blobs --all-stores` checks blobs against PostgreSQL references.
- `lifecontext recover-blob --help`: decrypt one blob without PostgreSQL.
- `lifecontext gc-blobs` deletes unreferenced objects. Keep the grace period while uploads may be active.
