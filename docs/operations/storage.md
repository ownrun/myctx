# Encrypted blob storage

[Operations hub](../operations.md) | [Blob encryption design](../decisions/0003-blob-encryption.md) | [Trust boundaries](../architecture.md#trust-boundaries)

Server-side `LCB2` file encryption for local and S3-compatible stores. To limit how much each account can store, see [storage quotas](quotas.md#what-counts).

<a name="protect-store-credentials"></a>

## 1. Protect store credentials

- Give each encrypted store its own private key. Run `age-keygen -pq -o blobs-pq.key` on a trusted machine. Put its public recipient in `recipients` under `[files.stores.NAME.encryption]`. A second offline recipient is optional. Keep private keys out of `blob_dir` and apart from encrypted backups.
- In the same table set `store_key = { file = "/etc/myctx/blobs-pq.key" }` with an absolute path to a private file (mode `0400` or `0600`). Alternatively, [encrypt the setting](secrets.md#encrypted-settings) and use `--key-file` for commands that open it. Only inline `MYCTX_CONFIG_TOML` accepts the private key itself. [Protect the config](../server-installation.md#protect-config) too.
- When upgrading, transfer the identities from `MYCTX_STORE_<NAME>_IDENTITIES` or `MYCTX_BLOBS_IDENTITIES`, or point `store_key` at the file from the corresponding `_FILE` variable. Remove those variables from services and commands. For a shared identity, [change the recipients](#change-recipients) of each store separately. Keep old keys for old backups.
- The memory of a running myctx holds keys. myctx turns off its own core dumps, and the [systemd unit](../../self-hosting/systemd/myctx.service) keeps the service out of swap. Compose does not, so turn off swap on a Docker host or encrypt it.
- Set `default_store` to an encrypted store; check with `myctx doctor`. If older versions kept small files in the database, [move them](#migrate-verify-and-collect-blobs) into the store.
- `default_store` only directs new uploads; keep old stores configured until you [migrate and verify](#migrate-verify-and-collect-blobs).
- On a host, [see which user runs each command](../operations.md#store-commands-on-a-host), or the server cannot open the new files.

<a name="operate-encrypted-local-blob-stores"></a>
<a name="qualify-initialize-and-recover-interrupted-setup"></a>

## 2. Local stores

Give each store its own absolute directory on a persistent local filesystem, never a network share, FUSE mount, or the plaintext directory (`/var/lib/myctx/blobs/sha256` in the [container image](../../self-hosting/docker/Dockerfile)).

Uncomment `local_enc` in [`self-hosting/config.toml`](../../self-hosting/config.toml), set its directory and the public recipients, then:

```sh
myctx local-qualify --store local_enc
myctx keys --store local_enc init
```

Replace the bootstrap `[files.stores.local_enc.encryption]` block with the printed snippet, keep your `store_key` setting, archive a copy with your recovery material, run `myctx doctor`, and start the service.

After an interrupted `init` or a lost snippet:

- **No `keys/gen-1.age`:** re-run `init`.
- **`keys/gen-1.age` without `.myctx-store`:** run `myctx keys --store local_enc init --recover-existing --identity /path/to/identity.key`.
- **Both:** run `myctx keys --store local_enc inspect --gen 1 --identity /path/to/identity.key` to reprint the snippet. Never overwrite pinned commitments.

<a name="operate-encrypted-s3-blob-stores"></a>
<a name="qualify-a-bucket-and-initialize-keys"></a>

## 3. S3 stores

1. Uncomment `myb2` in [`self-hosting/config.toml`](../../self-hosting/config.toml); set `default_store = "myb2"`, the connection fields, `access_key_id` and `secret_access_key`, a dedicated prefix, and the public recipients. Leave generated key metadata commented. The login must have the right to list the bucket (`s3:ListBucket` on AWS): without it, S3 does not say that a key is missing, and `keys init` stops.
2. **Docker Compose:** add [`compose.s3.yaml`](../../self-hosting/docker/compose.s3.yaml) to `COMPOSE_FILE` in `self-hosting/docker/.env`. Keep `secrets/blobs-pq.key` readable only by UID `65532`, checked on the actual mounts (Compose secrets can retain host permissions).
3. **Host:** set `store_key` to the path of the private file as [above](#protect-store-credentials).
4. Before first start (stop if qualification fails):

   ```sh
   myctx s3-qualify --store myb2
   myctx keys --store myb2 init
   ```

   Docker Compose (from `self-hosting/docker/`): run `docker compose config -q`, then prefix both with `docker compose run --rm --no-deps`.
5. Keep `store_key` when pasting the printed encryption block. Archive a copy.
6. Apply [`lifecycle-versioned.json`](../../self-hosting/s3/lifecycle-versioned.json) (versioned buckets) or [`lifecycle-r2.json`](../../self-hosting/s3/lifecycle-r2.json) (unversioned). Match `Prefix` to your store and keep `DaysAfterInitiation` strictly longer than `files.multipart_session_ttl`.
7. Run `myctx doctor`, start the service, and test an upload and offline recovery before storing irreplaceable files.

<a name="maintain-encrypted-stores"></a>

## 4. Maintenance

PostgreSQL coordinates file moves, verification, upload expiry, [backups](backup-and-restore.md#back-up-the-instance) and garbage collection. A busy manual command names the conflicting operation. Keep changes to keys and configuration outside the backup window. People can keep uploading files during garbage collection.

<a name="change-recipients"></a>

### 4.1 Change recipients

For a planned change, stop writers and make a verified backup. For a `legacy-read-only` store, [move its contents](#migrate-verify-and-collect-blobs) to a new store instead.

1. Replace the old public recipient with the new one. Keep any separate recovery recipient you still trust. Give `store_key` both private identities, one per line.
2. Run `myctx keys --store STORE rewrap --all`. With separate files use `--identity /private/old.key --verify-identity /private/new.key`. The verification file must contain only the new identity. Keep both keys available through retries.
3. Keep only the new identity in `store_key`. Run `myctx doctor`, restart and verify a download. Keep older identities for backups that still need them.

<a name="respond-to-a-key-compromise"></a>

### 4.2 Key compromise

Rewrapping cannot revoke a copied key. If the database key was also exposed, [replace it](secrets.md#leaked-key) first, and delete old backups only when a new one is made and tested. In every affected store:

1. Identify affected generations (a leaked identity exposes all it could decrypt). On a trusted host, replace the compromised recipient, keeping old keys readable and a working restore recipient.
2. Run `myctx keys --store STORE rotate-gen --init-only`. Add the new generation and commitment to `config.toml` as `active_gen`, advance `min_next_gen` past it, and record that high-water mark outside the backup. Keep prior generations for reads. Run `doctor`; restart every writer.
3. For each affected `OLD` (`NEW` is active), as the [database owner](../operations.md#run-administration-commands), stopping on any error (local stores skip both `drain-uploads`):

   ```sh
   myctx keys --store STORE drain-uploads --gen OLD
   myctx keys --store STORE rotate-gen --from OLD --to NEW
   myctx verify-blobs --store STORE --headers-only --forbid-gen OLD
   myctx keys --store STORE drain-uploads --gen OLD
   ```

   If `drain-uploads` reports failed S3 cleanup, remove the data at the listed keys by hand: delete the objects and abort their unfinished multipart uploads. Another run skips them.

4. If interrupted, resume until nothing live or archived references `OLD` and no unfinished uploads remain. Then remove those generations from `config.toml`, and the compromised identity once every store is done. Run `doctor`, restart, verify reads.
5. Purge old key files, orphaned objects, backups, and noncurrent S3 versions; a delete marker alone leaves them readable.

<a name="recover-a-lost-server-identity"></a>

### 4.3 Lost identity

Restore the matching private key or encrypted settings from your copies. If you lost the identity but still have a separate offline recipient for the generation keys, and there is no evidence of disclosure, use it as follows.

1. Generate a server identity; add its public recipient to `config.toml`.
2. Temporarily mount the offline restore identity and rewrap:

   ```sh
   myctx keys --store STORE rewrap --all --identity /path/to/restore.key --verify-identity /path/to/new-server.key
   ```

3. Unmount it immediately, switch the service to the new identity, run `myctx doctor`, and start it.

<a name="migrate-verify-and-collect-blobs"></a>

### 4.4 Migrate, verify, collect

Run moves and verification as the [database owner](../operations.md#run-administration-commands). Use `myctx_runtime` for collection. Keep key changes outside these operations.

- `myctx migrate-blobs` copies contents to another store. Each move and generation change reads back the destination and checks the plaintext checksum and size before changing the address. `--verify` is accepted and `--no-verify` is refused. For a longer rollback window, set `clean_up = false` under `[worker]` on all workers and avoid manual clean-up. Keep both stores configured.
- <a name="move-files-out-of-the-database"></a>**Move small files that older versions kept in PostgreSQL yourself.** Nothing does it for you. They still open, but are not encrypted in the database. The first command only counts them, as `total_candidates`. If that is 0, you are done. Make a [backup](backup-and-restore.md#back-up-the-instance) before the second one, because you cannot move them back. Replace `STORE` with the name of your store.

  ```sh
  myctx migrate-blobs --from database --to STORE --dry-run
  myctx migrate-blobs --from database --to STORE
  ```

- `myctx verify-blobs --all-stores` reads the contents in all encrypted stores and checks them. It does not check unencrypted stores. If a store does not have the contents of a file, `context.audit_log` also gets an entry with the action `MISSING` for each version that uses them. Each run adds them again until the contents are back.
- `myctx recover-blob --help`: decrypt one blob without PostgreSQL. With `--gen-file` for a generation key file, also pass `--commitment` with the `commitment` of that generation, from a `config.toml` that is not from the same backup. Otherwise nobody checks that the key file is the real one, and somebody who can write to your storage or backup could have replaced it together with the blob.
- `myctx gc-blobs` deletes stored contents that no file uses. Archived files, earlier versions and files in the trash still use theirs. Keep the grace period while uploads may be active.
- `myctx gc` does the same after it has removed what is overdue in the trash. It runs [once a day](../operations.md#background-jobs) and does not check the contents first. After a migration to another store, or an upgrade that names it, run `verify-blobs` before the next `gc`: an unused copy may be the only good one left, because files with the same contents [share one](../decisions/0015-shared-contents.md).
