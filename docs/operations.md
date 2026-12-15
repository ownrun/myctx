# Operating lifecontext

Use this guide after [first sign-in](setup.md#first-sign-in). Keep the release version, configuration, and backup location together in your deployment notes.

## Check the service

`healthcheck` probes the local HTTP endpoint. `doctor` checks the configuration, secret file permissions, database roles and scoped RLS, blob directory, and external AS / OIDC discovery. Run it with the same configuration and secret files as the service.

For Compose, run these from `examples/integrations/docker/`.

```sh
docker compose exec lifecontext lifecontext healthcheck
docker compose exec lifecontext lifecontext doctor
```

These commands assume the [default systemd unit](../examples/integrations/systemd/lifecontext.service).

```sh
sudo systemctl status lifecontext
sudo -u lifecontext_mcp /usr/local/bin/lifecontext healthcheck
sudo -u lifecontext_mcp env LIFECONTEXT_CONFIG=/etc/lifecontext/config.toml \
  LIFECONTEXT_DB_URL='postgresql:///context?host=/run/postgresql' /usr/local/bin/lifecontext doctor
```

A successful local probe does not test the public proxy. Sign in through the public URL and [check an MCP connection](agent-setup.md#3-check-the-connection) after changes to DNS, HTTPS, or OIDC.

## Run administration commands

Use the database owner for offline administration. Check `lifecontext --help` for available commands. This example lists users on a host with peer authentication.

```sh
sudo -u context env DATABASE_URL='postgresql:///context?host=/run/postgresql' /usr/local/bin/lifecontext users list
```

With the [generated Compose files](setup.md#docker-compose), run `docker compose run --rm admin users list`. For older deployments without `secrets/owner_url`, export the owner `DATABASE_URL` in an administration shell, run `docker compose run --rm -e DATABASE_URL lifecontext users list`, then unset it.

## Manage people and sessions

There is no runtime admin role inside `lifecontext`: every user on `/mcp` and the Web Console is an isolated flat peer. Manage group membership and login credentials in your external identity provider (e.g. Rauthy Admin UI on a private Tailscale listener), and run offline account/ownership commands (`users`, `ownership`) as the `context` DB owner.

For `registration = "invite_only"` providers, create accounts and single-use invitations via the CLI:

```sh
lifecontext users add bob --display-name "Bob"
lifecontext users invite bob --public-base-url https://ctx.example.com
```

See `lifecontext users --help` and `lifecontext ownership --help` for identity linking, account merging (`users merge`), and orphan/ownership transfer commands. For provider-level JIT provisioning, review `registration`, `groups_claim`, and `allowed_groups` in the [configuration](../examples/config/config.toml).

| Situation | Action |
| --- | --- |
| Sign out one browser or all browsers | The user opens **Settings > Account** to revoke a browser session or click **Sign out all browsers** (advances `tokens_valid_after`). |
| Revoke an AI client grant | Revoke the client session in your external Authorization Server (e.g. Rauthy Sessions UI). |
| Sign a user out everywhere (offline) | Run `lifecontext users revoke-sessions bob`. The account can sign in again. |
| Suspend access | Remove the user from `allowed_groups` in your IdP and/or run `lifecontext users disable bob` to revoke sessions and pending invites. Use `lifecontext users enable bob` to re-enable the account. |

## Enable IMAP or Paperless-ngx

Set `enabled = true` under `[sources]`. Provide a random 32-byte key encoded as 64 hex characters or base64 through `LIFECONTEXT_SOURCES_KEY_FILE`. The file must be readable by the service with mode `0600` or stricter. Back up the key separately before adding accounts.

Restart the service and run `doctor`. Each user can add their own account under **Settings > Connectors**. Start with manual sync and review the feed before enabling automatic imports.

## Back up the instance

The database contains records, access rules, identities, vault data, and file references. The referenced uploads live on disk. Capture both while keeping `gc-blobs` out of the entire backup window.

1. Run `pg_dump -Fc` on the `context` database with access to all schemas. Wait for it to finish.
2. Copy `<blob_dir>/sha256`. The server writes each immutable blob before committing its database reference, so this order includes files referenced by the dump. Exclude partial uploads in `.tmp`.
3. Save the matching configuration. Keep the sources key and any provider credentials in a separate secret store. Without the original sources key, you cannot decrypt saved connector credentials.

Review the [restic script](../examples/integrations/restic/backup.sh) before scheduling it. It backs up the dump, blobs, and configuration, then prunes old snapshots. Set `RESTIC_REPOSITORY` and `RESTIC_PASSWORD_FILE` and verify the backup process can read the blob directory. With Compose, the files are inside the `lifecontext_state` volume. Check the snapshot contents before relying on it.

Run `lifecontext gc-blobs` separately with the owner database connection and filesystem access to the configured blob directory. On a peer-authenticated host the database owner's OS account may lack that access. Use a maintenance process with both permissions.

## Operate encrypted S3 blob stores

For encrypted remote object stores, see [RFC 0006](rfc/0006-s3-blob-store.md) for the full design and run `lifecontext --help` (and `<subcommand> --help`) for exact flags and defaults. Configure each store under `[files.stores.<name>]` in `config.toml` and supply credentials and owner-only (`0600` or `0400`) hybrid post-quantum `age` identities through environment variables or `*_FILE` paths.

### Qualify a bucket and initialize keys

Before writing production data to a new bucket, qualify the backend and initialize generation 1:

```sh
lifecontext s3-qualify --store myb2
lifecontext keys --store myb2 init
```

Add the printed `[files.stores.myb2.encryption]` block to `config.toml`, then run `lifecontext doctor` before starting the service. On versioned S3 backends that return `501 NotImplemented` for conditional `PutObject` headers (such as Backblaze B2), `s3-qualify` and `keys` commands automatically fall back to `HeadObject` pre-checks with no extra configuration. Apply a matching bucket lifecycle policy from [lifecycle-versioned.json](../examples/s3/lifecycle-versioned.json) (versioned buckets) or [lifecycle-r2.json](../examples/s3/lifecycle-r2.json) (unversioned buckets), adjusting `Prefix` to match your store and ensuring `DaysAfterInitiation` is strictly longer than `files.multipart_session_ttl_secs` so live resumable uploads are never aborted mid-session.

### Key lifecycle playbooks

Follow the step-by-step controlled-restart procedures in [RFC 0006 Section 7.2](rfc/0006-s3-blob-store.md#72-three-key-lifecycle-playbooks-explicit-controlled-restart-steps):

- **Playbook A (routine key rotation):** Add the new private identity alongside the old one, restart, update `recipients` in `config.toml`, run `lifecontext keys --store <name> rewrap --all`, remove the retired private identity, verify with `doctor`, and restart.
- **Playbook B (confirmed key leak):** Update `recipients` if needed, mint the next generation (`lifecontext keys --store <name> rotate-gen --init-only`), add the new generation while switching `active_gen` and advancing `min_next_gen`, verify with `doctor`, and restart to fence new writes. Then, as DB owner `context`, drain in-flight uploads (`lifecontext keys --store <name> drain-uploads --gen <X>`), re-encrypt active and soft-archived blobs onto `active_gen` (`lifecontext keys --store <name> rotate-gen --from <X> --to <Y>`), and verify zero blobs remain on generation `X` (`lifecontext verify-blobs --store <name> --headers-only --forbid-gen <X>`) before removing generation `X` and purging old key/object versions.
- **Playbook C (lost server key):** Generate a fresh server keypair, update `recipients`, temporarily mount the offline recovery identity, run `lifecontext keys --store <name> rewrap --all --identity /path/to/recovery.key`, unmount the recovery key, verify with `doctor`, and start the service. For individual object recovery without PostgreSQL, use `lifecontext recover-blob`.

### Migrate, verify, and garbage-collect blobs

- **Optional migration:** Local and S3 stores coexist permanently. When moving blobs between configured stores, run `lifecontext migrate-blobs` as DB owner `context` (see `lifecontext migrate-blobs --help`). Migration never deletes source objects, so it is crash-resumable and reversible until a subsequent `gc-blobs` sweep reaps unreferenced source blobs.
- **Verification:** Run `lifecontext verify-blobs` (`--store <name>` or `--all-stores`) as DB owner `context` to verify encrypted footers and payloads against `vault.files`.
- **Orphan garbage collection & mutual exclusion:** Run `lifecontext gc-blobs` as DB owner `context` (S3 sweeps require only S3 credentials, with no `age` private identities). Never run `gc-blobs` concurrently with `migrate-blobs`, `keys rotate-gen`, or a backup window. Keep the default safe grace floor unless live uploads and maintenance jobs are fully quiesced (see `lifecontext gc-blobs --help`).

### Back up and restore with S3 stores (`T1 >= T`)

Keep `gc-blobs`, `keys rewrap`, `keys rotate-gen`, and key configuration edits outside the backup window (see [RFC 0006 Section 7.5](rfc/0006-s3-blob-store.md#75-backup-consistency-append-only-mirroring--restore-runbook)):

1. **Snapshot `T`:** Run `pg_dump -Fc` on `context` and wait for completion, then archive the matching non-secret `config.toml` store and commitment metadata.
2. **Capture S3 ciphertext at `T1 >= T`:** Either mirror `<prefix>/blobs/` append-only (never destructive sync) into a versioned offsite bucket alongside dated `<prefix>/keys/` snapshots, or incrementally stage `<prefix>/` into `restic` (see [backup.sh](../examples/integrations/restic/backup.sh)) so blob retention matches your PostgreSQL snapshots and can be copied offsite with `restic copy`.
3. **Restore:** Restore the PostgreSQL dump, matching `config.toml`, S3 buckets/keys, and `age` identities, run `lifecontext keys --store <name> drain-uploads --all-gens` as DB owner `context`, then run `lifecontext doctor` and `lifecontext verify-blobs --all-stores` before starting traffic.

## Restore a backup

Test recovery on an isolated host with the same release. Keep the application stopped until the database and files are in place.

1. [Prepare PostgreSQL](setup.md#prepare-postgresql) through database ownership only. Skip migrations. The dump includes the migration history and user accounts.
2. Restore the archive into the empty database. For local peer authentication, run the following from the directory holding the dump.

   ```sh
   sudo -u postgres pg_restore --exit-on-error --no-owner --role=context -d context < context.dump
   ```

3. Restore `<blob_dir>/sha256`, configuration, and secret files. Verify the service account owns its writable blob directory.
4. Run `lifecontext check` as the database owner. Start the service, run `doctor`, sign in, and open a known attachment. Verify the expected sharing permissions before switching traffic.

## Upgrade

1. Read the [release notes](https://github.com/ykhrustalev/lifecontext/releases) and take a fresh backup. Record the running binary version or image digest.
2. Stop the application and keep PostgreSQL running. Install the [verified binary](../SECURITY.md#verify-a-linux-binary) or select the new image.
3. Apply the new binary's `roles-sql` output as a cluster administrator connected to `context`. With Compose, use `docker compose run --rm -T lifecontext roles-sql | docker compose exec -T postgres psql -U postgres -d context -v ON_ERROR_STOP=1`.
4. Run `lifecontext status`, `lifecontext migrate`, and `lifecontext check` as the database owner. Start the application and repeat the [service checks](#check-the-service).

If the upgrade fails, keep writes paused. Use `lifecontext revert --dry-run` to inspect the proposed rollback. Some migrations are irreversible. In that case, restore the pre-upgrade backup with the matching release.
