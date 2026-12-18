# Changelog

## Unreleased

Initial myctx release. Agents can save and retrieve private notes, files and secrets, and share selected records with other people.

### Moving from v0.1.0-rc.1

**Use a fresh database.** The PostgreSQL roles, encrypted store format and connector credential binding changed. RC1 keeps its original migration and binaries in [its release](https://github.com/ykhrustalev/myctx/releases/tag/v0.1.0-rc.1). Keep them for recovery. For a disposable demo, start with new volumes.

1. Finish or abort uploads, stop writes and [back up](docs/operations/backup-and-restore.md). Work on an isolated RC1 restore. Keep the original database, stores and keys intact for rollback.
2. For encrypted files, use the RC1 binary to run `myctx migrate-blobs --from OLD --to local --verify` for each encrypted store. The temporary local store holds plaintext. Use an encrypted, access-restricted staging volume and keep the service offline.
3. Prepare an empty [new installation](docs/setup.md) through the database migration. Leave the app stopped. Use fresh runtime credentials and keep your OIDC issuer and client settings.
4. As the PostgreSQL administrator, export only the application data and import it once. Replace `rc1` and `myctx_new` with the source and destination database names. Run from the new checkout, with the dump on the protected staging volume.

   ```sh
   umask 077
   dump=$(mktemp /path/to/staging/rc1.XXXXXXXX)
   pg_dump -d rc1 --data-only --disable-triggers -n context -n vault -n mcp -n ingest -f "$dump" &&
     psql -X -d myctx_new -v dump_file="$dump" -f examples/upgrade/rc1.sql
   ```

5. Restore the local store. For encrypted storage, [initialize new stores](docs/operations/storage.md) with new directories or bucket prefixes, then run `myctx migrate-blobs --from local --to NEW --verify`. Run `myctx check`, `myctx verify-blobs --all-stores` and the [service checks](docs/operations.md#check-the-service) before reopening access.
6. The import disables connectors. Have each owner replace their credentials in the console before resuming sync. Verify notes, permissions and files, then retire staging data. If verification fails, keep writes paused and return to RC1 with its original data.
