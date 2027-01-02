<a name="let-the-worker-clean-up-and-keep-the-owner-for-commands"></a>
<a name="let-the-worker-clean-up-once-a-day"></a>

# Separate database responsibilities and move clean-up into the worker

**Proposed.** Keep the owner login for administration. Run daily clean-up with the worker's existing login and coordinate it with backups in PostgreSQL. Until this ships, use the [current database roles](../permissions.md#database-roles) and [backup procedure](../operations/backup-and-restore.md#back-up-the-instance).

This changes the role names in [0010](0010-database-setup.md), the connection settings in [0024](0024-one-settings-file.md), [who cleans up in 0019](0019-standalone-files.md) and [which crate does the work in 0021](0021-crate-layering.md#3-where-does-it-go). It extends [the locking rules in 0018](0018-locking.md).

<a name="1-why"></a>

## 1. Problem and objectives

Today `myctx gc` runs every day as the database owner. On a host it can open every file on the machine. On Railway the separate job cannot reach the files. With [a key from outside](0025-key-from-outside.md), nobody is there each day to unlock a separate service.

The worker already has the store settings, access to the files and a database connection. It can run the clean-up without keeping the owner's credentials on the server.

Today's names make it hard to tell which credentials belong in a service. `myctx_mcp` also serves the console and runs the worker. `myctx_user` cannot log in. The name `context` stands for the owner, the database and a schema.

The [roles](#2-database-roles) determine what a connection can do. The [URL](#database-addresses) determines how to connect. The [worker](#4-worker-clean-up) decides when to start, and a [shared claim](#51-one-claim-per-database) keeps clean-up, file moves and backups apart.

<a name="2-decision"></a>
<a name="21-the-two-logins"></a>

## 2. Database roles

**Keep three application roles and two logins.** The operator chooses how PostgreSQL authenticates them and where to run each program. Both logins are required, even on one host. Only the runtime login belongs in a running service.

| Today | Proposed | Can log in | Responsibility |
| --- | --- | --- | --- |
| `context` | `myctx_owner` | Yes | Own the database and tables, migrate, restore and manage accounts |
| `myctx_mcp` | `myctx_runtime` | Yes | Run the server and worker, handle sign-in, sessions and queues |
| `myctx_user` | `myctx_request` | No | Work for one person in one transaction, including in the background |

**The PostgreSQL administrator is separate.** On a new installation, [`setup.sql`](../../crates/myctx-schema/sql/setup.sql) defines the roles, membership, login defaults, extensions and database ownership. The owner runs migrations and installs the access rules. The database and schema named `context` keep their names. So do the `mcp` schema, the `myctx-mcp` crate and each person's UUID.

**Check the actual login.** Both `session_user` and `current_user` must match the required login on connection. A session that starts as the owner can switch back to it. Neither of the other roles may become the owner.

**Use the request role for a person.** For example, after checking a browser session the server starts a transaction, uses `SET LOCAL ROLE myctx_request` and sets the person's UUID and scopes locally. PostgreSQL applies the row rules to that person's queries. A query that accidentally asks for everyone's browser sessions lacks permission to read the session table. Commit or rollback clears the local settings before the connection returns to the pool.

Only the runtime login may switch to the request role among the application logins. Its membership allows `SET`, with `INHERIT` and `ADMIN` off. It cannot pass that membership on. PostgreSQL trusts the server to supply the UUID and scopes. Someone who controls the server can choose another person.

<a name="database-addresses"></a>
<a name="which-database-address-a-command-uses"></a>

## 3. Database connections

### 3.1 One database URL override

**The command determines the login.** There is one override for the process that runs it. Either login can use it. Set at most one of these variables.

| Variable | Value |
| --- | --- |
| `MYCTX_DATABASE_URL` | A complete PostgreSQL URL |
| `MYCTX_DATABASE_URL_FILE` | The path of a file containing that URL. Prefer this form for a URL with a password |

The prefix keeps another application's `DATABASE_URL` out of myctx. Ignore `DATABASE_URL` and `DATABASE_URL_FILE`. If a required address is missing, explain the new names. Refuse the old `--database-url` option and name both replacements. There is no separate owner override.

Use the override when supplied. Otherwise use the default in the table. Loading settings for another purpose never changes that choice. Leave `config.toml` unchanged. Stop if both forms are set, the file is unreadable, the value is empty or invalid, the connection fails or the login is wrong. Never retry with another address. Report the setting name and omit the URL and credentials, including in underlying errors.

**Every owner command except `db bootstrap` requires an explicit URL**, even with peer authentication. Supply it through one of the two forms above. Reading a key or a store setting never makes `server.db_url` the default for the owner. The provisioning job has its own connection rules.

The table describes the final state. During the [first two stages](#8-implementation-order-and-verification), `gc` and `gc-blobs` still need the owner and an explicit URL. Aliases use the same rules as the command they name.

| Program | Login | URL source | Other settings needed |
| --- | --- | --- | --- |
| `serve`, `serve --with-worker`, `worker`, `doctor` | `myctx_runtime` | Override or `server.db_url` | Server settings and stores |
| `sync-connected-accounts`, `upsert-connected-account` | `myctx_runtime` | Override or `server.db_url` | Server settings, connected accounts and their keys |
| `gc`, `gc --only contents`, `gc-blobs` | `myctx_runtime` | Override or `server.db_url` | Store settings |
| `gc --only trash` | `myctx_runtime` | Explicit | None |
| `db status`, `db check`, `db revert`, `search-languages`, `ownership` | `myctx_owner` | Explicit | None |
| `db migrate` | `myctx_owner` | Explicit | Database key only for an [upgrade that encrypts older data](0025-key-from-outside.md#move) |
| `db key` operations on the database | `myctx_owner` | Explicit | Keys needed for that operation |
| `users` | `myctx_owner` | Explicit | Database key only for `merge` when the source has a connected account |
| `embeddings` except `check` | `myctx_owner` | Explicit | Provider profiles for `models add` and `models activate` |
| `migrate-blobs`, `verify-blobs`, `keys rotate-gen --from ... --to ...` | `myctx_owner` | Explicit | Stores and the keys the operation uses |
| `keys drain-uploads` | `myctx_owner` | Explicit | S3 settings and credentials |
| `db maintenance status`, `pause`, `resume` | `myctx_owner` | Explicit | None |
| `db maintenance reconcile` | `myctx_owner` | Explicit | Affected store and recovery evidence |
| `db maintenance backup` | `myctx_owner` | Explicit | [Backup settings and manifest](#53-a-backup-must-finish-before-it-can-be-selected) |

The `db maintenance` commands are proposed names. For brevity, `keys` commands omit the required `--store STORE` in the table and below. A command with no other settings can run without `config.toml`. Under [0025](0025-key-from-outside.md), `--key-file` opens encrypted settings when needed. Each service unlocks its own config at startup.

**Commands without a database connection** ignore the URL override. These include `db setup-sql`, `db key new`, `healthcheck`, `backup-manifest`, `embeddings check`, `local-qualify`, `s3-qualify`, `recover-blob`, `keys init`, `keys inspect`, `keys rewrap` and `keys rotate-gen --init-only`. Some still need settings or keys.

**The setup job `db bootstrap`** builds its connections from its own settings. It ignores the application override. It uses the administrator for initial setup and the owner for upgrades. Keep those credentials out of the server and worker.

For peer authentication with matching system accounts, these commands can use the same URL.

```sh
url='postgresql:///context?host=/run/postgresql'
sudo -u myctx_runtime env MYCTX_DATABASE_URL="$url" myctx doctor
sudo -u myctx_owner env MYCTX_DATABASE_URL="$url" myctx db check
```

Here `context` is the database. The system account supplies the login. With passwords, use a URL for each login, for example `postgresql://myctx_runtime@db.example.com/context` or `postgresql://myctx_owner@db.example.com/context` with credentials supplied separately. Keep the owner's credentials out of `config.toml`, even when encrypted.

For example, give only the migration process a file containing the full owner URL.

```sh
MYCTX_DATABASE_URL_FILE=/run/secrets/migration-url myctx db migrate
```

### 3.2 Check the destination before using stores

**Services and commands that use the database with configured stores require the original `server.db_url`, even with an explicit URL.** This includes `doctor`, sync, file clean-up, moves, verification, draining uploads and reconciling a deletion. Add the original URL to older store configs that omit it. A database-only command such as `db check` or `gc --only trash` needs no comparison. [Unattended backups](#53-a-backup-must-finish-before-it-can-be-selected) use a separate check because the original URL may be encrypted.

With an explicit URL, connect through both addresses before doing work. Check the required login on each connection used for work. Use the original only to identify the database. Hold a fresh random transaction advisory lock through one connection. Through the other, check for that exact granted lock in the current database, including its database ID. Release it immediately. Stop on a missing address, connection error, timeout or mismatch before changing rows or files. Use only the selected address for the work.

Two logins can reach the same database. A restored copy with the same name and records cannot see the original's lock. The check assumes stable routing and a config that already pairs the right stores with the original database. With peer authentication, use a socket URL without a fixed username so the operator can open both connections.

## 4. Worker clean-up

<a name="21-who-runs-it"></a>

### 4.1 Who runs it

**Run the same clean-up in the worker and on demand.** This includes `myctx serve --with-worker`. Put the workflow in `myctx-transfers` and the database operations in `myctx-database`. The command and worker both use `myctx_runtime`. See [which login and database URL each command uses](#database-addresses).

The worker defaults to `clean_up = true` in `[worker]`. Setting it to `false` stops only the daily run. Manual commands and hourly upload expiry remain available. Use the [database-wide pause](#54-restore-and-return-to-service) for recovery. A server without a worker has no automatic clean-up. The Trash page still shows overdue records.

<a name="22-the-clean-up"></a>

### 4.2 What PostgreSQL and the worker do

**PostgreSQL decides what goes.** Grant `myctx_runtime` access to the following functions through a schema it can already use. Keep them private to the owner and runtime. Give the request role no access. The runtime gets no direct right to delete records, versions or stored content rows.

| Operation | What PostgreSQL does |
| --- | --- |
| Count overdue items | Report records, versions, contents and bytes without changing them |
| Empty the trash | Check the date itself and remove overdue records and versions in batches of 100. Remove entries about links to them from other records' logs. Clear details of moved mail after 90 days even if the trash is empty |
| Refresh search words | Rebuild the vocabulary before `VACUUM (ANALYZE)` |
| Clear old samples | After vacuuming, remove text samples that PostgreSQL kept for tables now empty |
| Forget unused contents | Remove entries that no record version uses |
| List copies in use | Include every person's copies and unfinished uploads. Return the addresses without naming the people |

**Validate settings before the first deletion.** For a run with files, check the destination, store selection, namespaces and grace period, and open the selected stores before emptying the trash. A failed purge stops the run. A failure to refresh words, vacuum or clear samples still allows the file step if the claim remains live and maintenance is allowed. Report the failure and retry the run.

**Limit `MAINTAIN` to the application's tables.** Grant it to `myctx_runtime` on ordinary and partitioned tables owned by `myctx_owner` in `context`, `ingest` and `mcp` (`pg_class.relkind` of `r` or `p`, including unlogged tables). Apply this rule when installing access rules after migrations. Exclude views, other owners, other schemas and future objects outside this set. Give neither runtime nor request membership in `pg_maintain`. Give the request role no `MAINTAIN` grants.

Run `VACUUM (ANALYZE)` outside a transaction on a dedicated connection. Use the database-wide form so runtime needs no `USAGE` on `context`. Check the claim before and after it. The claim cannot cancel a vacuum already running. Use separate bounded statement and lock timeouts for maintenance. The runtime defaults of 10 and 2 seconds can be too short. Never return changed settings to the pool.

**A complete list of live copies is essential.** Fix the cutoff time before reading references. Forget unused entries, validate all referenced stores and read across row rules in one repeatable-read transaction. On any missing or mismatched store or failure to read the full list, roll back that transaction and delete no files. An earlier trash batch may already have committed.

**Leave new copies alone.** The automatic minimum age is the longer of 24 hours and `files.multipart_session_ttl`. A plain local store checks the modification time again after moving the file aside and puts back a newer copy. Encrypted stores and S3 use a new name for each upload. Follow [the rules for outstanding deletions](#52-a-deletion-can-outlive-its-ticket) for every batch.

<a name="23-when-to-run"></a>

### 4.3 When to run

Check the schedule and take the [shared claim](#51-one-claim-per-database) in the same transaction, using the time after locking the row. The first automatic run is due immediately. After success it is due 24 hours later. A busy claim defers the attempt. A failed run is due again in an hour. Save the retry time in PostgreSQL so a restart or another worker respects it. If a daily claim expires with no result, record one failure and retry one hour after its expiry. A failed backup or file move does not change this schedule. An unresolved deletion still blocks the next run.

Only a successful run of both steps over all stores with the default grace period advances the daily timestamp. This includes a full manual run without `--store` or `--grace-hours`. Success clears any scheduled retry. Record success and release together. On shutdown, stop starting batches, wait for the current one and leave an interrupted run due for retry.

<a name="24-manual-commands"></a>

### 4.4 Manual commands

| Command or option | Effect |
| --- | --- |
| `myctx gc` | Empty the trash, maintain the tables, then collect unused contents in all stores |
| `gc --only trash` | Run the database step alone with an explicit URL. Require no config, store or key. Reject store and grace options |
| `gc --only contents` or `gc-blobs` | Skip trash and table maintenance. Remove unused content entries and sweep files |
| `--store NAME` | Limit the file sweep to one configured store. Still check all live references. Mutually exclusive with `--all-stores` |
| `--dry-run` | Report estimates for the selected steps. Do not take a claim, change rows or files, rebuild words, vacuum or update the schedule. File counts use existing references, so they can exclude files that emptying the trash would free |
| `--grace-hours` | Override the age for this manual sweep. A shorter age requires `--allow-short-grace` and all uploads, moves and copies stopped for the whole run |

Never apply a short grace period to the worker. Partial runs, reports, a single selected store and custom grace periods leave the daily timestamp unchanged.

## 5. Storage maintenance and backups

A backup dumps the database first and copies the files afterwards. An upload writes its file before publishing its address, so new uploads can continue. But a clean-up can delete a file that the dump still needs. A local lock file cannot coordinate workers on other machines.

A second race happens when a process loses contact with PostgreSQL. A store can finish a deletion after another process has started a backup. Expiry alone cannot prove that the store has stopped.

<a name="23-one-claim-for-all-that-moves-files"></a>

### 5.1 One claim per database

Keep the operation, ticket, expiry and pause state in one durable row per database. Use a fresh ticket for each operation. All programs using the same stores must use the same database. Never run a restored copy against live stores.

| Operation | Hold the claim for |
| --- | --- |
| `gc`, either step alone, `gc-blobs` | From before the first change or scan for deletion through the last batch |
| `migrate-blobs`, `keys rotate-gen` when moving contents | From before copying through verification and the last change of address |
| `verify-blobs` | The whole check, including any audit entries for missing files |
| Hourly upload expiry and `keys drain-uploads` | From before marking an upload for removal through the last abort or deletion and its outcome |
| Backup | From before `pg_dump` through the last copy of the stores and validation of the snapshot |

Read-only estimates such as `gc --dry-run` need no claim. Ordinary uploads still follow [0018](0018-locking.md#23-stored-contents). Hourly maintenance defers a busy batch. A manual command reports the conflicting operation and exits without changing anything. A claim never replaces the upload checks. Lock the upload after the claim row, check publication again and commit the decision to abort before contacting S3. Leave published files alone.

**Check time after taking the lock.** Lock the claim row before any row in [the lock order](0018-locking.md#order-of-locks). Then read [`clock_timestamp()`](https://www.postgresql.org/docs/18/functions-datetime.html#FUNCTIONS-DATETIME-CURRENT) in PostgreSQL. `now()` gives the start of the transaction, which can be before a long wait. Use the fresh time for acquisition, renewal, expiry, schedule checks and completion. A ticket is live only while the stored ticket matches and the current time is strictly before expiry.

**Keep transactions short.** Acquire only when the operation is allowed, the claim is free or expired and no destructive request is pending. Renew before expiry in a separate short transaction. Each maintenance transaction that writes data must lock the row and check the live ticket again. Reject stale writes, renewals and releases. On loss of the ticket stop starting work. Hold no database connection or lock while waiting for a store. On a serialization failure, roll back and repeat the database step with a fresh ticket check. Never repeat an external deletion as part of that retry.

The runtime login uses functions to claim hourly expiry and, from stage 3, clean-up. The owner claims moves, verification, draining and backups. In stage 2 it also claims clean-up. Only the owner may pause, resume or reconcile a stuck operation. The request role has no access. Check these permissions in `db check`.

**Verify each copy before publishing its address.** Under the same claim, read the destination back in full, decrypt if needed and compare its size and checksum with the source. This applies to plaintext stores, encrypted stores, generation changes and files moved out of PostgreSQL. Check the live ticket and the unchanged source address in the transaction that switches the reference or clears the inline bytes. On failure leave that reference and its source intact. A new unused copy can be collected later.

Keep `--verify` for compatibility. Reject `--no-verify` with the reason. A later `verify-blobs` is an additional check of encrypted stores. It cannot verify plaintext destinations or replace the check during the move. Normal collection of old external copies can start only after the move has released its claim or the ticket has expired. To keep them for a longer rollback window, disable the daily run on all workers and withhold manual collection too.

### 5.2 A deletion can outlive its ticket

**Track each destructive maintenance request.** A page from a store can require several S3 requests. Split it at the provider's limit before recording work. Include multipart aborts, single-object deletes and local file removals. Allow only one outstanding destructive request per claim.

1. Lock the claim row, check the ticket and record a unique request ID, operation, store, target keys and any version or upload IDs. For local files include the original path, expected modification time and temporary path used to move the file aside. Commit before dispatch. If the commit is uncertain, do not send the request.
2. Send one request with automatic transport retries disabled. Keep the local age and replacement checks. Record definite results per object, including individual refusals. A retry of a definite failure needs a fresh eligibility check, a live claim and a new request ID. A missing result, timeout or lost reply leaves the affected targets pending.
3. Match each acknowledgement to both its ticket and request ID. A late reply can settle only that request. It cannot renew the ticket, record a successful run or start another request. An unresolved request **blocks takeover and backup even after expiry**. A process that dies without pending work holds up the next attempt only until expiry.

**Make recovery visible.** Bound the wait for each request. On timeout or detection of an expired ticket with a pending request, log the block immediately. Surface it in `doctor` and fail competing commands and backups promptly with recovery instructions. Do not leave a job waiting indefinitely. `myctx db maintenance status` shows the operation, age, request ID, store and unresolved targets to the owner. Keep credentials and live tickets out of the report.

**Recover one request at a time.** Request a pause, stop the old process and prevent its restart. Reconciliation is available as soon as the pause is requested, even if pending work prevents it from completing. Compare each recorded target with live database references and store state. For a local move, check both paths and restore a displaced live copy before clearing it. For S3, require a definitive per-object reply or provider evidence that the request finished or was cancelled. A timeout or a single observation that a key exists cannot establish this.

`myctx db maintenance reconcile` takes the request ID and the evidence for the affected targets. Recheck the same pending request under lock before recording the owner's decision. Keep unresolved targets blocked and record who resolved each one and why. There is no timed or blanket reset. Without sufficient evidence, restore a verified backup to an isolated database and separate stores. A late request against the old stores must be unable to reach the replacement.

### 5.3 A backup must finish before it can be selected

**An unattended backup uses its own connection.** During provisioning, the operator pairs one explicit owner URL with the database, the [backup manifest that needs no main key](0025-key-from-outside.md#backup-without-main-key), store locations and backup repository. Check the pairing while the config is unlocked using [the destination check](#32-check-the-destination-before-using-stores). Save the expected database name, store names, paths, store IDs where available and S3 destinations in the backup job's settings. Repeat this step after changing the connection, stores or restore target.

At backup time, compare the connected database name, the manifest of local stores and the repository with those settings. The [manifest](../../crates/myctx-admin/src/blobs/backup_manifest.rs) omits S3 stores. Check each registered S3 destination separately against the staging or mirror job. Require coverage of all stores referenced by the database, including their IDs where available. Stop on disagreement or missing coverage.

The backup neither opens the encrypted `server.db_url` nor asks for the main key. This check relies on the operator keeping the provisioned endpoint stable. A database name alone cannot distinguish a clone. Keep the owner credentials with the backup job, outside the server, worker and backup contents.

1. Hold the external lock for config and key changes. Run `myctx db maintenance backup` to acquire and renew the claim. The helper resolves the explicit URL once. Under the lock and claim, check the pairing before running `pg_dump` against the same database with the same login. Do not let inherited `PGDATABASE` or other connection defaults select a different target. Keep passwords out of command arguments and logs.
2. Dump first. Keep renewing while the backup script stages S3 and copies the files. Require confirmation of S3 coverage through the dump, including any separate mirror. Require the script to report success and the exact ID of the pending restic snapshot. Do not pass the owner secret to the file-copy tools. If renewal fails, stop the job and leave any snapshot pending.
3. In a final transaction check and release the live ticket. Only after a definite commit may the script mark that exact snapshot `myctx-complete`. A lost claim, uncertain commit or crash before tagging leaves the snapshot ineligible. Never tag the newest snapshot by position.
4. Use the [completed snapshot filter](../operations/backup-and-restore.md#restore-a-backup) for restoration and retention. The tag records successful capture. A restore drill still has to check the data.

A third-party backup must follow the same claim and completion rules or run offline with all competing maintenance stopped and no outstanding requests. Changes to the config or key files alone need no database. Keep them out of every backup window.

### 5.4 Restore and return to service

**Pause across all workers.** `myctx db maintenance pause` records a durable pause under the claim lock and returns the state. Refuse new destructive claims and stop existing holders before their next change or request. This covers automatic and manual clean-up, moves, hourly upload expiry and `keys drain-uploads`. Allow acknowledgements and release so an outstanding request can finish.

`status` distinguishes a requested pause from a completed one. Report completion only after destructive jobs have stopped and pending requests have settled. Permit inspection and reconciliation throughout. Verification and backups may run under their own claims once the pause is complete. Ordinary writes continue. Keep services and other writers stopped during a restore.

1. Restore the dump and files together in isolation. Point both the config and the explicit owner connection at the restored database. Use separate local directories and S3 locations. Keep the source untouched.
2. Before starting any worker, pause the restored database. The dump can contain the backup's own claim. Let the copied ticket expire. It has no pending deletion, so no manual reset is needed. Never clear a claim on the source. An older dump without maintenance state needs the upgrade that creates it first.
3. Complete the [offline checks](../operations/backup-and-restore.md#post-restore-checks). Inspect overdue trash, unfinished uploads and the store mappings. Check that the restored files open. Reestablish the backup pairing for this installation.
4. Only the owner can run `myctx db maintenance resume`. Refuse while an operation or unresolved request remains. Resuming preserves the existing schedule, so an overdue run may start immediately. Keep `clean_up = false` in `[worker]` if only the daily run should stay off.

## 6. Upgrade and rollback

<a name="5-consequences"></a>

### 6.1 Prepare the services

**Keep the existing schedule through the first three stages.** During the rename, move scheduled jobs to the new owner name and replace `DATABASE_URL`, `DATABASE_URL_FILE` and `--database-url` with the [single override](#database-addresses).

**At stage 2**, update backup jobs and remove `--no-verify` from migration scripts. Allow time and bandwidth for full readback of every destination.

**When the grants are ready in stage 3**, switch the scheduled clean-up jobs to the runtime login. Remove the owner secret from their environment and mounts. Keep the owner connection for separate administration and backup jobs.

**Before starting the stage 4 worker**, check that all backup jobs use the new coordination rules. Stop the old clean-up job and wait for it to finish. Remove the Compose clean-up service, Railway job or systemd timer before enabling the new schedule. Retire `--daily` with an error pointing to the worker setting.

On a host run manual clean-up as the runtime system account. Other commands that need owner and store access remain a [separate issue](https://github.com/ownrun/myctx/issues/943). On Railway run the worker in the process with the volume.

Follow [the restore procedure](#54-restore-and-return-to-service) before enabling clean-up on restored data. Use [verification during the move](#51-one-claim-per-database) for new moves.

### 6.2 Rename the roles

**Ship the rename separately from changes to grants and tables.** [Roles belong to the whole cluster](https://www.postgresql.org/docs/18/database-roles.html). A fresh installation creates only the new names. Bootstrap must detect the old names and explain the upgrade before creating anything.

1. Check all databases that use these roles. Schedule their upgrades together. Take a verified backup and save the old settings and service units. Stop the services, jobs, timers and other clients. Run the old `db check` as the old owner. Require the three old roles and none of the new ones. Stop on a mixed set or a name collision.
2. As a separate cluster administrator, run this in the administrator's maintenance database. Use a superuser or an administrator with `CREATEROLE` and `ADMIN OPTION` on all three roles. The administrator never has to connect to the application database.

   ```sh
   psql -X -v ON_ERROR_STOP=1 -d postgres <<'SQL'
   BEGIN;
   ALTER ROLE context RENAME TO myctx_owner;
   ALTER ROLE myctx_mcp RENAME TO myctx_runtime;
   ALTER ROLE myctx_user RENAME TO myctx_request;
   COMMIT;
   SQL
   ```

3. Update the login names in connection settings, secrets, authentication rules, installers and service units. For peer authentication, map the system accounts explicitly or rename them and check file ownership and group access. Reload changed authentication rules. [PostgreSQL clears MD5 passwords on rename](https://www.postgresql.org/docs/18/sql-alterrole.html). Set replacements before reconnecting.
4. With the new binary, run `myctx db migrate` as `myctx_owner` to reload rules that compare role names as text. Run `myctx db check` as the owner and `myctx doctor` as `myctx_runtime`. Restart only after both pass.

### 6.3 Roll back the rename

**To undo just the rename**, stop all clients again. As the same administrator run the reverse transaction.

```sh
psql -X -v ON_ERROR_STOP=1 -d postgres <<'SQL'
BEGIN;
ALTER ROLE myctx_request RENAME TO myctx_user;
ALTER ROLE myctx_runtime RENAME TO myctx_mcp;
ALTER ROLE myctx_owner RENAME TO context;
COMMIT;
SQL
```

Restore the old settings, authentication and units. With the old binary reload the old rules as `context`, run `db check` and run `doctor` as `myctx_mcp` before restarting. For a dump from before the rename, [restore the matching release](../operations/backup-and-restore.md#restore-a-backup) in an isolated cluster with the old roles first. Then upgrade.

<a name="3-what-it-risks"></a>
<a name="4-alternatives"></a>

## 7. Risks and alternatives

**Server and worker share a login.** Both can invoke the functions even with the daily run off. A server that acts for a person can delete a record with no days in the trash and purge it in the same minute. This removes earlier history and entries about links from other logs. The log keeps who deleted the record and its title.

**`MAINTAIN` also allows disruptive work** such as rewriting tables and taking locks in schemas the login can use. It gives no right to read rows. The runtime cannot change access policies or replace the owner's functions.

### 7.1 Other ways to separate roles

- **One login with the right to become the owner** lets the server change the access rules. [#124](https://github.com/ownrun/myctx/issues/124) closed that path. Running every query as the owner also bypasses row rules.
- **Combine runtime and request rights** and a person's transaction could read sessions or start a clean-up by mistake. Keeping them separate costs no extra login.
- **A fourth role for account management** would help an operator delegate that work. We have no such requirement yet.
- **A separate encrypted section for the owner** gives the operator another key to manage. An explicit connection works even without a config.

### 7.2 Other ways to clean up

- **A separate login for clean-up** adds another credential that must stay on the server.
- **Keep a separate program with the runtime login** and a third program waits for the key at every start. On Railway it still cannot reach the files.
- **Rely only on automatic vacuuming.** A small table can keep old rows and samples of deleted text for months. A function can run `ANALYZE` but cannot run `VACUUM`.

### 7.3 Other ways to protect backups

- **Hold a database lock while copying.** This ties up a connection and violates 0018. A dropped connection can still leave a request running.
- **Wait a day after first seeing an unused copy.** A copy can be used again in between. Backups longer than a day would still need coordination.
- **Take over at expiry in every case.** This works for changes checked in PostgreSQL. An external store cannot check the ticket when it finishes an earlier deletion.

<a name="6-building-it"></a>

## 8. Implementation order and verification

Use four pull requests in order. Each stage must work on its own. Test the upgrade from the previous stage with scheduled clean-up enabled. Earlier trials cover only parts of the design.

| Stage | Who schedules clean-up | Login for `gc` and `gc-blobs` | Coordination |
| --- | --- | --- | --- |
| 1. Names and connections | Existing service or timer | `myctx_owner` | Existing backup exclusion |
| 2. Maintenance and backups | Existing service or timer | `myctx_owner` | Shared PostgreSQL claim |
| 3. Grants and manual commands | Existing service or timer | `myctx_runtime` | Shared PostgreSQL claim |
| 4. Daily run | Worker | `myctx_runtime` | Shared PostgreSQL claim |

### 8.1 Roles and database connections

Rename roles without changing their grants. Update connection settings, command help, templates and guides together. Keep `gc --daily` available. Check the owner login for both `gc` and `gc-blobs`. Apply the explicit URL requirement to those jobs. Test the host timer, Compose service and Railway trash-only job with the new owner login.

Test fresh setup, an upgrade with records, refusal of mixed names, rollback and restore. Test peer and password authentication. Check allowed and denied actions, including a reused connection after rollback. Test the configured URL, each override form, both together, empty or invalid values, unreadable files and old names. Try two logins on one database, another database on the same cluster and a restored copy elsewhere. Check that errors expose no secret.

**Trial of the names.** On a temporary PostgreSQL 18 cluster the three roles kept their IDs and the owner still owned the records table. With copies of the SQL files using the new names, the access check and nine SQL tests for access, sharing and accounts passed. The check also passed after reversing the rename and reloading the old rules. Both test accounts remained. This trial did not use the application or a backup.

### 8.2 Storage maintenance and backups

Install the claim, pause and recovery functions. Update every maintenance client, including the existing scheduled job and upload sweeper. Stop old jobs before switching. Keep external backup exclusion until all clients participate. Ship the backup helper, third-party instructions and restore procedure together.

- Make a claimant wait on a locked row until its ticket expires. Reject renewal, publication and release. Test simultaneous acquisition and a late acknowledgement.
- Split a deletion into multiple S3 requests. Lose a reply midway and return a partial result in another test. Check that no automatic retry or next request runs, backups report the block and only the matching evidence resolves it. Interrupt a local move and recover the displaced file.
- Corrupt a destination before publication for a plaintext copy, encrypted copy, generation change and move out of PostgreSQL. Keep the old address or inline bytes. Attempt manual collection during verification.
- Use an encrypted `server.db_url` with no main key at backup time. Test a changed manifest, missing S3 coverage, conflicting connection defaults and failure at every step through tagging. Restore with a newer pending snapshot present and check retention.
- Pause with hourly expiry in progress. Restart two workers and try a manual drain. Check that no further deletion starts before the owner resumes. Test a restored backup ticket and an older dump without claim state.

**Trial of the claim.** In PostgreSQL, one of six simultaneous attempts acquired the claim. After takeover the previous holder could no longer renew. This did not test outstanding store requests or a backup with a database claim.

<a name="83-worker-clean-up"></a>

### 8.3 Grants and manual commands

1. Install the functions and grants before changing the command login. Extend `check.sql` to compare effective `MAINTAIN` rights against the exact table set and check who can call each function. Test missing and extra grants, request access, a new table and direct deletion attempts. Keep `context` inaccessible to the runtime login.
2. Allow the two sharing triggers to handle purges through the function. Test overdue records shared with owners and a circle, files that several people still use, unfinished uploads and a failed reference scan.
3. Switch `gc` and `gc-blobs` to the runtime login. Keep the existing schedule and `--daily`. Update job credentials, file permissions and system accounts in this release. Test the manual options and confirm that a dry run changes nothing.

**Trial of clean-up.** With three records on PostgreSQL 18, the server login could empty the trash of a file and a document shared with two people and a circle after changing the two triggers. Before that it failed. With `MAINTAIN`, vacuuming removed samples of the deleted texts except the title in the log. The login could neither delete a row directly nor become the owner. Locking `context.records` failed because it lacked schema access. This trial did not cover the application or large tables.

### 8.4 Daily run in the worker

Enable the schedule only after the [old jobs have stopped](#61-prepare-the-services). Remove `--daily`, the Compose service, Railway job and systemd timer together. Update deployment templates and guides. Test two workers starting together, a restart, a failed step, a lost claim and shutdown during deletion. Confirm that only a complete successful run advances the schedule and the database pause survives restarts.
