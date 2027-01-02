# Let the worker clean up, and keep the owner for commands

**Proposed.** It changes [who cleans up in 0019](0019-standalone-files.md).

## 1. Why

The database has two logins. The server and the worker use `myctx_mcp`, which has few rights. Updates and management commands use `context`, the owner, for whom no access rule applies.

**Only the daily clean-up does not fit.** `myctx gc` runs each day without a person, but as the owner:

- The login of the owner has to be on the server all the time, if it has a password.
- With [a key from outside](0025-key-from-outside.md), nobody is there each day to bring the key for it.
- On a host, it runs with the right to open every file on the machine.
- On Railway it cannot reach the files. They stay until a person deletes them by hand.

## 2. Decision

**What runs all the time has few rights. The rights of the owner exist only while a command runs.**

| | Login | Rights | Reads `config.toml` | Key, if the config is encrypted |
| --- | --- | --- | --- | --- |
| Server | `myctx_mcp` | Those of one person for each request | Yes | At each start |
| Worker | `myctx_mcp` | Those of one person, or its own few for queues and the clean-up | Yes, the same | At each start, at its own address |
| Commands for the database, such as `db migrate`, `users` | `context` | The owner | No | None. Only an upgrade that [encrypts older data](0025-key-from-outside.md) needs the database key |
| Commands for the server, such as `doctor`, `gc` | `myctx_mcp` or none | Those of the server | Yes | `--key-file` |
| Commands for both, such as `migrate-blobs` | `context` | The owner | Yes | `--key-file` |

### 2.1 The two logins

- **`db_url` in `config.toml` is the login of the server. `DATABASE_URL` is the login of the owner.** Neither replaces the other. The server and the worker do not read `DATABASE_URL`.
- **The login of the owner is never in `config.toml`,** also not in the encrypted part. Otherwise the server would open it at each start.
- **Where PostgreSQL runs on the same machine, the owner needs no password.** PostgreSQL checks the user of the system. Elsewhere a person gives the command `DATABASE_URL_FILE`, which can be `/dev/stdin`.
- **The setup job of the one-click installations keeps the password of the owner,** because it updates the database by itself. The server and the worker do not get it.
- **A command that uses both stops if the addresses lead to different databases.** Otherwise it could mix a copy with the real one. Today nothing checks that. The command takes a lock with a random number through one address and looks for it through the other. This checks the addresses, not the logins: on a host, both can sign in as the user who runs the command.

### 2.2 The clean-up

**The worker cleans up once a day,** and so does `myctx serve --with-worker`. The service `gc` in the Compose files and the systemd timer go away. `myctx gc` stays for a person, for example with `--dry-run`. It does the same with the login of the server.

**PostgreSQL decides what goes.** `myctx_mcp` gets no right to delete rows of records or contents. It may call these functions, and the role for requests may not:

| Function | What it does |
| --- | --- |
| Empty the trash | Removes records and versions whose days are over, 100 at a time as today. It checks the date itself. For `--dry-run` it only counts |
| Renew the words | Makes the list of words again, and removes the samples of texts that PostgreSQL keeps of tables that are empty now |
| Forget unused contents | Removes the entries of stored contents that no record uses |
| List the copies in use | Names all of them, also those of uploads that are not finished. It does not say who uses them |

- **The list must be complete,** so the function reads past the access rules. If it fails or names a store that the server does not know, no stored file is deleted. The trash and the entries of contents are done before that, as today.
- **The clean-up goes by age, as today.** No copy goes that is younger than 24 hours or `multipart_session_ttl`. A plain local store compares the date again directly before it deletes. Encrypted stores and S3 use a new name for each upload, so nobody can use an old copy again.
- **`myctx_mcp` also gets the right `MAINTAIN` on the tables.** So it runs `VACUUM (ANALYZE)` itself, and the promise of [0019](0019-standalone-files.md) stays: samples of deleted texts go, and old rows leave the tables each day. The right does not allow to read or change a row. It allows to block tables, but who has taken over the server can stop it anyway.
- **These steps have time limits of their own.** The login of the server ends a statement after 10 seconds and the wait for a lock after 2, which can be too short. If the words or the samples fail, the files are cleaned up anyway.

### 2.3 One claim for all that moves files

**The clean-up, `gc-blobs`, the commands that move files and a backup take the same claim in PostgreSQL.** Only one of them can have it. It has an end time, as [0018](0018-locking.md) wants, so nobody holds a lock or a connection while a store works.

- **The worker takes it only if the last clean-up is a day old,** in the same step. So a restart does not start another one. After an error, it tries again in an hour.
- **Who has the claim renews it during the work.** If it is lost, the clean-up deletes nothing more.
- **`backup.sh` takes it before the dump, for 24 hours or the time that you set.** It gives it back after the files. If it is no longer its own then, the backup fails. If the script dies, the claim ends by itself. It needs only `psql`, which comes with `pg_dump`.
- **Who uses another tool for backups** takes and gives back the claim with the same two lines of `psql`, which the guide shows. Without them it is as today: the clean-up must not run in between.
- **Changes of `config.toml` and of keys alone take no claim,** because they do not use the database. They still must not happen during a backup.

**`clean_up = false` in `[worker]` turns the clean-up off.** The guide for restoring uses it. An older database does not know newer files and has an older trash, so the first run could remove what the person wants to get back. The worker still ends unfinished uploads each hour, and the guide says that too. A restored dump also has the claim of its backup, which the guide gives back.

## 3. What it risks

**Somebody who takes over the server can empty the trash at once, and not only once a day.** That also removes the earlier log entries of these records. So they can delete a record with no days in the trash and remove its history in the same minute. Today the history stays until the next clean-up. What remains in the log is who deleted the record, and its title.

**The rest they can do today:** act for each person, delete stored files, and make accounts or access that stay. Only a backup helps against that.

**They still cannot become the owner.** So they cannot change the access rules or functions, read or change a record without naming a person, or remove other entries of this log.

## 4. Alternatives

- **One login that can also take the role of the owner.** One password less where the owner has one. But whoever takes over the server, or injects one query, can become the owner and change the database for good. #124 closed a hole that allowed this.
- **One role for everything.** Many queries of myctx check no access themselves, because PostgreSQL does it. As the owner, they would return the records of everybody.
- **The login of the owner in the config, in a part with a key of its own.** Then a person has two keys to keep.
- **A login of its own for the clean-up.** One more secret that has to be on the server all the time.
- **Save when a copy was first seen unused, and delete it a day later.** Then a backup of less than a day needs no claim. But a copy that is used again in between keeps its old note and can go too early. That needs more rules, and longer backups are still not safe.
- **A lock instead of a claim.** 0018 forbids to hold one while a store works.
- **No right `MAINTAIN`.** A function can run `ANALYZE`, but not `VACUUM`. PostgreSQL removes old rows by itself, but for a small database that can take months.
- **The clean-up stays a program of its own, with the login of the server.** Then a third program waits for the key at each start, and on Railway it still cannot reach the files.

## 5. Consequences

- **An existing server only has to remove the old clean-up service** or timer. The options `--daily` and `--database-url` of `gc` and `gc-blobs` go away, so an old service that uses them stops with an error and deletes nothing. An old timer without them still works. The claim keeps it and the worker apart. `--allow-short-grace` stays for a person.
- **On a host, the clean-up no longer needs the right to open every file.** The other commands for both still do. [#943](https://github.com/ownrun/myctx/issues/943) is about them.
- **Who runs `myctx serve` without a worker has no clean-up.** The Trash page says that records are overdue, as today.
- **The clean-up also works on Railway,** if the process with the volume runs the worker.
- **On a host, `myctx gc` runs as the system user `myctx_mcp`,** like the server.

## 6. Building it

1. The functions and the right `MAINTAIN`, which `check.sql` has to know. Two triggers of shares ask for the person who acts and refuse the server today. They must allow it for a deletion. The test has overdue records with owners, a circle and a file, and files of several people that must stay.
2. The claim, for the clean-up, the commands and `backup.sh`. Tests: two at once, one that dies, and one that loses it while it deletes.
3. `myctx gc` and `gc-blobs` with the login of the server.
4. The daily run in the worker, and `clean_up`. Who stops the program lets the current deletion end first, as `gc --daily` does today.
5. The check that both addresses lead to the same database.
6. Remove `gc` from the Compose files, Railway and the systemd units, and change the guides about permissions, storage, backups and restoring.

**What was tried:** PostgreSQL 18 with the tables and rules of myctx and three records. With the login of the server, the trash was emptied of a file and of a document with two people and a circle, after the two triggers were changed. Before, it failed. With `MAINTAIN`, `VACUUM (ANALYZE)` ran on all tables and the samples of the deleted texts were gone, except that of the title in the log, as today. The login could not lock the table of records, delete a row, or become the owner. Of six that asked at once, one got the claim, and the old holder could not renew it after another took over. Not tried: myctx itself, `backup.sh`, and large tables.
